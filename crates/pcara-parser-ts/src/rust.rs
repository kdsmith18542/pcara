use std::collections::{BTreeMap, BTreeSet};

use pcara_language::{ParseOutput, Parser, SourceFile};
use pcara_semantic::{
    stable_id, BindingKind, Dependency, DependencyKind, Evidence, ImportBinding, ParseIssue,
    Reference, Resolution, Symbol, SymbolKind,
};
use tree_sitter::Node;

use crate::common::{
    collect_parse_issues, compact, make_dependency, make_symbol, module_name, parse_status,
    parser_name, parser_version, qualify, range_of, reference_id, signature_of, slice_text,
    source_text, text_of, MAX_AST_DEPTH,
};

const LANGUAGE: &str = "rust";

/// Tree-sitter based Rust declaration and dependency extractor.
///
/// Syntax only: macros are not expanded, `cfg` attributes are not evaluated
/// and `use` paths are not resolved. `mod name;` declarations are emitted as
/// module dependencies so the engine can link them to files.
#[derive(Debug, Default)]
pub struct RustParser;

impl RustParser {
    pub fn new() -> Self {
        Self
    }
}

impl Parser for RustParser {
    fn language_id(&self) -> &'static str {
        LANGUAGE
    }

    fn parse(&self, file: &SourceFile<'_>) -> ParseOutput {
        if let Err(message) = source_text(file.content) {
            return ParseOutput::failed(message);
        }

        let mut parser = tree_sitter::Parser::new();
        if let Err(error) = parser.set_language(&tree_sitter_rust::LANGUAGE.into()) {
            return ParseOutput::failed(format!("could not load Rust grammar: {error}"));
        }
        let Some(tree) = parser.parse(file.content, None) else {
            return ParseOutput::failed("parser returned no syntax tree");
        };
        let root = tree.root_node();
        let mut issues = collect_parse_issues(root, file.content);

        let file_id = stable_id("file", &[file.path]);
        let module = module_name(file.path);
        let module_short = module
            .rsplit('.')
            .next()
            .unwrap_or(module.as_str())
            .to_string();
        let module_symbol = make_symbol(
            file.path,
            &file_id,
            LANGUAGE,
            SymbolKind::Module,
            &module_short,
            &module,
            None,
            root,
            file.content,
            None,
            None,
            0,
        );

        let mut context = Context {
            path: file.path,
            file_id: &file_id,
            module: &module,
            content: file.content,
            symbols: vec![module_symbol],
            imports: Vec::new(),
            declaration_ranges: Vec::new(),
            seen_imports: BTreeSet::new(),
            pending_parents: Vec::new(),
            depth: 0,
            depth_exceeded: false,
        };

        visit_children(&root, &mut context, Scope::Module, None, &[]);
        link_impl_members(&mut context);
        if context.depth_exceeded {
            issues.push(ParseIssue {
                range: range_of(root, file.content),
                message: format!(
                    "source nesting exceeds the safe analysis depth ({MAX_AST_DEPTH}); deeper constructs were not analysed"
                ),
            });
        }
        let status = parse_status(root.has_error(), &issues);

        let mut references = collect_references(&root, &context);
        context
            .symbols
            .sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        context.imports.sort_by(|a, b| {
            (a.range.start_byte, a.target.as_str(), a.kind.as_str()).cmp(&(
                b.range.start_byte,
                b.target.as_str(),
                b.kind.as_str(),
            ))
        });
        references.sort_by(|a, b| {
            (a.range.start_byte, a.name.as_str(), a.reference_id.as_str()).cmp(&(
                b.range.start_byte,
                b.name.as_str(),
                b.reference_id.as_str(),
            ))
        });

        ParseOutput {
            symbols: context.symbols,
            imports: context.imports,
            references,
            issues,
            status: Some(status),
            fatal_error: None,
        }
    }
}

/// Where a declaration sits, which decides its kind and visibility rules.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// A file or an inline `mod { ... }` body.
    Module,
    /// An inherent `impl Type { ... }` body.
    Impl,
    /// A trait body or an `impl Trait for Type { ... }` body: members take
    /// the trait's visibility.
    Trait,
    /// A function body.
    Function,
}

struct Context<'a> {
    path: &'a str,
    file_id: &'a str,
    module: &'a str,
    content: &'a [u8],
    symbols: Vec<Symbol>,
    imports: Vec<Dependency>,
    declaration_ranges: Vec<(usize, usize)>,
    seen_imports: BTreeSet<(String, usize)>,
    /// Impl members whose parent is the implementing type, by symbol index
    /// and the type's qualified name. Linked after the walk because an `impl`
    /// may come before its type in the file.
    pending_parents: Vec<(usize, String)>,
    depth: usize,
    depth_exceeded: bool,
}

/// Owner of the declarations being visited.
struct Owner<'p> {
    /// Symbol id for a declaration's `parent_symbol_id`, when known now.
    parent_id: Option<&'p str>,
    /// Qualified name of an implementing type to link after the walk.
    impl_type: Option<&'p str>,
}

fn visit_children(
    node: &Node<'_>,
    context: &mut Context<'_>,
    scope: Scope,
    parent_id: Option<&str>,
    parents: &[String],
) {
    let owner = Owner {
        parent_id,
        impl_type: None,
    };
    visit_children_owned(node, context, scope, &owner, parents);
}

fn visit_children_owned(
    node: &Node<'_>,
    context: &mut Context<'_>,
    scope: Scope,
    owner: &Owner<'_>,
    parents: &[String],
) {
    if context.depth >= MAX_AST_DEPTH {
        context.depth_exceeded = true;
        return;
    }
    context.depth += 1;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        visit_node(&child, context, scope, owner, parents);
    }
    context.depth -= 1;
}

fn visit_node(
    node: &Node<'_>,
    context: &mut Context<'_>,
    scope: Scope,
    owner: &Owner<'_>,
    parents: &[String],
) {
    match node.kind() {
        "function_item" | "function_signature_item" => {
            let kind = if matches!(scope, Scope::Impl | Scope::Trait) {
                SymbolKind::Method
            } else {
                SymbolKind::Function
            };
            visit_item(node, context, kind, scope, owner, parents, Some("body"));
        }
        "struct_item" | "union_item" => {
            visit_item(
                node,
                context,
                SymbolKind::Class,
                scope,
                owner,
                parents,
                None,
            );
        }
        "enum_item" | "type_item" | "associated_type" => {
            visit_item(node, context, SymbolKind::Type, scope, owner, parents, None);
        }
        "trait_item" => {
            visit_item(
                node,
                context,
                SymbolKind::Interface,
                scope,
                owner,
                parents,
                Some("body"),
            );
        }
        "const_item" | "static_item" => {
            visit_item(
                node,
                context,
                SymbolKind::Variable,
                scope,
                owner,
                parents,
                None,
            );
        }
        "macro_definition" => {
            visit_item(
                node,
                context,
                SymbolKind::Other,
                scope,
                owner,
                parents,
                None,
            );
        }
        "mod_item" => visit_mod(node, context, scope, owner, parents),
        "impl_item" => visit_impl(node, context, parents),
        "use_declaration" => {
            if let Some(argument) = node.child_by_field_name("argument") {
                let mut targets = Vec::new();
                expand_use(&argument, context.content, "", None, &mut targets, 0);
                for (target, alias, leaf) in targets {
                    let bindings = use_binding(&target, alias.as_deref()).into_iter().collect();
                    push_import(context, &target, DependencyKind::Import, leaf, bindings);
                }
            }
        }
        "extern_crate_declaration" => {
            if let Some(name) = node
                .child_by_field_name("name")
                .and_then(|name| text_of(name, context.content))
            {
                let alias = node
                    .child_by_field_name("alias")
                    .and_then(|alias| text_of(alias, context.content));
                let binding = ImportBinding::new(name, alias.unwrap_or(name), BindingKind::Module);
                push_import(context, name, DependencyKind::Import, *node, vec![binding]);
            }
        }
        "attribute_item" | "inner_attribute_item" => {}
        _ => visit_children_owned(node, context, scope, owner, parents),
    }
}

/// Record one named declaration and walk its body, if it has one that can
/// hold further declarations.
fn visit_item(
    node: &Node<'_>,
    context: &mut Context<'_>,
    kind: SymbolKind,
    scope: Scope,
    owner: &Owner<'_>,
    parents: &[String],
    body_field: Option<&str>,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        visit_children_owned(node, context, scope, owner, parents);
        return;
    };
    let Some(name) = text_of(name_node, context.content) else {
        return;
    };
    let qualified = qualify(context.module, parents, name);
    let signature = item_signature(node, context.content);
    let exported = visibility(node, scope, context.content);
    let symbol_id = push_symbol(
        context, kind, name, &qualified, owner, *node, name_node, signature, exported,
    );

    let Some(body) = body_field.and_then(|field| node.child_by_field_name(field)) else {
        return;
    };
    let mut child_parents = parents.to_vec();
    child_parents.push(name.to_string());
    let child_scope = if kind == SymbolKind::Interface {
        Scope::Trait
    } else {
        Scope::Function
    };
    visit_children(
        &body,
        context,
        child_scope,
        Some(&symbol_id),
        &child_parents,
    );
}

/// `mod name { ... }` becomes a module symbol; `mod name;` becomes a module
/// dependency that the engine resolves to `name.rs` or `name/mod.rs`.
fn visit_mod(
    node: &Node<'_>,
    context: &mut Context<'_>,
    scope: Scope,
    owner: &Owner<'_>,
    parents: &[String],
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let Some(name) = text_of(name_node, context.content) else {
        return;
    };
    let Some(body) = node.child_by_field_name("body") else {
        let mut segments = parents.to_vec();
        segments.push(name.to_string());
        push_import(
            context,
            &segments.join("::"),
            DependencyKind::Module,
            *node,
            Vec::new(),
        );
        context
            .declaration_ranges
            .push((name_node.start_byte(), name_node.end_byte()));
        return;
    };
    let qualified = qualify(context.module, parents, name);
    let signature = signature_of(*node, context.content, "body");
    let exported = visibility(node, scope, context.content);
    let symbol_id = push_symbol(
        context,
        SymbolKind::Module,
        name,
        &qualified,
        owner,
        *node,
        name_node,
        signature,
        exported,
    );
    let mut child_parents = parents.to_vec();
    child_parents.push(name.to_string());
    visit_children(
        &body,
        context,
        Scope::Module,
        Some(&symbol_id),
        &child_parents,
    );
}

/// Members of `impl Type` are qualified under the type; members of
/// `impl Trait for Type` under `<Type as Trait>` so trait methods with the
/// same name as inherent ones keep distinct qualified names.
fn visit_impl(node: &Node<'_>, context: &mut Context<'_>, parents: &[String]) {
    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    let Some(type_name) = node
        .child_by_field_name("type")
        .and_then(|type_node| type_base_name(type_node, context.content))
    else {
        visit_children(&body, context, Scope::Impl, None, parents);
        return;
    };
    let trait_name = node
        .child_by_field_name("trait")
        .and_then(|trait_node| text_of(trait_node, context.content))
        .map(compact);
    let (group, scope) = match trait_name {
        Some(trait_name) => (format!("<{type_name} as {trait_name}>"), Scope::Trait),
        None => (type_name.clone(), Scope::Impl),
    };
    let type_qualified = qualify(context.module, parents, &type_name);
    let mut child_parents = parents.to_vec();
    child_parents.push(group);
    let owner = Owner {
        parent_id: None,
        impl_type: Some(&type_qualified),
    };
    visit_children_owned(&body, context, scope, &owner, &child_parents);
}

#[allow(clippy::too_many_arguments)]
fn push_symbol(
    context: &mut Context<'_>,
    kind: SymbolKind,
    name: &str,
    qualified: &str,
    owner: &Owner<'_>,
    node: Node<'_>,
    name_node: Node<'_>,
    signature: Option<String>,
    exported: Option<bool>,
) -> String {
    let ordinal = context
        .symbols
        .iter()
        .filter(|symbol| symbol.kind == kind && symbol.qualified_name == qualified)
        .count();
    let symbol = make_symbol(
        context.path,
        context.file_id,
        LANGUAGE,
        kind,
        name,
        qualified,
        owner.parent_id.map(str::to_string),
        node,
        context.content,
        signature,
        exported,
        ordinal,
    );
    let symbol_id = symbol.symbol_id.clone();
    if let Some(type_qualified) = owner.impl_type {
        context
            .pending_parents
            .push((context.symbols.len(), type_qualified.to_string()));
    }
    context
        .declaration_ranges
        .push((name_node.start_byte(), name_node.end_byte()));
    context.symbols.push(symbol);
    symbol_id
}

/// Point impl members at their type when that type is declared once in the
/// same file. Types declared elsewhere leave the parent empty.
fn link_impl_members(context: &mut Context<'_>) {
    let pending = std::mem::take(&mut context.pending_parents);
    for (index, type_qualified) in pending {
        let mut candidates = context.symbols.iter().filter(|symbol| {
            matches!(symbol.kind, SymbolKind::Class | SymbolKind::Type)
                && symbol.qualified_name == type_qualified
        });
        let parent = match (candidates.next(), candidates.next()) {
            (Some(only), None) => Some(only.symbol_id.clone()),
            _ => None,
        };
        if let Some(symbol) = context.symbols.get_mut(index) {
            symbol.parent_symbol_id = parent;
        }
    }
}

/// The source text that declares an item, without its body or value.
fn item_signature(node: &Node<'_>, content: &[u8]) -> Option<String> {
    if node.kind() == "macro_definition" {
        let name = node
            .child_by_field_name("name")
            .and_then(|name| text_of(name, content))?;
        return Some(format!("macro_rules! {name}"));
    }
    for field in ["body", "value"] {
        if let Some(stop) = node.child_by_field_name(field) {
            let text = slice_text(content, node.start_byte(), stop.start_byte())?;
            let text = compact(text.trim().trim_end_matches('=').trim());
            return (!text.is_empty()).then_some(text);
        }
    }
    signature_of(*node, content, "body")
        .map(|text| compact(text.trim_end_matches(';')))
        .filter(|text| !text.is_empty())
}

/// `Some(true)` for plain `pub`, `Some(false)` for private or restricted
/// visibility, `None` where visibility comes from a trait.
fn visibility(node: &Node<'_>, scope: Scope, content: &[u8]) -> Option<bool> {
    if scope == Scope::Trait {
        return None;
    }
    let mut cursor = node.walk();
    let modifier = node
        .children(&mut cursor)
        .find(|child| child.kind() == "visibility_modifier");
    Some(modifier.and_then(|modifier| text_of(modifier, content)) == Some("pub"))
}

/// The name a type is declared under: `Vault` for `Vault<T>`, `&'a Vault`
/// or `crate::vault::Vault`.
fn type_base_name(node: Node<'_>, content: &[u8]) -> Option<String> {
    match node.kind() {
        "type_identifier" | "primitive_type" => text_of(node, content).map(str::to_string),
        "generic_type" | "reference_type" | "pointer_type" => node
            .child_by_field_name("type")
            .and_then(|inner| type_base_name(inner, content)),
        "scoped_type_identifier" => node
            .child_by_field_name("name")
            .and_then(|name| text_of(name, content))
            .map(str::to_string),
        _ => text_of(node, content).map(compact),
    }
}

/// Flatten one `use` argument into the paths it brings into scope, each
/// with its `as` alias and the node that names it.
fn expand_use<'t>(
    node: &Node<'t>,
    content: &[u8],
    prefix: &str,
    alias: Option<String>,
    out: &mut Vec<(String, Option<String>, Node<'t>)>,
    depth: usize,
) {
    if depth >= MAX_AST_DEPTH {
        return;
    }
    match node.kind() {
        "use_as_clause" => {
            let alias = node
                .child_by_field_name("alias")
                .and_then(|alias| text_of(alias, content))
                .map(str::to_string);
            if let Some(path) = node.child_by_field_name("path") {
                expand_use(&path, content, prefix, alias, out, depth + 1);
            }
        }
        "use_list" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                expand_use(&child, content, prefix, None, out, depth + 1);
            }
        }
        "scoped_use_list" => {
            let base = node
                .child_by_field_name("path")
                .and_then(|path| text_of(path, content))
                .map(|path| join_path(prefix, &compact(path)))
                .unwrap_or_else(|| prefix.to_string());
            if let Some(list) = node.child_by_field_name("list") {
                expand_use(&list, content, &base, None, out, depth + 1);
            }
        }
        "use_wildcard" => {
            let mut cursor = node.walk();
            let path = node
                .named_children(&mut cursor)
                .next()
                .and_then(|path| text_of(path, content))
                .map(|path| join_path(prefix, &compact(path)))
                .unwrap_or_else(|| prefix.to_string());
            out.push((join_path(&path, "*"), None, *node));
        }
        "self" if !prefix.is_empty() => out.push((prefix.to_string(), alias, *node)),
        _ => {
            if let Some(text) = text_of(*node, content) {
                out.push((join_path(prefix, &compact(text)), alias, *node));
            }
        }
    }
}

fn join_path(prefix: &str, segment: &str) -> String {
    if prefix.is_empty() {
        segment.to_string()
    } else {
        format!("{prefix}::{segment}")
    }
}

/// The name a `use` path binds: its last segment or its alias. `as _`
/// imports a trait for its methods only and binds nothing; a glob binds
/// every public name of its module.
fn use_binding(path: &str, alias: Option<&str>) -> Option<ImportBinding> {
    if path.ends_with("::*") || path == "*" {
        return Some(ImportBinding::new("*", "*", BindingKind::Wildcard));
    }
    let last = path.rsplit("::").next().unwrap_or(path);
    let local = alias.unwrap_or(last);
    if local == "_" || matches!(last, "crate" | "self" | "super") && alias.is_none() {
        return None;
    }
    Some(ImportBinding::new(last, local, BindingKind::Named))
}

fn push_import(
    context: &mut Context<'_>,
    target: &str,
    kind: DependencyKind,
    node: Node<'_>,
    bindings: Vec<ImportBinding>,
) {
    let key = (target.to_string(), node.start_byte());
    if !context.seen_imports.insert(key) {
        return;
    }
    let ordinal = context
        .imports
        .iter()
        .filter(|dependency| dependency.kind == kind && dependency.target == target)
        .count();
    context.imports.push(make_dependency(
        context.path,
        context.file_id,
        LANGUAGE,
        target,
        kind,
        node,
        context.content,
        bindings,
        ordinal,
    ));
}

fn collect_references(root: &Node<'_>, context: &Context<'_>) -> Vec<Reference> {
    let mut by_name: BTreeMap<String, Vec<&Symbol>> = BTreeMap::new();
    for symbol in &context.symbols {
        if symbol.kind != SymbolKind::Module {
            by_name.entry(symbol.name.clone()).or_default().push(symbol);
        }
    }
    let module_symbol = context
        .symbols
        .iter()
        .find(|symbol| symbol.kind == SymbolKind::Module && symbol.parent_symbol_id.is_none())
        .map(|symbol| symbol.symbol_id.clone());

    // Names a `use` binds are emitted unresolved and resolved across files
    // after the scan. Names a glob might bring in are not guessed.
    let import_locals: std::collections::BTreeSet<&str> = context
        .imports
        .iter()
        .flat_map(|dependency| &dependency.bindings)
        .filter(|binding| binding.kind != BindingKind::Wildcard)
        .map(|binding| binding.local.as_str())
        .collect();

    let mut references = Vec::new();
    let mut name_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut stack = vec![(*root, 0usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth >= MAX_AST_DEPTH || skips_references(node.kind()) {
            continue;
        }
        if matches!(node.kind(), "identifier" | "type_identifier")
            && is_reference_identifier(&node, context)
        {
            if let Some(name) = text_of(node, context.content) {
                let candidates = by_name.get(name).map(Vec::as_slice).unwrap_or_default();
                let target = match candidates {
                    [target] if !is_path_segment(&node) || is_namespace_kind(target.kind) => {
                        Some((Some(target.symbol_id.clone()), Resolution::Heuristic))
                    }
                    [] if import_locals.contains(name) => Some((None, Resolution::Unresolved)),
                    _ => None,
                };
                if let Some((target_symbol_id, resolution)) = target {
                    let from = enclosing_symbol(&node, context).or(module_symbol.as_deref());
                    let count = name_counts.entry(name.to_string()).or_insert(0);
                    let ordinal = *count;
                    *count += 1;
                    references.push(Reference {
                        reference_id: reference_id(context.path, name, ordinal),
                        file_id: context.file_id.to_string(),
                        from_symbol_id: from.map(str::to_string),
                        target_symbol_id,
                        name: name.to_string(),
                        range: range_of(node, context.content),
                        resolution,
                        evidence: Evidence::tree_sitter(
                            parser_name(LANGUAGE),
                            parser_version(LANGUAGE),
                        ),
                    });
                }
            }
        }
        let mut cursor = node.walk();
        let mut children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
        children.reverse();
        stack.extend(children.into_iter().map(|child| (child, depth + 1)));
    }
    references
}

/// True for `a` in `a::b`: a path segment can only name a type, trait or
/// module, so it must not match a function or variable of the same name.
fn is_path_segment(node: &Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        matches!(
            parent.kind(),
            "scoped_identifier" | "scoped_type_identifier" | "scoped_use_list"
        ) && parent
            .child_by_field_name("path")
            .is_some_and(|path| path.id() == node.id())
    })
}

fn is_namespace_kind(kind: SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Class | SymbolKind::Type | SymbolKind::Interface | SymbolKind::Module
    )
}

/// Subtrees whose identifiers name paths, attributes or macro patterns
/// rather than uses of a declaration in this file.
fn skips_references(kind: &str) -> bool {
    matches!(
        kind,
        "use_declaration"
            | "extern_crate_declaration"
            | "attribute_item"
            | "inner_attribute_item"
            | "macro_definition"
            | "visibility_modifier"
    )
}

fn is_reference_identifier(node: &Node<'_>, context: &Context<'_>) -> bool {
    let start = node.start_byte();
    let end = node.end_byte();
    if context
        .declaration_ranges
        .iter()
        .any(|(decl_start, decl_end)| start >= *decl_start && end <= *decl_end)
    {
        return false;
    }
    let Some(parent) = node.parent() else {
        return false;
    };
    let is_field = |field: &str| {
        parent
            .child_by_field_name(field)
            .is_some_and(|child| child.start_byte() == start && child.end_byte() == end)
    };
    match parent.kind() {
        "parameter" | "let_declaration" => !is_field("pattern"),
        "enum_variant" => !is_field("name"),
        "self_parameter"
        | "closure_parameters"
        | "type_parameters"
        | "constrained_type_parameter"
        | "optional_type_parameter"
        | "const_parameter"
        | "lifetime" => false,
        _ => true,
    }
}

fn enclosing_symbol<'a>(node: &Node<'_>, context: &'a Context<'_>) -> Option<&'a str> {
    context
        .symbols
        .iter()
        .filter(|symbol| {
            symbol.range.start_byte <= node.start_byte() as u64
                && symbol.range.end_byte >= node.end_byte() as u64
        })
        .min_by_key(|symbol| symbol.range.byte_len())
        .map(|symbol| symbol.symbol_id.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcara_language::RUST;
    use pcara_semantic::ParseStatus;

    fn parse(source: &str) -> ParseOutput {
        RustParser::new().parse(&SourceFile {
            path: "src/vault.rs",
            language: &RUST,
            content: source.as_bytes(),
        })
    }

    fn symbol<'a>(output: &'a ParseOutput, qualified: &str) -> &'a Symbol {
        output
            .symbols
            .iter()
            .find(|symbol| symbol.qualified_name == qualified)
            .unwrap_or_else(|| panic!("missing symbol {qualified}"))
    }

    const SAMPLE: &str = r#"use std::collections::{BTreeMap, hash_map::{self, Entry as E}};
use crate::ledger::*;
extern crate alloc;
mod checks;

/// Maximum supply.
pub const MAX: u64 = 21_000_000;
static mut COUNTER: u32 = 0;

#[derive(Debug)]
pub struct Vault<T> {
    balance: u64,
    owner: T,
}

pub(crate) enum Event { Deposit(u64), Withdraw { amount: u64 } }

pub trait Ledger {
    type Unit;
    fn credit(&mut self, amount: u64) -> u64;
    fn name(&self) -> &str { "ledger" }
}

impl<T> Vault<T> {
    pub fn new(owner: T) -> Self { Vault { balance: 0, owner } }
    fn check(&self) -> bool { self.balance <= MAX }
}

impl<T> Ledger for Vault<T> {
    type Unit = u64;
    fn credit(&mut self, amount: u64) -> u64 {
        self.balance += amount;
        self.balance
    }
}

macro_rules! ensure {
    ($cond:expr) => { if !$cond { return; } };
}

pub mod inner {
    pub fn helper() -> super::Event { super::Event::Deposit(1) }
}

unsafe fn bump() { COUNTER += 1; }
"#;

    #[test]
    fn extracts_items_with_kinds_qualified_names_and_visibility() {
        let output = parse(SAMPLE);
        assert_eq!(
            output.status,
            Some(ParseStatus::Parsed),
            "{:?}",
            output.issues
        );

        let module = symbol(&output, "src.vault");
        assert_eq!(module.kind, SymbolKind::Module);
        assert_eq!(module.name, "vault");

        let vault = symbol(&output, "src.vault.Vault");
        assert_eq!(vault.kind, SymbolKind::Class);
        assert_eq!(vault.exported, Some(true));
        assert_eq!(vault.signature.as_deref(), Some("pub struct Vault<T>"));

        let event = symbol(&output, "src.vault.Event");
        assert_eq!(event.kind, SymbolKind::Type);
        assert_eq!(event.exported, Some(false), "pub(crate) is not exported");

        let ledger = symbol(&output, "src.vault.Ledger");
        assert_eq!(ledger.kind, SymbolKind::Interface);
        let credit = symbol(&output, "src.vault.Ledger.credit");
        assert_eq!(credit.kind, SymbolKind::Method);
        assert_eq!(credit.exported, None);
        assert_eq!(credit.parent_symbol_id.as_ref(), Some(&ledger.symbol_id));
        assert_eq!(
            symbol(&output, "src.vault.Ledger.Unit").kind,
            SymbolKind::Type
        );

        let new = symbol(&output, "src.vault.Vault.new");
        assert_eq!(new.kind, SymbolKind::Method);
        assert_eq!(new.exported, Some(true));
        assert_eq!(new.parent_symbol_id.as_ref(), Some(&vault.symbol_id));
        assert_eq!(
            new.signature.as_deref(),
            Some("pub fn new(owner: T) -> Self")
        );
        assert_eq!(
            symbol(&output, "src.vault.Vault.check").exported,
            Some(false)
        );

        let trait_credit = symbol(&output, "src.vault.<Vault as Ledger>.credit");
        assert_eq!(trait_credit.kind, SymbolKind::Method);
        assert_eq!(trait_credit.exported, None);
        assert_eq!(
            trait_credit.parent_symbol_id.as_ref(),
            Some(&vault.symbol_id)
        );

        let max = symbol(&output, "src.vault.MAX");
        assert_eq!(max.kind, SymbolKind::Variable);
        assert_eq!(max.signature.as_deref(), Some("pub const MAX: u64"));
        assert_eq!(
            symbol(&output, "src.vault.COUNTER").kind,
            SymbolKind::Variable
        );
        assert_eq!(symbol(&output, "src.vault.ensure").kind, SymbolKind::Other);

        let inner = symbol(&output, "src.vault.inner");
        assert_eq!(inner.kind, SymbolKind::Module);
        let helper = symbol(&output, "src.vault.inner.helper");
        assert_eq!(helper.kind, SymbolKind::Function);
        assert_eq!(helper.parent_symbol_id.as_ref(), Some(&inner.symbol_id));

        let bump = symbol(&output, "src.vault.bump");
        assert_eq!(bump.signature.as_deref(), Some("unsafe fn bump()"));
    }

    #[test]
    fn expands_use_trees_and_records_mod_declarations() {
        let output = parse(SAMPLE);
        let imports: Vec<(&str, DependencyKind)> = output
            .imports
            .iter()
            .map(|dependency| (dependency.target.as_str(), dependency.kind))
            .collect();
        assert_eq!(
            imports,
            vec![
                ("std::collections::BTreeMap", DependencyKind::Import),
                ("std::collections::hash_map", DependencyKind::Import),
                ("std::collections::hash_map::Entry", DependencyKind::Import),
                ("crate::ledger::*", DependencyKind::Import),
                ("alloc", DependencyKind::Import),
                ("checks", DependencyKind::Module),
            ]
        );
        assert!(output
            .imports
            .iter()
            .all(|dependency| dependency.resolution == Resolution::Unresolved));
    }

    fn binding_summary(output: &ParseOutput) -> Vec<(BindingKind, String, String)> {
        output
            .imports
            .iter()
            .flat_map(|dependency| &dependency.bindings)
            .map(|binding| {
                (
                    binding.kind,
                    binding.local.clone(),
                    binding.imported.clone(),
                )
            })
            .collect()
    }

    fn b(kind: BindingKind, local: &str, imported: &str) -> (BindingKind, String, String) {
        (kind, local.to_string(), imported.to_string())
    }

    #[test]
    fn records_use_bindings_with_aliases_and_globs() {
        use BindingKind::*;
        let output = parse(
            "use std::fmt;\nuse crate::vault::{Vault, VaultError as Error, self as v};\nuse crate::ledger::*;\nuse std::io::Write as _;\nextern crate alloc as heap;\nmod checks;\n",
        );
        let summary = binding_summary(&output);
        assert!(summary.contains(&b(Named, "fmt", "fmt")));
        assert!(summary.contains(&b(Named, "Vault", "Vault")));
        assert!(summary.contains(&b(Named, "Error", "VaultError")));
        assert!(summary.contains(&b(Named, "v", "vault")));
        assert!(summary.contains(&b(Wildcard, "*", "*")));
        assert!(summary.contains(&b(Module, "heap", "alloc")));
        // `as _` brings no name into scope; `mod x;` is not an import binding.
        assert!(!summary
            .iter()
            .any(|(_, local, _)| local == "_" || local == "checks"));
    }

    #[test]
    fn names_a_use_binds_are_unresolved_references_until_the_cross_file_pass() {
        let output =
            parse("use crate::ledger::Account;\nfn open() -> Account { Account::new() }\n");
        let accounts: Vec<_> = output
            .references
            .iter()
            .filter(|reference| reference.name == "Account")
            .collect();
        assert_eq!(accounts.len(), 2, "{:?}", output.references);
        assert!(accounts.iter().all(|reference| {
            reference.resolution == Resolution::Unresolved && reference.target_symbol_id.is_none()
        }));
        // A glob alone does not make unrelated names references.
        let glob = parse("use crate::ledger::*;\nfn open() -> Account { Account::new() }\n");
        assert!(glob
            .references
            .iter()
            .all(|reference| reference.name != "Account"));
    }

    #[test]
    fn references_are_same_file_heuristics_outside_declarations() {
        let output = parse(SAMPLE);
        let names: BTreeSet<&str> = output
            .references
            .iter()
            .map(|reference| reference.name.as_str())
            .collect();
        assert!(names.contains("MAX"), "{names:?}");
        assert!(names.contains("COUNTER"), "{names:?}");
        assert!(names.contains("Event"), "{names:?}");
        assert!(names.contains("Ledger"), "{names:?}");
        assert!(!names.contains("BTreeMap"), "use paths are not references");
        assert!(
            !names.contains("credit"),
            "credit is declared twice, so ambiguous"
        );
        assert!(
            output
                .references
                .iter()
                .any(|reference| reference.name == "Vault"),
            "the struct expression names the type"
        );
        assert!(output
            .references
            .iter()
            .all(|reference| reference.resolution == Resolution::Heuristic));
    }

    #[test]
    fn path_segments_do_not_match_functions() {
        let output = parse(
            "use std::fmt;\nfn fmt() {}\nfn show(f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt(); Ok(()) }\n",
        );
        let fmt_refs = output
            .references
            .iter()
            .filter(|reference| reference.name == "fmt")
            .count();
        assert_eq!(fmt_refs, 1, "only the call fmt() refers to the function");
    }

    #[test]
    fn reports_syntax_errors_without_panicking() {
        let output = parse("pub fn broken( {\n");
        assert_eq!(output.status, Some(ParseStatus::Partial));
        assert!(!output.issues.is_empty());
    }

    #[test]
    fn rejects_invalid_utf8() {
        let output = RustParser::new().parse(&SourceFile {
            path: "bad.rs",
            language: &RUST,
            content: &[0xff, 0xfe, 0x00],
        });
        assert_eq!(output.status, Some(ParseStatus::Failed));
        assert!(output.fatal_error.is_some());
    }

    #[test]
    fn deep_nesting_is_partial_not_a_crash() {
        let depth = MAX_AST_DEPTH + 50;
        let source = format!(
            "{}fn deep() {{}}{}",
            "mod m { ".repeat(depth),
            " }".repeat(depth)
        );
        let output = parse(&source);
        assert_eq!(output.status, Some(ParseStatus::Partial));
    }
}
