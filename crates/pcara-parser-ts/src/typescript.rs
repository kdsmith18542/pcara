use std::collections::{BTreeMap, BTreeSet};

use pcara_language::{Parser, SourceFile};
use pcara_semantic::{
    stable_id, BindingKind, Dependency, DependencyKind, Evidence, ImportBinding, ParseIssue,
    Reference, Resolution, Symbol, SymbolKind,
};
use tree_sitter::Node;

use crate::common::{
    collect_parse_issues, make_dependency, make_symbol, module_name, parse_status, qualify,
    range_of, reference_id, signature_of, slice_text, source_text, text_of, unquote, MAX_AST_DEPTH,
};
use pcara_language::ParseOutput;

/// Tree-sitter based TypeScript/TSX declaration and import extractor.
#[derive(Debug, Default)]
pub struct TypeScriptParser;

impl TypeScriptParser {
    pub fn new() -> Self {
        Self
    }
}

impl Parser for TypeScriptParser {
    fn language_id(&self) -> &'static str {
        "typescript"
    }

    fn parse(&self, file: &SourceFile<'_>) -> ParseOutput {
        if let Err(message) = source_text(file.content) {
            return ParseOutput::failed(message);
        }

        let language = if file.path.to_ascii_lowercase().ends_with(".tsx") {
            tree_sitter_typescript::LANGUAGE_TSX.into()
        } else {
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
        };
        let mut parser = tree_sitter::Parser::new();
        if let Err(error) = parser.set_language(&language) {
            return ParseOutput::failed(format!("could not load TypeScript grammar: {error}"));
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
            "typescript",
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
            depth: 0,
            depth_exceeded: false,
        };

        visit_children(&root, &mut context, Scope::Module, None, None, &[], None);
        if context.depth_exceeded {
            issues.push(ParseIssue {
                range: range_of(root, file.content),
                message: format!(
                    "source nesting exceeds the safe analysis depth ({MAX_AST_DEPTH}); deeper constructs were not analysed"
                ),
            });
        }
        let status = parse_status(root.has_error(), &issues);

        let references = collect_references(&root, &context);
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
        let mut references = references;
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Module,
    ClassBody,
    InterfaceBody,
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
    depth: usize,
    depth_exceeded: bool,
}

fn visit_children(
    node: &Node<'_>,
    context: &mut Context<'_>,
    scope: Scope,
    parent_id: Option<&str>,
    parent_kind: Option<SymbolKind>,
    parents: &[String],
    exported: Option<bool>,
) {
    if context.depth >= MAX_AST_DEPTH {
        context.depth_exceeded = true;
        return;
    }
    context.depth += 1;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        visit_node(
            &child,
            context,
            scope,
            parent_id,
            parent_kind,
            parents,
            exported,
        );
    }
    context.depth -= 1;
}

fn visit_node(
    node: &Node<'_>,
    context: &mut Context<'_>,
    scope: Scope,
    parent_id: Option<&str>,
    parent_kind: Option<SymbolKind>,
    parents: &[String],
    exported: Option<bool>,
) {
    match node.kind() {
        "export_statement" => visit_export(node, context, scope, parent_id, parent_kind, parents),
        "class_declaration" | "abstract_class_declaration" => {
            visit_class(node, context, parent_id, parents, exported)
        }
        "function_declaration" | "generator_function_declaration" => {
            visit_function(node, context, parent_id, parents, exported)
        }
        "interface_declaration" => visit_interface(node, context, parent_id, parents, exported),
        "type_alias_declaration" | "enum_declaration" => {
            visit_type(node, context, parent_id, parents, exported)
        }
        "lexical_declaration" | "variable_declaration" => {
            visit_variables(node, context, scope, parent_id, parents, exported)
        }
        "method_definition" | "method_signature" | "abstract_method_signature" => {
            visit_method(node, context, parent_id, parents)
        }
        "public_field_definition" => visit_field(node, context, parent_id, parents),
        "import_statement" => visit_import(node, context),
        "call_expression" => visit_require(node, context, None),
        _ => visit_children(
            node,
            context,
            scope,
            parent_id,
            parent_kind,
            parents,
            exported,
        ),
    }
}

fn visit_export(
    node: &Node<'_>,
    context: &mut Context<'_>,
    scope: Scope,
    parent_id: Option<&str>,
    parent_kind: Option<SymbolKind>,
    parents: &[String],
) {
    if let Some(source) = node.child_by_field_name("source") {
        if let Some(target) = text_of(source, context.content) {
            let mut bindings = Vec::new();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                collect_export_bindings(&child, context.content, &mut bindings);
            }
            push_import(
                context,
                &unquote(target),
                DependencyKind::Module,
                *node,
                bindings,
            );
        }
    }

    if let Some(declaration) = node.child_by_field_name("declaration") {
        visit_node(
            &declaration,
            context,
            scope,
            parent_id,
            parent_kind,
            parents,
            Some(true),
        );
    } else {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            visit_node(
                &child,
                context,
                scope,
                parent_id,
                parent_kind,
                parents,
                Some(true),
            );
        }
    }
}

fn visit_class(
    node: &Node<'_>,
    context: &mut Context<'_>,
    parent_id: Option<&str>,
    parents: &[String],
    exported: Option<bool>,
) {
    let name_node = node.child_by_field_name("name");
    let name = name_node
        .and_then(|name| text_of(name, context.content))
        .unwrap_or("default");
    let qualified = qualify(context.module, parents, name);
    let ordinal = context
        .symbols
        .iter()
        .filter(|symbol| symbol.kind == SymbolKind::Class && symbol.qualified_name == qualified)
        .count();
    let symbol = make_symbol(
        context.path,
        context.file_id,
        "typescript",
        SymbolKind::Class,
        name,
        &qualified,
        parent_id.map(str::to_string),
        *node,
        context.content,
        signature_of(*node, context.content, "body"),
        top_level_exported(exported, SymbolKind::Class),
        ordinal,
    );
    let symbol_id = symbol.symbol_id.clone();
    if let Some(name_node) = name_node {
        context
            .declaration_ranges
            .push((name_node.start_byte(), name_node.end_byte()));
    }
    context.symbols.push(symbol);

    let mut child_parents = parents.to_vec();
    child_parents.push(name.to_string());
    if let Some(body) = node.child_by_field_name("body") {
        visit_children(
            &body,
            context,
            Scope::ClassBody,
            Some(&symbol_id),
            Some(SymbolKind::Class),
            &child_parents,
            None,
        );
    }
}

fn visit_function(
    node: &Node<'_>,
    context: &mut Context<'_>,
    parent_id: Option<&str>,
    parents: &[String],
    exported: Option<bool>,
) {
    let name = node
        .child_by_field_name("name")
        .and_then(|name| text_of(name, context.content))
        .unwrap_or("default");
    let qualified = qualify(context.module, parents, name);
    let ordinal = context
        .symbols
        .iter()
        .filter(|symbol| symbol.kind == SymbolKind::Function && symbol.qualified_name == qualified)
        .count();
    let symbol = make_symbol(
        context.path,
        context.file_id,
        "typescript",
        SymbolKind::Function,
        name,
        &qualified,
        parent_id.map(str::to_string),
        *node,
        context.content,
        signature_of(*node, context.content, "body"),
        top_level_exported(exported, SymbolKind::Function),
        ordinal,
    );
    let symbol_id = symbol.symbol_id.clone();
    if let Some(name_node) = node.child_by_field_name("name") {
        context
            .declaration_ranges
            .push((name_node.start_byte(), name_node.end_byte()));
    }
    context.symbols.push(symbol);

    let mut child_parents = parents.to_vec();
    child_parents.push(name.to_string());
    if let Some(body) = node.child_by_field_name("body") {
        visit_children(
            &body,
            context,
            Scope::Function,
            Some(&symbol_id),
            Some(SymbolKind::Function),
            &child_parents,
            None,
        );
    }
}

fn visit_interface(
    node: &Node<'_>,
    context: &mut Context<'_>,
    parent_id: Option<&str>,
    parents: &[String],
    exported: Option<bool>,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let Some(name) = text_of(name_node, context.content) else {
        return;
    };
    let qualified = qualify(context.module, parents, name);
    let ordinal = context
        .symbols
        .iter()
        .filter(|symbol| symbol.kind == SymbolKind::Interface && symbol.qualified_name == qualified)
        .count();
    let symbol = make_symbol(
        context.path,
        context.file_id,
        "typescript",
        SymbolKind::Interface,
        name,
        &qualified,
        parent_id.map(str::to_string),
        *node,
        context.content,
        signature_of(*node, context.content, "body"),
        top_level_exported(exported, SymbolKind::Interface),
        ordinal,
    );
    let symbol_id = symbol.symbol_id.clone();
    context
        .declaration_ranges
        .push((name_node.start_byte(), name_node.end_byte()));
    context.symbols.push(symbol);

    let mut child_parents = parents.to_vec();
    child_parents.push(name.to_string());
    if let Some(body) = node.child_by_field_name("body") {
        visit_children(
            &body,
            context,
            Scope::InterfaceBody,
            Some(&symbol_id),
            Some(SymbolKind::Interface),
            &child_parents,
            None,
        );
    }
}

fn visit_type(
    node: &Node<'_>,
    context: &mut Context<'_>,
    parent_id: Option<&str>,
    parents: &[String],
    exported: Option<bool>,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let Some(name) = text_of(name_node, context.content) else {
        return;
    };
    let qualified = qualify(context.module, parents, name);
    let ordinal = context
        .symbols
        .iter()
        .filter(|symbol| symbol.kind == SymbolKind::Type && symbol.qualified_name == qualified)
        .count();
    let symbol = make_symbol(
        context.path,
        context.file_id,
        "typescript",
        SymbolKind::Type,
        name,
        &qualified,
        parent_id.map(str::to_string),
        *node,
        context.content,
        signature_of(*node, context.content, "body"),
        top_level_exported(exported, SymbolKind::Type),
        ordinal,
    );
    context
        .declaration_ranges
        .push((name_node.start_byte(), name_node.end_byte()));
    context.symbols.push(symbol);
}

fn visit_variables(
    node: &Node<'_>,
    context: &mut Context<'_>,
    scope: Scope,
    parent_id: Option<&str>,
    parents: &[String],
    exported: Option<bool>,
) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "variable_declarator" {
            continue;
        }
        if let Some(value) = child.child_by_field_name("value") {
            if value.kind() == "call_expression" {
                let local_name = child
                    .child_by_field_name("name")
                    .and_then(|name| text_of(name, context.content))
                    .map(str::to_string);
                visit_require(&value, context, local_name.as_deref());
            }
        }
        if scope == Scope::Function {
            continue;
        }
        let Some(name_node) = child.child_by_field_name("name") else {
            continue;
        };
        if name_node.kind() != "identifier" {
            continue;
        }
        let Some(name) = text_of(name_node, context.content) else {
            continue;
        };
        let value = child.child_by_field_name("value");
        let is_function = value.is_some_and(|value| {
            matches!(
                value.kind(),
                "arrow_function" | "function_expression" | "function"
            )
        });
        let kind = if is_function {
            SymbolKind::Function
        } else {
            SymbolKind::Variable
        };
        let qualified = qualify(context.module, parents, name);
        let range_node = if is_function {
            value.unwrap_or(child)
        } else {
            name_node
        };
        let signature = if is_function {
            value.and_then(|value| signature_of(value, context.content, "body"))
        } else {
            child
                .child_by_field_name("type")
                .and_then(|type_node| {
                    slice_text(
                        context.content,
                        name_node.start_byte(),
                        type_node.end_byte(),
                    )
                })
                .map(|text| text.trim().to_string())
        };
        let symbol = make_symbol(
            context.path,
            context.file_id,
            "typescript",
            kind,
            name,
            &qualified,
            parent_id.map(str::to_string),
            range_node,
            context.content,
            signature,
            top_level_exported(exported, kind),
            context
                .symbols
                .iter()
                .filter(|symbol| symbol.kind == kind && symbol.qualified_name == qualified)
                .count(),
        );
        context
            .declaration_ranges
            .push((name_node.start_byte(), name_node.end_byte()));
        context.symbols.push(symbol);
    }
}

fn visit_method(
    node: &Node<'_>,
    context: &mut Context<'_>,
    parent_id: Option<&str>,
    parents: &[String],
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let Some(name) = text_of(name_node, context.content) else {
        return;
    };
    let qualified = qualify(context.module, parents, name);
    let ordinal = context
        .symbols
        .iter()
        .filter(|symbol| symbol.kind == SymbolKind::Method && symbol.qualified_name == qualified)
        .count();
    let symbol = make_symbol(
        context.path,
        context.file_id,
        "typescript",
        SymbolKind::Method,
        name,
        &qualified,
        parent_id.map(str::to_string),
        *node,
        context.content,
        signature_of(*node, context.content, "body"),
        None,
        ordinal,
    );
    context
        .declaration_ranges
        .push((name_node.start_byte(), name_node.end_byte()));
    context.symbols.push(symbol);
}

fn visit_field(
    node: &Node<'_>,
    context: &mut Context<'_>,
    parent_id: Option<&str>,
    parents: &[String],
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    if name_node.kind() != "property_identifier" {
        return;
    }
    let Some(name) = text_of(name_node, context.content) else {
        return;
    };
    let qualified = qualify(context.module, parents, name);
    let signature = node
        .child_by_field_name("type")
        .and_then(|type_node| {
            slice_text(
                context.content,
                name_node.start_byte(),
                type_node.end_byte(),
            )
        })
        .map(|text| text.trim().to_string());
    let symbol = make_symbol(
        context.path,
        context.file_id,
        "typescript",
        SymbolKind::Variable,
        name,
        &qualified,
        parent_id.map(str::to_string),
        *node,
        context.content,
        signature,
        None,
        context
            .symbols
            .iter()
            .filter(|symbol| {
                symbol.kind == SymbolKind::Variable && symbol.qualified_name == qualified
            })
            .count(),
    );
    context
        .declaration_ranges
        .push((name_node.start_byte(), name_node.end_byte()));
    context.symbols.push(symbol);
}

fn collect_export_bindings(node: &Node<'_>, content: &[u8], bindings: &mut Vec<ImportBinding>) {
    match node.kind() {
        "export_specifier" => {
            let name = node
                .child_by_field_name("name")
                .and_then(|name| text_of(name, content));
            let alias = node
                .child_by_field_name("alias")
                .and_then(|alias| text_of(alias, content));
            if let Some(name) = name {
                let local = alias.unwrap_or(name);
                bindings.push(ImportBinding::new(name, local, BindingKind::Named));
            }
        }
        "namespace_export" => {
            let mut cursor = node.walk();
            let identifier = node
                .named_children(&mut cursor)
                .find(|child| child.kind() == "identifier")
                .and_then(|identifier| text_of(identifier, content));
            if let Some(identifier) = identifier {
                bindings.push(ImportBinding::new("*", identifier, BindingKind::Namespace));
            }
        }
        _ => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                collect_export_bindings(&child, content, bindings);
            }
        }
    }
}

fn collect_import_bindings(node: &Node<'_>, content: &[u8], bindings: &mut Vec<ImportBinding>) {
    match node.kind() {
        "import_clause" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                match child.kind() {
                    "identifier" => {
                        if let Some(local) = text_of(child, content) {
                            bindings.push(ImportBinding::new(
                                "default",
                                local,
                                BindingKind::Default,
                            ));
                        }
                    }
                    _ => collect_import_bindings(&child, content, bindings),
                }
            }
        }
        "namespace_import" => {
            let mut cursor = node.walk();
            let local = node
                .named_children(&mut cursor)
                .find(|child| child.kind() == "identifier")
                .and_then(|child| text_of(child, content));
            if let Some(local) = local {
                bindings.push(ImportBinding::new("*", local, BindingKind::Namespace));
            }
        }
        "import_specifier" => {
            let imported = node
                .child_by_field_name("name")
                .and_then(|name| text_of(name, content));
            let alias = node
                .child_by_field_name("alias")
                .and_then(|alias| text_of(alias, content));
            if let Some(imported) = imported {
                let local = alias.unwrap_or(imported);
                bindings.push(ImportBinding::new(imported, local, BindingKind::Named));
            }
        }
        _ => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                collect_import_bindings(&child, content, bindings);
            }
        }
    }
}

fn visit_import(node: &Node<'_>, context: &mut Context<'_>) {
    let Some(source) = node.child_by_field_name("source") else {
        return;
    };
    let Some(target) = text_of(source, context.content) else {
        return;
    };
    let mut bindings = Vec::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_import_bindings(&child, context.content, &mut bindings);
    }
    push_import(
        context,
        &unquote(target),
        DependencyKind::Import,
        *node,
        bindings,
    );
}

fn visit_require(node: &Node<'_>, context: &mut Context<'_>, local: Option<&str>) {
    let Some(function) = node.child_by_field_name("function") else {
        return;
    };
    let Some(function_name) = text_of(function, context.content) else {
        return;
    };
    let kind = match function_name {
        "require" => DependencyKind::Require,
        "import" => DependencyKind::Import,
        _ => return,
    };
    let Some(arguments) = node.child_by_field_name("arguments") else {
        return;
    };
    let mut cursor = arguments.walk();
    let Some(argument) = arguments.named_children(&mut cursor).next() else {
        return;
    };
    if argument.kind() != "string" {
        return;
    }
    let Some(target) = text_of(argument, context.content) else {
        return;
    };
    let target = unquote(target);
    let bindings = local
        .map(|local| vec![ImportBinding::new("*", local, BindingKind::Module)])
        .unwrap_or_default();
    push_import(context, &target, kind, *node, bindings);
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
        "typescript",
        target,
        kind,
        node,
        context.content,
        bindings,
        ordinal,
    ));
}

fn top_level_exported(exported: Option<bool>, _kind: SymbolKind) -> Option<bool> {
    exported.or(Some(false))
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
        .find(|symbol| symbol.kind == SymbolKind::Module)
        .map(|symbol| symbol.symbol_id.clone());
    let import_locals: BTreeSet<String> = context
        .imports
        .iter()
        .flat_map(|dependency| dependency.bindings.iter())
        .filter(|binding| binding.local != "*")
        .map(|binding| binding.local.clone())
        .collect();

    let mut references = Vec::new();
    let mut name_counts: BTreeMap<String, usize> = BTreeMap::new();
    walk_reference_nodes(
        root,
        context,
        &by_name,
        &import_locals,
        module_symbol.as_deref(),
        &mut references,
        &mut name_counts,
        0,
    );
    references
}

#[allow(clippy::too_many_arguments)]
fn walk_reference_nodes(
    node: &Node<'_>,
    context: &Context<'_>,
    by_name: &BTreeMap<String, Vec<&Symbol>>,
    import_locals: &BTreeSet<String>,
    module_symbol: Option<&str>,
    references: &mut Vec<Reference>,
    name_counts: &mut BTreeMap<String, usize>,
    depth: usize,
) {
    if depth >= MAX_AST_DEPTH {
        return;
    }
    if matches!(node.kind(), "identifier" | "type_identifier")
        && is_reference_identifier(node, context)
    {
        if let Some(name) = text_of(*node, context.content) {
            let from = enclosing_symbol(node, context).or(module_symbol);
            let same_file_target = by_name
                .get(name)
                .filter(|targets| targets.len() == 1)
                .map(|targets| targets[0]);
            if let Some(target) = same_file_target {
                let count = name_counts.entry(name.to_string()).or_insert(0);
                let ordinal = *count;
                *count += 1;
                references.push(Reference {
                    reference_id: reference_id(context.path, name, ordinal),
                    file_id: context.file_id.to_string(),
                    from_symbol_id: from.map(str::to_string),
                    target_symbol_id: Some(target.symbol_id.clone()),
                    name: name.to_string(),
                    range: range_of(*node, context.content),
                    resolution: Resolution::Heuristic,
                    evidence: Evidence::tree_sitter("tree-sitter-typescript", "0.23.2"),
                });
            } else if import_locals.contains(name) {
                let count = name_counts.entry(name.to_string()).or_insert(0);
                let ordinal = *count;
                *count += 1;
                references.push(Reference {
                    reference_id: reference_id(context.path, name, ordinal),
                    file_id: context.file_id.to_string(),
                    from_symbol_id: from.map(str::to_string),
                    target_symbol_id: None,
                    name: name.to_string(),
                    range: range_of(*node, context.content),
                    resolution: Resolution::Unresolved,
                    evidence: Evidence::tree_sitter("tree-sitter-typescript", "0.23.2"),
                });
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_reference_nodes(
            &child,
            context,
            by_name,
            import_locals,
            module_symbol,
            references,
            name_counts,
            depth + 1,
        );
    }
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
    !matches!(
        parent.kind(),
        "import_clause"
            | "named_imports"
            | "import_specifier"
            | "export_specifier"
            | "import_statement"
            | "export_statement"
            | "type_parameter"
            | "type_parameters"
            | "required_parameter"
            | "optional_parameter"
            | "formal_parameters"
            | "property_identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern"
            | "labeled_statement"
            | "break_statement"
            | "continue_statement"
    )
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
    use pcara_language::TYPESCRIPT;
    use pcara_semantic::ParseStatus;

    fn parse(source: &str) -> ParseOutput {
        TypeScriptParser::new().parse(&SourceFile {
            path: "src/service.ts",
            language: &TYPESCRIPT,
            content: source.as_bytes(),
        })
    }

    #[test]
    fn extracts_classes_interfaces_types_methods_and_imports() {
        let output = parse(
            "import { User } from './models';\nexport interface Api { fetch(id: string): User; }\ntype Id = string;\nexport class Service implements Api {\n  private count: number = 0;\n  fetch(id: string): User { return makeUser(id); }\n}\nexport const makeUser = (id: string): User => ({ id });\nexport default function boot(): void {}\n",
        );
        assert_eq!(output.status, Some(ParseStatus::Parsed));
        let names: Vec<&str> = output
            .symbols
            .iter()
            .map(|symbol| symbol.name.as_str())
            .collect();
        assert!(names.contains(&"Api"));
        assert!(names.contains(&"Id"));
        assert!(names.contains(&"Service"));
        assert!(names.contains(&"fetch"));
        assert!(names.contains(&"makeUser"));
        assert!(names.contains(&"count"));
        assert!(names.contains(&"boot"));
        assert_eq!(output.imports.len(), 1);
        assert_eq!(output.imports[0].target, "./models");
        assert!(output
            .symbols
            .iter()
            .any(|symbol| symbol.name == "Service" && symbol.exported == Some(true)));
    }

    #[test]
    fn supports_tsx_grammar() {
        let output = TypeScriptParser::new().parse(&SourceFile {
            path: "src/App.tsx",
            language: &TYPESCRIPT,
            content: b"export function App(): JSX.Element { return <div>Hello</div>; }\n",
        });
        assert_eq!(output.status, Some(ParseStatus::Parsed));
        assert!(output.symbols.iter().any(|symbol| symbol.name == "App"));
    }

    #[test]
    fn reports_syntax_errors_without_panicking() {
        let output = parse("export class Broken { fetch( }\n");
        assert_eq!(output.status, Some(ParseStatus::Partial));
        assert!(!output.issues.is_empty());
    }

    #[test]
    fn extracts_require_dependencies() {
        let output = parse("const fs = require('fs');\n");
        assert_eq!(output.imports.len(), 1);
        assert_eq!(output.imports[0].kind, DependencyKind::Require);
        assert_eq!(output.imports[0].target, "fs");
        assert!(output.imports[0]
            .bindings
            .iter()
            .any(|binding| binding.local == "fs"));
    }

    #[test]
    fn preserves_named_default_and_namespace_bindings() {
        let output = parse(
            "import Default, { User as Person, Team } from './models';\nimport * as ns from './util';\n",
        );
        assert_eq!(output.imports.len(), 2);
        let models = output
            .imports
            .iter()
            .find(|dependency| dependency.target == "./models")
            .expect("models import");
        assert!(models.bindings.iter().any(|binding| {
            binding.kind == BindingKind::Default
                && binding.imported == "default"
                && binding.local == "Default"
        }));
        assert!(models.bindings.iter().any(|binding| {
            binding.kind == BindingKind::Named
                && binding.imported == "User"
                && binding.local == "Person"
        }));
        assert!(models.bindings.iter().any(|binding| {
            binding.kind == BindingKind::Named
                && binding.imported == "Team"
                && binding.local == "Team"
        }));
        let util = output
            .imports
            .iter()
            .find(|dependency| dependency.target == "./util")
            .expect("util import");
        assert!(util.bindings.iter().any(|binding| {
            binding.kind == BindingKind::Namespace
                && binding.imported == "*"
                && binding.local == "ns"
        }));
    }
}
