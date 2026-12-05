use std::collections::{BTreeMap, BTreeSet};

use pcara_language::{Parser, SourceFile};
use pcara_semantic::{
    stable_id, Dependency, DependencyKind, Evidence, ParseIssue, Reference, Resolution, Symbol,
    SymbolKind,
};
use tree_sitter::Node;

use crate::common::{
    collect_parse_issues, make_dependency, make_symbol, module_name, parse_status, qualify,
    range_of, reference_id, signature_of, source_text, text_of, MAX_AST_DEPTH,
};
use pcara_language::ParseOutput;

/// Tree-sitter based Python declaration and import extractor.
#[derive(Debug, Default)]
pub struct PythonParser;

impl PythonParser {
    pub fn new() -> Self {
        Self
    }
}

impl Parser for PythonParser {
    fn language_id(&self) -> &'static str {
        "python"
    }

    fn parse(&self, file: &SourceFile<'_>) -> ParseOutput {
        let source = match source_text(file.content) {
            Ok(source) => source,
            Err(message) => return ParseOutput::failed(message),
        };
        let _ = source;

        let mut parser = tree_sitter::Parser::new();
        if let Err(error) = parser.set_language(&tree_sitter_python::LANGUAGE.into()) {
            return ParseOutput::failed(format!("could not load Python grammar: {error}"));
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
            "python",
            SymbolKind::Module,
            &module_short,
            &module,
            None,
            root,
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

        visit_children(&root, &mut context, Scope::Module, None, &[]);
        if context.depth_exceeded {
            issues.push(ParseIssue {
                range: range_of(root),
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
    Class,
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
    parents: &[String],
) {
    if context.depth >= MAX_AST_DEPTH {
        context.depth_exceeded = true;
        return;
    }
    context.depth += 1;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        visit_node(&child, context, scope, parent_id, parents);
    }
    context.depth -= 1;
}

fn visit_node(
    node: &Node<'_>,
    context: &mut Context<'_>,
    scope: Scope,
    parent_id: Option<&str>,
    parents: &[String],
) {
    match node.kind() {
        "decorated_definition" => {
            if let Some(definition) = node.child_by_field_name("definition") {
                visit_node(&definition, context, scope, parent_id, parents);
            }
        }
        "class_definition" => visit_class(node, context, parent_id, parents),
        "function_definition" => visit_function(node, context, scope, parent_id, parents),
        "import_statement" => visit_import(node, context),
        "import_from_statement" => visit_from_import(node, context),
        "assignment" => visit_assignment(node, context, scope, parent_id, parents),
        _ => visit_children(node, context, scope, parent_id, parents),
    }
}

fn visit_class(
    node: &Node<'_>,
    context: &mut Context<'_>,
    parent_id: Option<&str>,
    parents: &[String],
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        visit_children(node, context, Scope::Class, parent_id, parents);
        return;
    };
    let Some(name) = text_of(name_node, context.content) else {
        return;
    };
    let qualified = qualify(context.module, parents, name);
    let ordinal = context
        .symbols
        .iter()
        .filter(|symbol| symbol.kind == SymbolKind::Class && symbol.qualified_name == qualified)
        .count();
    let symbol = make_symbol(
        context.path,
        context.file_id,
        "python",
        SymbolKind::Class,
        name,
        &qualified,
        parent_id.map(str::to_string),
        *node,
        signature_of(*node, context.content, "body"),
        None,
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
            Scope::Class,
            Some(&symbol_id),
            &child_parents,
        );
    }
}

fn visit_function(
    node: &Node<'_>,
    context: &mut Context<'_>,
    scope: Scope,
    parent_id: Option<&str>,
    parents: &[String],
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        visit_children(node, context, Scope::Function, parent_id, parents);
        return;
    };
    let Some(name) = text_of(name_node, context.content) else {
        return;
    };
    let kind = if scope == Scope::Class {
        SymbolKind::Method
    } else {
        SymbolKind::Function
    };
    let qualified = qualify(context.module, parents, name);
    let ordinal = context
        .symbols
        .iter()
        .filter(|symbol| symbol.kind == kind && symbol.qualified_name == qualified)
        .count();
    let symbol = make_symbol(
        context.path,
        context.file_id,
        "python",
        kind,
        name,
        &qualified,
        parent_id.map(str::to_string),
        *node,
        signature_of(*node, context.content, "body"),
        None,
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
            Scope::Function,
            Some(&symbol_id),
            &child_parents,
        );
    }
}

fn visit_assignment(
    node: &Node<'_>,
    context: &mut Context<'_>,
    scope: Scope,
    parent_id: Option<&str>,
    parents: &[String],
) {
    if scope == Scope::Function {
        return;
    }
    let Some(left) = node.child_by_field_name("left") else {
        return;
    };
    if left.kind() != "identifier" {
        return;
    }
    let Some(name) = text_of(left, context.content) else {
        return;
    };
    let qualified = qualify(context.module, parents, name);
    let signature = node
        .child_by_field_name("type")
        .and_then(|type_node| {
            context
                .content
                .get(left.start_byte()..type_node.end_byte())
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
        })
        .map(|text| text.trim().to_string());
    let ordinal = context
        .symbols
        .iter()
        .filter(|symbol| symbol.kind == SymbolKind::Variable && symbol.qualified_name == qualified)
        .count();
    let symbol = make_symbol(
        context.path,
        context.file_id,
        "python",
        SymbolKind::Variable,
        name,
        &qualified,
        parent_id.map(str::to_string),
        left,
        signature,
        None,
        ordinal,
    );
    context
        .declaration_ranges
        .push((left.start_byte(), left.end_byte()));
    context.symbols.push(symbol);
}

fn visit_import(node: &Node<'_>, context: &mut Context<'_>) {
    let mut cursor = node.walk();
    let mut found = false;
    for child in node.named_children(&mut cursor) {
        let target = match child.kind() {
            "dotted_name" => text_of(child, context.content).map(str::to_string),
            "aliased_import" => child
                .child_by_field_name("name")
                .and_then(|name| text_of(name, context.content))
                .map(str::to_string),
            _ => None,
        };
        if let Some(target) = target {
            push_import(context, &target, DependencyKind::Import, *node);
            found = true;
        }
    }
    if !found {
        if let Some(text) = text_of(*node, context.content) {
            if let Some(target) = text.trim().strip_prefix("import ") {
                push_import(context, target.trim(), DependencyKind::Import, *node);
            }
        }
    }
}

fn visit_from_import(node: &Node<'_>, context: &mut Context<'_>) {
    let target = node
        .child_by_field_name("module_name")
        .and_then(|module| text_of(module, context.content))
        .or_else(|| {
            let mut cursor = node.walk();
            let found = node.named_children(&mut cursor).find_map(|child| {
                if matches!(child.kind(), "dotted_name" | "relative_import") {
                    text_of(child, context.content)
                } else {
                    None
                }
            });
            found
        });
    if let Some(target) = target {
        push_import(context, target, DependencyKind::Import, *node);
    }
}

fn push_import(context: &mut Context<'_>, target: &str, kind: DependencyKind, node: Node<'_>) {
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
        "python",
        target,
        kind,
        node,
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
        .find(|symbol| symbol.kind == SymbolKind::Module)
        .map(|symbol| symbol.symbol_id.clone());

    let mut references = Vec::new();
    let mut name_counts: BTreeMap<String, usize> = BTreeMap::new();
    walk_reference_nodes(
        root,
        context,
        &by_name,
        module_symbol.as_deref(),
        &mut references,
        &mut name_counts,
        0,
    );
    references
}

fn walk_reference_nodes(
    node: &Node<'_>,
    context: &Context<'_>,
    by_name: &BTreeMap<String, Vec<&Symbol>>,
    module_symbol: Option<&str>,
    references: &mut Vec<Reference>,
    name_counts: &mut BTreeMap<String, usize>,
    depth: usize,
) {
    if depth >= MAX_AST_DEPTH {
        return;
    }
    if node.kind() == "identifier" && is_reference_identifier(node, context) {
        if let Some(name) = text_of(*node, context.content) {
            if let Some(targets) = by_name.get(name) {
                if targets.len() == 1 {
                    let target = targets[0];
                    let from = enclosing_symbol(node, context).or(module_symbol);
                    let count = name_counts.entry(name.to_string()).or_insert(0);
                    let ordinal = *count;
                    *count += 1;
                    references.push(Reference {
                        reference_id: reference_id(context.path, name, ordinal),
                        file_id: context.file_id.to_string(),
                        from_symbol_id: from.map(str::to_string),
                        target_symbol_id: Some(target.symbol_id.clone()),
                        name: name.to_string(),
                        range: range_of(*node),
                        resolution: Resolution::Heuristic,
                        evidence: Evidence::tree_sitter("tree-sitter-python", "0.25.0"),
                    });
                }
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_reference_nodes(
            &child,
            context,
            by_name,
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
    match parent.kind() {
        "attribute" => parent
            .child_by_field_name("attribute")
            .is_none_or(|attribute| attribute.start_byte() != start),
        "keyword_argument" => parent
            .child_by_field_name("name")
            .is_none_or(|name| name.start_byte() != start),
        "parameters"
        | "typed_parameter"
        | "default_parameter"
        | "typed_default_parameter"
        | "lambda_parameters"
        | "dotted_name"
        | "aliased_import"
        | "import_statement"
        | "import_from_statement"
        | "relative_import"
        | "global_statement"
        | "nonlocal_statement" => false,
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
    use pcara_language::PYTHON;
    use pcara_semantic::ParseStatus;

    fn parse(source: &str) -> ParseOutput {
        PythonParser::new().parse(&SourceFile {
            path: "pkg/service.py",
            language: &PYTHON,
            content: source.as_bytes(),
        })
    }

    #[test]
    fn extracts_module_class_methods_functions_and_imports() {
        let output = parse(
            "import os\nfrom .models import User\n\nCONFIG = 1\n\nclass Service:\n    def run(self):\n        return helper()\n\ndef helper():\n    return 1\n",
        );
        assert_eq!(output.status, Some(ParseStatus::Parsed));
        let names: Vec<&str> = output
            .symbols
            .iter()
            .map(|symbol| symbol.name.as_str())
            .collect();
        assert!(names.contains(&"service"));
        assert!(names.contains(&"Service"));
        assert!(names.contains(&"run"));
        assert!(names.contains(&"helper"));
        assert!(names.contains(&"CONFIG"));
        assert_eq!(output.imports.len(), 2);
        let targets: Vec<&str> = output
            .imports
            .iter()
            .map(|dependency| dependency.target.as_str())
            .collect();
        assert!(targets.contains(&"os"));
        assert!(targets.contains(&".models"));
    }

    #[test]
    fn reports_syntax_errors_without_panicking() {
        let output = parse("def broken(:\n    pass\n");
        assert_eq!(output.status, Some(ParseStatus::Partial));
        assert!(!output.issues.is_empty());
    }

    #[test]
    fn rejects_invalid_utf8() {
        let output = PythonParser::new().parse(&SourceFile {
            path: "bad.py",
            language: &PYTHON,
            content: &[0xff, 0xfe, 0x00],
        });
        assert_eq!(output.status, Some(ParseStatus::Failed));
        assert!(output.fatal_error.is_some());
    }
}
