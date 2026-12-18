use std::collections::{BTreeMap, BTreeSet};

use pcara_language::{ParseOutput, Parser, SourceFile};
use pcara_semantic::{
    stable_id, BindingKind, Dependency, DependencyKind, Evidence, ImportBinding, ParseIssue,
    Reference, Resolution, Symbol, SymbolKind,
};
use tree_sitter::Node;

use crate::common::{
    collect_parse_issues, compact, make_dependency, make_symbol, module_name, parse_status,
    parser_name, parser_version, qualify, range_of, reference_id, slice_text, source_text, text_of,
    unquote, MAX_AST_DEPTH,
};

const LANGUAGE: &str = "solidity";

/// Tree-sitter based Solidity declaration and import extractor.
///
/// Syntax only: inheritance is not linearised, overloads are not resolved,
/// import remappings are not applied and inline assembly is not analysed.
#[derive(Debug, Default)]
pub struct SolidityParser;

impl SolidityParser {
    pub fn new() -> Self {
        Self
    }
}

impl Parser for SolidityParser {
    fn language_id(&self) -> &'static str {
        LANGUAGE
    }

    fn parse(&self, file: &SourceFile<'_>) -> ParseOutput {
        if let Err(message) = source_text(file.content) {
            return ParseOutput::failed(message);
        }

        let mut parser = tree_sitter::Parser::new();
        if let Err(error) = parser.set_language(&tree_sitter_solidity::LANGUAGE.into()) {
            return ParseOutput::failed(format!("could not load Solidity grammar: {error}"));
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
            depth: 0,
            depth_exceeded: false,
        };

        visit_children(&root, &mut context, Scope::File, None, &[]);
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// File level: free functions, constants, errors and type declarations.
    File,
    /// A contract or library body.
    Contract,
    /// An interface body, where functions are implicitly external.
    Interface,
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
    let member_kind = if scope == Scope::File {
        SymbolKind::Function
    } else {
        SymbolKind::Method
    };
    match node.kind() {
        "contract_declaration" | "library_declaration" => {
            visit_container(node, context, SymbolKind::Class, parent_id, parents);
        }
        "interface_declaration" => {
            visit_container(node, context, SymbolKind::Interface, parent_id, parents);
        }
        "function_definition" => {
            declare(node, context, member_kind, scope, parent_id, parents, None);
        }
        "constructor_definition" => {
            declare(
                node,
                context,
                SymbolKind::Method,
                scope,
                parent_id,
                parents,
                Some("constructor"),
            );
        }
        "fallback_receive_definition" => {
            let name = node
                .child(0)
                .and_then(|keyword| text_of(keyword, context.content))
                .filter(|keyword| matches!(*keyword, "fallback" | "receive"))
                .unwrap_or("fallback");
            declare(
                node,
                context,
                SymbolKind::Method,
                scope,
                parent_id,
                parents,
                Some(name),
            );
        }
        "modifier_definition" | "event_definition" | "error_declaration" => {
            declare(
                node,
                context,
                SymbolKind::Other,
                scope,
                parent_id,
                parents,
                None,
            );
        }
        "state_variable_declaration" | "constant_variable_declaration" => {
            declare(
                node,
                context,
                SymbolKind::Variable,
                scope,
                parent_id,
                parents,
                None,
            );
        }
        "struct_declaration" | "enum_declaration" | "user_defined_type_definition" => {
            declare(
                node,
                context,
                SymbolKind::Type,
                scope,
                parent_id,
                parents,
                None,
            );
        }
        "import_directive" => {
            if let Some(source) = node
                .child_by_field_name("source")
                .and_then(|source| text_of(source, context.content))
            {
                let target = unquote(source);
                if !target.is_empty() {
                    let bindings = import_bindings(node, context.content);
                    push_import(context, &target, *node, bindings);
                }
            }
        }
        "pragma_directive" | "using_directive" | "comment" => {}
        _ => visit_children(node, context, scope, parent_id, parents),
    }
}

/// A contract, library or interface, then its members.
fn visit_container(
    node: &Node<'_>,
    context: &mut Context<'_>,
    kind: SymbolKind,
    parent_id: Option<&str>,
    parents: &[String],
) {
    let Some(symbol_id) = declare(node, context, kind, Scope::File, parent_id, parents, None)
    else {
        return;
    };
    let Some(name) = node
        .child_by_field_name("name")
        .and_then(|name| text_of(name, context.content))
    else {
        return;
    };
    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    let scope = if kind == SymbolKind::Interface {
        Scope::Interface
    } else {
        Scope::Contract
    };
    let mut child_parents = parents.to_vec();
    child_parents.push(name.to_string());
    visit_children(&body, context, scope, Some(&symbol_id), &child_parents);
}

/// Record one declaration. `fixed_name` names declarations that have no
/// name of their own (`constructor`, `fallback`, `receive`).
fn declare(
    node: &Node<'_>,
    context: &mut Context<'_>,
    kind: SymbolKind,
    scope: Scope,
    parent_id: Option<&str>,
    parents: &[String],
    fixed_name: Option<&str>,
) -> Option<String> {
    let name_node = node.child_by_field_name("name");
    let name = match fixed_name {
        Some(name) => name,
        None => text_of(name_node?, context.content)?,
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
        LANGUAGE,
        kind,
        name,
        &qualified,
        parent_id.map(str::to_string),
        *node,
        context.content,
        declaration_signature(node, context.content),
        visibility(node, kind, scope, context.content),
        ordinal,
    );
    let symbol_id = symbol.symbol_id.clone();
    if let Some(name_node) = name_node {
        context
            .declaration_ranges
            .push((name_node.start_byte(), name_node.end_byte()));
    }
    context.symbols.push(symbol);
    Some(symbol_id)
}

/// Source text of a declaration up to its body or initial value.
fn declaration_signature(node: &Node<'_>, content: &[u8]) -> Option<String> {
    let end = ["body", "value"]
        .into_iter()
        .find_map(|field| node.child_by_field_name(field))
        .map(|stop| stop.start_byte())
        .unwrap_or_else(|| node.end_byte());
    let text = slice_text(content, node.start_byte(), end)?;
    let text = compact(
        text.trim()
            .trim_end_matches(';')
            .trim_end_matches('=')
            .trim(),
    );
    (!text.is_empty()).then_some(text)
}

/// `Some(true)` for `public` or `external`, `Some(false)` for `internal` or
/// `private` (and for state variables without a keyword, which default to
/// internal), `None` where Solidity has no visibility.
fn visibility(node: &Node<'_>, kind: SymbolKind, scope: Scope, content: &[u8]) -> Option<bool> {
    if !matches!(
        kind,
        SymbolKind::Function | SymbolKind::Method | SymbolKind::Variable
    ) {
        return None;
    }
    let mut cursor = node.walk();
    let keyword = node
        .children(&mut cursor)
        .find(|child| child.kind() == "visibility")
        .and_then(|child| text_of(child, content));
    match keyword {
        Some("public" | "external") => Some(true),
        Some(_) => Some(false),
        None if node.kind() == "constructor_definition" => None,
        None if scope == Scope::Interface => Some(true),
        None if node.kind() == "state_variable_declaration" => Some(false),
        None => None,
    }
}

/// Names an import directive binds. `import "x.sol";` makes every global
/// name of the file visible, so it is a wildcard; `import * as X from` and
/// `import "x" as X` bind a namespace.
fn import_bindings(node: &Node<'_>, content: &[u8]) -> Vec<ImportBinding> {
    let mut bindings = Vec::new();
    let mut pending: Option<&str> = None;
    let mut cursor = node.walk();
    if cursor.goto_first_child() {
        loop {
            let child = cursor.node();
            match cursor.field_name() {
                Some("import_name") => {
                    if let Some(name) = pending.take() {
                        bindings.push(ImportBinding::new(name, name, BindingKind::Named));
                    }
                    pending = text_of(child, content);
                }
                Some("alias") => {
                    if let Some(alias) = text_of(child, content) {
                        match pending.take() {
                            Some(name) => {
                                bindings.push(ImportBinding::new(name, alias, BindingKind::Named));
                            }
                            None => {
                                bindings.push(ImportBinding::new(
                                    "*",
                                    alias,
                                    BindingKind::Namespace,
                                ));
                            }
                        }
                    }
                }
                _ => {}
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    if let Some(name) = pending {
        bindings.push(ImportBinding::new(name, name, BindingKind::Named));
    }
    if bindings.is_empty() {
        bindings.push(ImportBinding::new("*", "*", BindingKind::Wildcard));
    }
    bindings
}

fn push_import(
    context: &mut Context<'_>,
    target: &str,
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
        .filter(|dependency| dependency.target == target)
        .count();
    context.imports.push(make_dependency(
        context.path,
        context.file_id,
        LANGUAGE,
        target,
        DependencyKind::Import,
        node,
        context.content,
        bindings,
        ordinal,
    ));
}

fn collect_references(root: &Node<'_>, context: &Context<'_>) -> Vec<Reference> {
    let mut by_name: BTreeMap<&str, Vec<&Symbol>> = BTreeMap::new();
    for symbol in &context.symbols {
        if symbol.kind != SymbolKind::Module {
            by_name
                .entry(symbol.name.as_str())
                .or_default()
                .push(symbol);
        }
    }
    let module_symbol = context
        .symbols
        .iter()
        .find(|symbol| symbol.kind == SymbolKind::Module)
        .map(|symbol| symbol.symbol_id.as_str());

    // Names an import binds are emitted unresolved and resolved across files
    // after the scan. Names a wildcard import might bring in are not guessed.
    let import_locals: BTreeSet<&str> = context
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
        if depth >= MAX_AST_DEPTH || matches!(node.kind(), "import_directive" | "pragma_directive")
        {
            continue;
        }
        if node.kind() == "identifier" && is_reference_identifier(&node, context) {
            if let Some(name) = text_of(node, context.content) {
                let target = match by_name.get(name).map(Vec::as_slice) {
                    Some([target]) => Some((Some(target.symbol_id.clone()), Resolution::Heuristic)),
                    Some(_) => None,
                    None if import_locals.contains(name) => Some((None, Resolution::Unresolved)),
                    None => None,
                };
                if let Some((target_symbol_id, resolution)) = target {
                    let from = enclosing_symbol(&node, context).or(module_symbol);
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
            .is_some_and(|child| child.id() == node.id())
    };
    match parent.kind() {
        "member_expression" => !is_field("property"),
        "parameter"
        | "variable_declaration"
        | "event_parameter"
        | "error_parameter"
        | "struct_member" => !is_field("name"),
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
    use pcara_language::SOLIDITY;
    use pcara_semantic::ParseStatus;

    fn parse(source: &str) -> ParseOutput {
        SolidityParser::new().parse(&SourceFile {
            path: "contracts/Vault.sol",
            language: &SOLIDITY,
            content: source.as_bytes(),
        })
    }

    fn symbols<'a>(output: &'a ParseOutput, qualified: &str) -> Vec<&'a Symbol> {
        output
            .symbols
            .iter()
            .filter(|symbol| symbol.qualified_name == qualified)
            .collect()
    }

    fn symbol<'a>(output: &'a ParseOutput, qualified: &str) -> &'a Symbol {
        symbols(output, qualified)
            .first()
            .copied()
            .unwrap_or_else(|| panic!("missing symbol {qualified}"))
    }

    const SAMPLE: &str = r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./IERC20.sol";
import {Ownable, Math as M} from "../lib/Ownable.sol";
import * as Lib from "./Lib.sol";

uint256 constant FEE = 30;
error Unauthorized(address caller);

interface IVault {
    function deposit(uint256 amount) external payable returns (uint256);
    function total() view returns (uint256);
}

library SafeAdd {
    function add(uint256 a, uint256 b) internal pure returns (uint256) { return a + b; }
}

contract Vault is Ownable, IVault {
    using SafeAdd for uint256;

    uint256 public totalSupply;
    mapping(address => uint256) balances;
    address private immutable treasury = address(0);

    event Deposited(address indexed who, uint256 amount);
    struct Position { uint256 amount; }
    enum State { Open, Closed }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor(address initialOwner) Ownable(initialOwner) {}

    receive() external payable {}
    fallback() external {}

    function deposit(uint256 amount) external payable onlyOwner returns (uint256) {
        if (amount > FEE) revert Unauthorized(msg.sender);
        balances[msg.sender] = balances[msg.sender].add(amount);
        totalSupply += amount;
        emit Deposited(msg.sender, amount);
        return amount;
    }

    function deposit(uint256 amount, address to) public returns (uint256) {
        return amount;
    }

    function total() public view returns (uint256) { return totalSupply; }
}
"#;

    #[test]
    fn extracts_contracts_members_and_visibility() {
        let output = parse(SAMPLE);
        assert_eq!(
            output.status,
            Some(ParseStatus::Parsed),
            "{:?}",
            output.issues
        );

        assert_eq!(symbol(&output, "contracts.Vault").kind, SymbolKind::Module);
        let vault = symbol(&output, "contracts.Vault.Vault");
        assert_eq!(vault.kind, SymbolKind::Class);
        assert_eq!(
            vault.signature.as_deref(),
            Some("contract Vault is Ownable, IVault")
        );
        assert_eq!(
            symbol(&output, "contracts.Vault.SafeAdd").kind,
            SymbolKind::Class
        );
        assert_eq!(
            symbol(&output, "contracts.Vault.IVault").kind,
            SymbolKind::Interface
        );

        let interface_total = symbol(&output, "contracts.Vault.IVault.total");
        assert_eq!(interface_total.kind, SymbolKind::Method);
        assert_eq!(
            interface_total.exported,
            Some(true),
            "interface members are external"
        );

        let deposits = symbols(&output, "contracts.Vault.Vault.deposit");
        assert_eq!(deposits.len(), 2, "overloads keep separate symbols");
        assert_ne!(deposits[0].symbol_id, deposits[1].symbol_id);
        assert!(deposits
            .iter()
            .all(|symbol| symbol.kind == SymbolKind::Method));
        assert!(deposits
            .iter()
            .all(|symbol| symbol.parent_symbol_id.as_ref() == Some(&vault.symbol_id)));

        assert_eq!(
            symbol(&output, "contracts.Vault.SafeAdd.add").exported,
            Some(false)
        );
        assert_eq!(
            symbol(&output, "contracts.Vault.Vault.constructor").kind,
            SymbolKind::Method
        );
        assert_eq!(
            symbol(&output, "contracts.Vault.Vault.receive").exported,
            Some(true)
        );
        assert_eq!(
            symbol(&output, "contracts.Vault.Vault.fallback").kind,
            SymbolKind::Method
        );

        let modifier = symbol(&output, "contracts.Vault.Vault.onlyOwner");
        assert_eq!(modifier.kind, SymbolKind::Other);
        assert_eq!(modifier.signature.as_deref(), Some("modifier onlyOwner()"));
        let event = symbol(&output, "contracts.Vault.Vault.Deposited");
        assert_eq!(event.kind, SymbolKind::Other);
        assert_eq!(
            event.signature.as_deref(),
            Some("event Deposited(address indexed who, uint256 amount)")
        );
        assert_eq!(
            symbol(&output, "contracts.Vault.Unauthorized").kind,
            SymbolKind::Other
        );

        let supply = symbol(&output, "contracts.Vault.Vault.totalSupply");
        assert_eq!(supply.kind, SymbolKind::Variable);
        assert_eq!(supply.exported, Some(true));
        assert_eq!(
            symbol(&output, "contracts.Vault.Vault.balances").exported,
            Some(false)
        );
        let treasury = symbol(&output, "contracts.Vault.Vault.treasury");
        assert_eq!(treasury.exported, Some(false));
        assert_eq!(
            treasury.signature.as_deref(),
            Some("address private immutable treasury")
        );
        let fee = symbol(&output, "contracts.Vault.FEE");
        assert_eq!(fee.kind, SymbolKind::Variable);
        assert_eq!(fee.exported, None);

        assert_eq!(
            symbol(&output, "contracts.Vault.Vault.Position").kind,
            SymbolKind::Type
        );
        assert_eq!(
            symbol(&output, "contracts.Vault.Vault.State").kind,
            SymbolKind::Type
        );
    }

    #[test]
    fn records_one_import_per_directive() {
        let output = parse(SAMPLE);
        let targets: Vec<&str> = output
            .imports
            .iter()
            .map(|dependency| dependency.target.as_str())
            .collect();
        assert_eq!(
            targets,
            vec!["./IERC20.sol", "../lib/Ownable.sol", "./Lib.sol"]
        );
        assert!(output
            .imports
            .iter()
            .all(|dependency| dependency.kind == DependencyKind::Import));
    }

    #[test]
    fn references_skip_declarations_members_and_imports() {
        let output = parse(SAMPLE);
        let names: BTreeSet<&str> = output
            .references
            .iter()
            .map(|reference| reference.name.as_str())
            .collect();
        for expected in [
            "FEE",
            "Unauthorized",
            "Deposited",
            "IVault",
            "SafeAdd",
            "onlyOwner",
        ] {
            assert!(names.contains(expected), "missing {expected} in {names:?}");
        }
        assert!(!names.contains("add"), "member access is not a reference");
        assert!(!names.contains("deposit"), "overloaded names are ambiguous");
        // Imported names are not declared here, so they are left unresolved
        // for the cross-file pass instead of being matched in this file.
        let ownable: Vec<_> = output
            .references
            .iter()
            .filter(|reference| reference.name == "Ownable")
            .collect();
        assert!(!ownable.is_empty(), "{names:?}");
        assert!(ownable.iter().all(|reference| {
            reference.resolution == Resolution::Unresolved && reference.target_symbol_id.is_none()
        }));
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
    fn records_named_alias_namespace_and_wildcard_bindings() {
        use BindingKind::*;
        let output = parse(
            "pragma solidity ^0.8.0;\nimport \"./Vault.sol\";\nimport { IVault, SafeMath as SM } from \"./lib.sol\";\nimport \"./Fees.sol\" as Fees;\nimport * as All from \"./All.sol\";\n",
        );
        assert_eq!(
            binding_summary(&output),
            vec![
                b(Wildcard, "*", "*"),
                b(Named, "IVault", "IVault"),
                b(Named, "SM", "SafeMath"),
                b(Namespace, "Fees", "*"),
                b(Namespace, "All", "*"),
            ]
        );
    }

    #[test]
    fn reports_syntax_errors_without_panicking() {
        let output = parse("contract Broken { function f( external {}\n");
        assert_eq!(output.status, Some(ParseStatus::Partial));
        assert!(!output.issues.is_empty());
    }

    #[test]
    fn rejects_invalid_utf8() {
        let output = SolidityParser::new().parse(&SourceFile {
            path: "bad.sol",
            language: &SOLIDITY,
            content: &[0xff, 0xfe, 0x00],
        });
        assert_eq!(output.status, Some(ParseStatus::Failed));
        assert!(output.fatal_error.is_some());
    }
}
