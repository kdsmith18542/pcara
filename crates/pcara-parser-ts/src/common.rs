use pcara_semantic::{
    stable_id, Dependency, DependencyKind, Evidence, ImportBinding, ParseIssue, ParseStatus,
    SourceRange, Symbol, SymbolKind,
};
use tree_sitter::Node;

/// Maximum syntax-tree depth the extractors will walk. Deeper input is marked
/// as partial instead of risking stack exhaustion on hostile source.
pub(crate) const MAX_AST_DEPTH: usize = 512;

/// Convert a Tree-sitter node to the published 1-based range. Tree-sitter
/// columns are byte offsets; the contract uses 1-based Unicode character
/// columns, so columns are recomputed from the source bytes.
pub(crate) fn range_of(node: Node<'_>, content: &[u8]) -> SourceRange {
    let start = node.start_position();
    let end = node.end_position();
    SourceRange::new(
        start.row as u32 + 1,
        character_column(content, node.start_byte()),
        end.row as u32 + 1,
        character_column(content, node.end_byte()),
        node.start_byte() as u64,
        node.end_byte() as u64,
    )
}

pub(crate) fn character_column(content: &[u8], byte_offset: usize) -> u32 {
    let offset = byte_offset.min(content.len());
    let line_start = content[..offset]
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map(|index| index + 1)
        .unwrap_or(0);
    1 + String::from_utf8_lossy(&content[line_start..offset])
        .chars()
        .count() as u32
}

pub(crate) fn text_of<'a>(node: Node<'_>, content: &'a [u8]) -> Option<&'a str> {
    node.utf8_text(content).ok()
}

pub(crate) fn slice_text(content: &[u8], start: usize, end: usize) -> Option<&str> {
    content
        .get(start..end)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
}

/// Reject non-UTF-8 and NUL-containing source before parsing. Tree-sitter can
/// technically parse arbitrary bytes, but the contract and all downstream
/// consumers are UTF-8; failing closed is safer than emitting mangled ranges.
pub(crate) fn source_text(content: &[u8]) -> Result<&str, String> {
    if content.contains(&0) {
        return Err("binary content (NUL byte found)".to_string());
    }
    std::str::from_utf8(content).map_err(|error| format!("source is not valid UTF-8: {error}"))
}

pub(crate) fn collect_parse_issues(root: Node<'_>, content: &[u8]) -> Vec<ParseIssue> {
    let mut issues = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if issues.len() >= 50 {
            break;
        }
        if node.is_error() {
            let preview = text_of(node, content)
                .unwrap_or("")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let preview = truncate(&preview, 60);
            issues.push(ParseIssue {
                range: range_of(node, content),
                message: if preview.is_empty() {
                    "unexpected syntax".to_string()
                } else {
                    format!("unexpected syntax near '{preview}'")
                },
            });
            continue;
        }
        if node.is_missing() {
            issues.push(ParseIssue {
                range: range_of(node, content),
                message: format!("missing syntax node: {}", node.kind()),
            });
            continue;
        }
        let mut cursor = node.walk();
        let mut children: Vec<Node<'_>> = node.children(&mut cursor).collect();
        children.reverse();
        stack.extend(children);
    }
    if issues.is_empty() && root.has_error() {
        issues.push(ParseIssue {
            range: range_of(root, content),
            message: "parser reported an unspecified syntax error".to_string(),
        });
    }
    issues
}

pub(crate) fn parse_status(has_error: bool, issues: &[ParseIssue]) -> ParseStatus {
    if has_error || !issues.is_empty() {
        ParseStatus::Partial
    } else {
        ParseStatus::Parsed
    }
}

fn truncate(value: &str, max_chars: usize) -> String {
    let mut result: String = value.chars().take(max_chars).collect();
    if value.chars().count() > max_chars {
        result.push('…');
    }
    result
}

/// Dotted module name for a repository-relative path.
pub(crate) fn module_name(path: &str) -> String {
    let lower = path.to_ascii_lowercase();
    let extension_len = if lower.ends_with(".tsx") || lower.ends_with(".sol") {
        4
    } else if lower.ends_with(".ts") || lower.ends_with(".py") || lower.ends_with(".rs") {
        3
    } else {
        0
    };
    let without_extension = &path[..path.len() - extension_len];
    let dotted = without_extension.replace('/', ".");
    let is_rust = lower.ends_with(".rs");
    if let Some(parent) = dotted.strip_suffix(".__init__") {
        parent.to_string()
    } else if let Some(parent) = dotted.strip_suffix(".mod").filter(|_| is_rust) {
        parent.to_string()
    } else if dotted == "__init__" {
        "module".to_string()
    } else {
        dotted
    }
}

pub(crate) fn qualify(module: &str, parents: &[String], name: &str) -> String {
    if parents.is_empty() {
        format!("{module}.{name}")
    } else {
        format!("{module}.{}.{name}", parents.join("."))
    }
}

pub(crate) fn symbol_id(
    path: &str,
    kind: SymbolKind,
    qualified_name: &str,
    ordinal: usize,
) -> String {
    stable_id(
        "symbol",
        &[path, kind.as_str(), qualified_name, &ordinal.to_string()],
    )
}

pub(crate) fn dependency_id(
    path: &str,
    kind: DependencyKind,
    target: &str,
    ordinal: usize,
) -> String {
    stable_id("dep", &[path, kind.as_str(), target, &ordinal.to_string()])
}

pub(crate) fn reference_id(path: &str, name: &str, ordinal: usize) -> String {
    stable_id("ref", &[path, name, &ordinal.to_string()])
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn make_symbol(
    path: &str,
    file_id: &str,
    language: &str,
    kind: SymbolKind,
    name: &str,
    qualified_name: &str,
    parent_symbol_id: Option<String>,
    node: Node<'_>,
    content: &[u8],
    signature: Option<String>,
    exported: Option<bool>,
    ordinal: usize,
) -> Symbol {
    Symbol {
        symbol_id: symbol_id(path, kind, qualified_name, ordinal),
        file_id: file_id.to_string(),
        language: language.to_string(),
        kind,
        name: name.to_string(),
        qualified_name: qualified_name.to_string(),
        parent_symbol_id,
        range: range_of(node, content),
        signature,
        exported,
        evidence: Evidence::tree_sitter(parser_name(language), parser_version(language)),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn make_dependency(
    path: &str,
    file_id: &str,
    language: &str,
    target: &str,
    kind: DependencyKind,
    node: Node<'_>,
    content: &[u8],
    bindings: Vec<ImportBinding>,
    ordinal: usize,
) -> Dependency {
    Dependency {
        dependency_id: dependency_id(path, kind, target, ordinal),
        source_file_id: file_id.to_string(),
        target: target.to_string(),
        target_file_id: None,
        kind,
        range: range_of(node, content),
        resolution: pcara_semantic::Resolution::Unresolved,
        bindings,
        evidence: Evidence::tree_sitter(parser_name(language), parser_version(language)),
    }
}

pub(crate) fn parser_name(language: &str) -> &'static str {
    match language {
        "python" => "tree-sitter-python",
        "typescript" => "tree-sitter-typescript",
        "rust" => "tree-sitter-rust",
        "solidity" => "tree-sitter-solidity",
        _ => "tree-sitter",
    }
}

pub(crate) fn parser_version(language: &str) -> &'static str {
    match language {
        "python" => "0.25.0",
        "typescript" => "0.23.2",
        "rust" => "0.24.2",
        "solidity" => "1.2.13",
        _ => "unknown",
    }
}

/// Signature text from the node start to the start of its body field, falling
/// back to the first line of the node. Kept as source text, never synthesized.
pub(crate) fn signature_of(node: Node<'_>, content: &[u8], body_field: &str) -> Option<String> {
    let end = node
        .child_by_field_name(body_field)
        .map(|body| body.start_byte())
        .unwrap_or_else(|| {
            let text = text_of(node, content).unwrap_or("");
            let first_line = text.lines().next().unwrap_or("");
            node.start_byte() + first_line.len()
        });
    let signature = slice_text(content, node.start_byte(), end)?;
    let signature = signature.trim();
    if signature.is_empty() {
        None
    } else {
        Some(signature.to_string())
    }
}

/// Collapse whitespace so the same path written over several lines yields
/// the same text: `std :: io` and `std::io` both become `std::io`.
pub(crate) fn compact(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace(" ::", "::")
        .replace(":: ", "::")
        .replace("< ", "<")
        .replace(" >", ">")
        .replace(" ,", ",")
}

pub(crate) fn unquote(value: &str) -> String {
    let trimmed = value.trim();
    let without_quotes = if (trimmed.starts_with('\'') && trimmed.ends_with('\''))
        || (trimmed.starts_with('"') && trimmed.ends_with('"'))
        || (trimmed.starts_with('`') && trimmed.ends_with('`'))
    {
        &trimmed[1..trimmed.len().saturating_sub(1)]
    } else {
        trimmed
    };
    without_quotes.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_names_strip_extensions_case_insensitively() {
        assert_eq!(module_name("pkg/service.py"), "pkg.service");
        assert_eq!(module_name("pkg/SERVICE.PY"), "pkg.SERVICE");
        assert_eq!(module_name("pkg/__init__.py"), "pkg");
        assert_eq!(module_name("src/App.tsx"), "src.App");
        assert_eq!(module_name("src/lib.rs"), "src.lib");
        assert_eq!(module_name("src/vault/mod.rs"), "src.vault");
        assert_eq!(module_name("pkg/mod.py"), "pkg.mod");
        assert_eq!(module_name("contracts/Vault.sol"), "contracts.Vault");
    }

    #[test]
    fn source_text_rejects_nul_after_the_first_8kb() {
        let mut content = vec![b'a'; 9_000];
        content.push(0);
        assert!(source_text(&content)
            .expect_err("NUL must be rejected")
            .contains("NUL"));
    }

    #[test]
    fn character_columns_count_unicode_scalars_not_bytes() {
        let content = "x = \"😀\"; y = 1".as_bytes();
        let y_offset = content.iter().position(|b| *b == b'y').expect("y");
        let byte_column = y_offset + 1;
        assert!(byte_column > 11);
        assert_eq!(character_column(content, y_offset), 10);
    }
}
