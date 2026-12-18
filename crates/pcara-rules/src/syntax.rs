//! Small Tree-sitter helpers shared by the rules.

use pcara_semantic::SourceRange;
use tree_sitter::{Language, Node, Parser, Tree};

/// Deeper trees are only walked to this depth, as in the parsers.
pub(crate) const MAX_DEPTH: usize = 512;

pub(crate) fn parse(text: &str, language: Language) -> Option<Tree> {
    let mut parser = Parser::new();
    parser.set_language(&language).ok()?;
    parser.parse(text, None)
}

pub(crate) fn rust_language() -> Language {
    tree_sitter_rust::LANGUAGE.into()
}

pub(crate) fn solidity_language() -> Language {
    tree_sitter_solidity::LANGUAGE.into()
}

pub(crate) fn range_of(node: Node<'_>) -> SourceRange {
    let start = node.start_position();
    let end = node.end_position();
    SourceRange::new(
        start.row as u32 + 1,
        start.column as u32 + 1,
        end.row as u32 + 1,
        end.column as u32 + 1,
        node.start_byte() as u64,
        node.end_byte() as u64,
    )
}

pub(crate) fn text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    source.get(node.byte_range()).unwrap_or_default()
}

/// The node's text on one line, whitespace collapsed, at most 120 characters.
pub(crate) fn snippet(node: Node<'_>, source: &str) -> String {
    let collapsed = text(node, source)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if collapsed.chars().count() <= 120 {
        collapsed
    } else {
        let mut cut: String = collapsed.chars().take(117).collect();
        cut.push_str("...");
        cut
    }
}

/// Pre-order walk, children in source order, bounded depth.
pub(crate) fn walk<'t>(root: Node<'t>, mut visit: impl FnMut(Node<'t>, usize) -> bool) {
    let mut stack = vec![(root, 0usize)];
    while let Some((node, depth)) = stack.pop() {
        if !visit(node, depth) || depth >= MAX_DEPTH {
            continue;
        }
        let mut cursor = node.walk();
        let children: Vec<Node<'t>> = node.children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push((child, depth + 1));
        }
    }
}

/// Identifier-like leaves (identifiers and field names) under `node`.
pub(crate) fn identifiers<'a>(node: Node<'_>, source: &'a str) -> Vec<&'a str> {
    let mut names = Vec::new();
    walk(node, |child, _| {
        if matches!(
            child.kind(),
            "identifier" | "field_identifier" | "shorthand_field_identifier"
        ) {
            names.push(text(child, source));
        }
        true
    });
    names
}

/// Lower-case words of an identifier: `max_DepositAmount` -> max, deposit, amount.
pub(crate) fn words(identifier: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in identifier.split(|c: char| c == '_' || !c.is_alphanumeric()) {
        let mut current = String::new();
        let mut previous_lower = false;
        for c in part.chars() {
            if c.is_uppercase() && previous_lower && !current.is_empty() {
                out.push(std::mem::take(&mut current).to_lowercase());
            }
            previous_lower = c.is_lowercase() || c.is_ascii_digit();
            current.push(c);
        }
        if !current.is_empty() {
            out.push(current.to_lowercase());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::words;

    #[test]
    fn splits_snake_and_camel_case() {
        assert_eq!(words("max_DepositAmount"), vec!["max", "deposit", "amount"]);
        assert_eq!(words("SecretKey"), vec!["secret", "key"]);
        assert_eq!(words("self.balances"), vec!["self", "balances"]);
    }
}
