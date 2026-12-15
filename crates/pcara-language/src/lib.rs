//! Language registry and parser adapter contract.
//!
//! The registry is the single source of truth for which files are analysed,
//! which grammar version produced a fact and what capability tier a language
//! actually achieves. Parsers implement [`Parser`] in a separate crate; this
//! crate must not depend on Tree-sitter.

use pcara_semantic::{
    Capability, CapabilityStatus, Dependency, GrammarInfo, LanguageCapability, ParseIssue,
    ParseStatus, Reference, SourceRange, Symbol,
};
use serde::{Deserialize, Serialize};

/// A language known to the Phase 1 engine.
#[derive(Clone, Copy, Debug)]
pub struct LanguageDefinition {
    pub id: &'static str,
    pub display_name: &'static str,
    pub aliases: &'static [&'static str],
    pub extensions: &'static [&'static str],
    pub grammar_name: &'static str,
    pub grammar_version: &'static str,
    pub capabilities: &'static [(&'static str, CapabilityStatus)],
    pub limitations: &'static [&'static str],
}

impl LanguageDefinition {
    /// Grammar variant selected for a concrete path. TypeScript uses a separate
    /// TSX grammar for `.tsx` files.
    pub fn grammar_variant(&self, path: &str) -> &'static str {
        if self.id == "typescript" && path.to_ascii_lowercase().ends_with(".tsx") {
            "tsx"
        } else {
            self.id
        }
    }

    pub fn capability(&self, id: &str) -> CapabilityStatus {
        self.capabilities
            .iter()
            .find(|(capability, _)| *capability == id)
            .map(|(_, status)| *status)
            .unwrap_or(CapabilityStatus::Unsupported)
    }

    pub fn capability_report(&self, file_count: u64) -> LanguageCapability {
        LanguageCapability {
            language_id: self.id.to_string(),
            display_name: self.display_name.to_string(),
            file_count,
            extensions: self
                .extensions
                .iter()
                .map(|ext| (*ext).to_string())
                .collect(),
            grammar: GrammarInfo {
                name: self.grammar_name.to_string(),
                version: self.grammar_version.to_string(),
            },
            capabilities: self
                .capabilities
                .iter()
                .map(|(id, status)| Capability {
                    id: (*id).to_string(),
                    status: *status,
                })
                .collect(),
            limitations: self
                .limitations
                .iter()
                .map(|limitation| (*limitation).to_string())
                .collect(),
        }
    }
}

pub const PYTHON: LanguageDefinition = LanguageDefinition {
    id: "python",
    display_name: "Python",
    aliases: &["py"],
    extensions: &[".py"],
    grammar_name: "tree-sitter-python",
    grammar_version: "0.25.0",
    capabilities: &[
        ("file-detection", CapabilityStatus::Supported),
        ("syntax", CapabilityStatus::Supported),
        ("symbols", CapabilityStatus::Supported),
        ("imports", CapabilityStatus::Supported),
        ("references", CapabilityStatus::Heuristic),
        ("call-graph", CapabilityStatus::Unsupported),
        ("data-flow", CapabilityStatus::Unsupported),
        ("bridge-extraction", CapabilityStatus::Unsupported),
    ],
    limitations: &[
        "references are name-based within one file and remain unresolved",
        "no type inference, call graph or data flow in Phase 1",
        "dynamic imports and runtime-generated symbols are not extracted",
    ],
};

pub const TYPESCRIPT: LanguageDefinition = LanguageDefinition {
    id: "typescript",
    display_name: "TypeScript / TSX",
    aliases: &["ts", "tsx", "javascript"],
    extensions: &[".ts", ".tsx"],
    grammar_name: "tree-sitter-typescript",
    grammar_version: "0.23.2",
    capabilities: &[
        ("file-detection", CapabilityStatus::Supported),
        ("syntax", CapabilityStatus::Supported),
        ("symbols", CapabilityStatus::Supported),
        ("imports", CapabilityStatus::Supported),
        ("references", CapabilityStatus::Heuristic),
        ("call-graph", CapabilityStatus::Unsupported),
        ("data-flow", CapabilityStatus::Unsupported),
        ("bridge-extraction", CapabilityStatus::Unsupported),
    ],
    limitations: &[
        "references are name-based within one file and remain unresolved",
        "no type checker, call graph or data flow in Phase 1",
        "decorators are parsed as syntax but not interpreted",
        "plain JavaScript files are not in the Phase 1 scope",
    ],
};

pub const RUST: LanguageDefinition = LanguageDefinition {
    id: "rust",
    display_name: "Rust",
    aliases: &["rs"],
    extensions: &[".rs"],
    grammar_name: "tree-sitter-rust",
    grammar_version: "0.24.2",
    capabilities: &[
        ("file-detection", CapabilityStatus::Supported),
        ("syntax", CapabilityStatus::Supported),
        ("symbols", CapabilityStatus::Supported),
        ("imports", CapabilityStatus::Supported),
        ("references", CapabilityStatus::Heuristic),
        ("call-graph", CapabilityStatus::Unsupported),
        ("data-flow", CapabilityStatus::Unsupported),
        ("bridge-extraction", CapabilityStatus::Unsupported),
    ],
    limitations: &[
        "references are name-based within one file and remain unresolved",
        "macros are not expanded and cfg attributes are not evaluated",
        "`use` paths stay unresolved; only `mod name;` declarations are linked to files",
        "Cargo workspaces and crate boundaries are not resolved",
    ],
};

pub const SOLIDITY: LanguageDefinition = LanguageDefinition {
    id: "solidity",
    display_name: "Solidity",
    aliases: &["sol"],
    extensions: &[".sol"],
    grammar_name: "tree-sitter-solidity",
    grammar_version: "1.2.13",
    capabilities: &[
        ("file-detection", CapabilityStatus::Supported),
        ("syntax", CapabilityStatus::Supported),
        ("symbols", CapabilityStatus::Supported),
        ("imports", CapabilityStatus::Supported),
        ("references", CapabilityStatus::Heuristic),
        ("call-graph", CapabilityStatus::Unsupported),
        ("data-flow", CapabilityStatus::Unsupported),
        ("bridge-extraction", CapabilityStatus::Unsupported),
    ],
    limitations: &[
        "references are name-based within one file and remain unresolved",
        "inheritance is not linearised and overloads are not resolved",
        "modifiers, events and custom errors are reported with kind `other`",
        "import remappings (Foundry, Hardhat) are not applied",
        "inline assembly (Yul) is parsed as syntax only",
    ],
};

pub static LANGUAGES: &[LanguageDefinition] = &[PYTHON, TYPESCRIPT, RUST, SOLIDITY];

/// Detect a language from a repository-relative path.
pub fn detect(path: &str) -> Option<&'static LanguageDefinition> {
    let lower = path.to_ascii_lowercase();
    LANGUAGES.iter().find(|language| {
        language
            .extensions
            .iter()
            .any(|extension| lower.ends_with(extension))
    })
}

pub fn get(id: &str) -> Option<&'static LanguageDefinition> {
    LANGUAGES
        .iter()
        .find(|language| language.id == id || language.aliases.contains(&id))
}

/// A source file handed to a parser. `content` is the exact byte sequence that
/// was hashed; parsers must not read the filesystem.
pub struct SourceFile<'a> {
    pub path: &'a str,
    pub language: &'static LanguageDefinition,
    pub content: &'a [u8],
}

/// Parser output before the engine attaches file-level state.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ParseOutput {
    pub symbols: Vec<Symbol>,
    pub imports: Vec<Dependency>,
    pub references: Vec<Reference>,
    pub issues: Vec<ParseIssue>,
    pub status: Option<ParseStatus>,
    pub fatal_error: Option<String>,
}

impl ParseOutput {
    pub fn parsed() -> Self {
        Self::default()
    }

    pub fn failed(message: impl Into<String>) -> Self {
        let message = message.into();
        Self {
            issues: vec![ParseIssue {
                range: SourceRange::new(1, 1, 1, 1, 0, 0),
                message: message.clone(),
            }],
            status: Some(ParseStatus::Failed),
            fatal_error: Some(message),
            ..Self::default()
        }
    }
}

/// Key for a cached file parse. Includes path, exact content hash, language,
/// parser/grammar version and engine version so changed inputs invalidate.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ParseCacheKey {
    pub path: String,
    pub content_sha256: String,
    pub language_id: String,
    pub parser_version: String,
    pub engine_version: String,
}

/// Optional incremental parse cache. Implementations must only reuse a parse
/// when every key input matches; they must never return stale facts.
pub trait ParseCache {
    fn get(&mut self, key: &ParseCacheKey) -> Option<ParseOutput>;
    fn put(&mut self, key: ParseCacheKey, output: &ParseOutput);
}

/// A syntax/declaration extractor. Implementations must be pure: no network,
/// no repository script execution and no writes.
pub trait Parser: Send + Sync {
    fn language_id(&self) -> &'static str;

    fn parse(&self, file: &SourceFile<'_>) -> ParseOutput;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_supported_extensions_case_insensitively() {
        assert_eq!(detect("pkg/module.py").map(|l| l.id), Some("python"));
        assert_eq!(detect("src/view.TSX").map(|l| l.id), Some("typescript"));
        assert_eq!(detect("src/view.ts").map(|l| l.id), Some("typescript"));
        assert!(detect("README.md").is_none());
        assert!(detect("src/main.js").is_none());
        assert_eq!(detect("src/lib.rs").map(|l| l.id), Some("rust"));
        assert_eq!(detect("src/MAIN.RS").map(|l| l.id), Some("rust"));
        assert_eq!(get("rs").map(|l| l.id), Some("rust"));
        assert_eq!(
            detect("contracts/Vault.sol").map(|l| l.id),
            Some("solidity")
        );
        assert_eq!(get("sol").map(|l| l.id), Some("solidity"));
    }

    #[test]
    fn tsx_selects_tsx_grammar() {
        let ts = get("typescript").expect("typescript registered");
        assert_eq!(ts.grammar_variant("a.ts"), "typescript");
        assert_eq!(ts.grammar_variant("a.tsx"), "tsx");
    }

    #[test]
    fn capability_report_matches_registry() {
        let report = PYTHON.capability_report(3);
        assert_eq!(report.file_count, 3);
        assert_eq!(
            report
                .capabilities
                .iter()
                .find(|capability| capability.id == "call-graph")
                .map(|capability| capability.status),
            Some(CapabilityStatus::Unsupported)
        );
    }
}
