pub mod python;
pub mod rust;
pub mod solidity;
pub mod typescript;

mod common;

pub use python::PythonParser;
pub use rust::RustParser;
pub use solidity::SolidityParser;
pub use typescript::TypeScriptParser;

use pcara_language::{Parser, SourceFile};
use pcara_semantic::ParseStatus;

/// All registered parsers, in stable order.
pub fn parsers() -> Vec<Box<dyn Parser>> {
    vec![
        Box::new(PythonParser::new()),
        Box::new(TypeScriptParser::new()),
        Box::new(RustParser::new()),
        Box::new(SolidityParser::new()),
    ]
}

/// Parse a small source sample with every registered parser. Used by
/// `pcara doctor` to verify grammar linkage at runtime.
pub fn doctor_parse() -> Vec<(&'static str, ParseStatus, String)> {
    let samples: [(&str, &str, &str); 4] = [
        (
            "python",
            "sample.py",
            "def answer() -> int:\n    return 42\n",
        ),
        (
            "typescript",
            "sample.ts",
            "export function answer(): number { return 42; }\n",
        ),
        ("rust", "sample.rs", "pub fn answer() -> u32 {\n    42\n}\n"),
        (
            "solidity",
            "Sample.sol",
            "contract Sample {\n    function answer() external pure returns (uint256) {\n        return 42;\n    }\n}\n",
        ),
    ];
    let parsers = parsers();
    let mut results = Vec::new();
    for (language_id, path, source) in samples {
        let Some(language) = pcara_language::get(language_id) else {
            results.push((
                language_id,
                ParseStatus::Failed,
                "language not registered".to_string(),
            ));
            continue;
        };
        let Some(parser) = parsers
            .iter()
            .find(|parser| parser.language_id() == language_id)
        else {
            results.push((
                language_id,
                ParseStatus::Failed,
                "parser not registered".to_string(),
            ));
            continue;
        };
        let output = parser.parse(&SourceFile {
            path,
            language,
            content: source.as_bytes(),
        });
        let detail = if let Some(error) = output.fatal_error {
            error
        } else if output.symbols.len() < 2 {
            format!(
                "expected at least 2 symbols, found {}",
                output.symbols.len()
            )
        } else {
            format!("{} symbols", output.symbols.len())
        };
        results.push((
            language_id,
            output.status.unwrap_or(ParseStatus::Parsed),
            detail,
        ));
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_sample_parses_with_every_grammar() {
        for (language, status, detail) in doctor_parse() {
            assert_eq!(status, ParseStatus::Parsed, "{language}: {detail}");
        }
    }
}
