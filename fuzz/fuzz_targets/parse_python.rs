#![no_main]

use libfuzzer_sys::fuzz_target;
use pcara_language::SourceFile;

fuzz_target!(|data: &[u8]| {
    let parsers = pcara_parser_ts::parsers();
    let Some(parser) = parsers
        .into_iter()
        .find(|parser| parser.language_id() == "python")
    else {
        return;
    };
    let Some(language) = pcara_language::get("python") else {
        return;
    };
    let _ = parser.parse(&SourceFile {
        path: "fuzz.py",
        language,
        content: data,
    });
});
