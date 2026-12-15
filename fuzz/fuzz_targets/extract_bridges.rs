#![no_main]

use libfuzzer_sys::fuzz_target;
use pcara_bridges::{extract_all_bridges, SourceFile};

fuzz_target!(|data: &[u8]| {
    let midpoint = data.len() / 2;
    let (left, right) = data.split_at(midpoint);
    let sources = [
        SourceFile {
            path: "fuzz.py",
            content: left,
        },
        SourceFile {
            path: "fuzz.ts",
            content: right,
        },
        SourceFile {
            path: "fuzz.proto",
            content: data,
        },
        SourceFile {
            path: "fuzz.h",
            content: right,
        },
    ];
    let bridges = extract_all_bridges(&sources, &[]);
    let mut ids: Vec<&str> = bridges.iter().map(|bridge| bridge.bridge_id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), bridges.len(), "bridge IDs must be deterministic and unique");
});
