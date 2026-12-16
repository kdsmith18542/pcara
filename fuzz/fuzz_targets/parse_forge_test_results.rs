#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = pcara_cryptosec::normalize_forge_test_results("forge-test.json", data, Some("fuzz"));
});
