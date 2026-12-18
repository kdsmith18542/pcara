#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = pcara_cryptosec::verify_bundle_bytes(data, None);
    let _ = pcara_cryptosec::parse_trusted_keys_bytes(data);
    let _ = pcara_cryptosec::parse_revoked_keys_bytes(data);
    let _ = pcara_cryptosec::parse_public_key_bytes(data);
    let _ = pcara_cryptosec::parse_signing_key_bytes(data);
});
