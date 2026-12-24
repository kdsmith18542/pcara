//! Risk areas for picking Rust entry points for AI review (ADR-0028).
//!
//! ADR-0028 reviews Rust functions "reached from RPC, peer, consensus or
//! key-handling code as the rules mark it". The core words come from the same
//! lists the rules use elsewhere: consensus and P2P words from the exposure
//! ranking (ADR-0029), key and wallet words from the exposure ranking,
//! consensus path words from the Rust rules, and external-input words from the
//! unbounded-collection rule. RPC, key-handling and peer-message words extend
//! those lists for the categories the rules do not name directly.

use std::collections::BTreeSet;

use crate::bounds::EXTERNAL_WORDS;
use crate::exposure::{CONSENSUS, P2P, WALLET};
use crate::rust::CONSENSUS_WORDS;
use crate::syntax::words;

/// RPC and request-handling words.
const RPC: &[&str] = &[
    "rpc",
    "jsonrpc",
    "http",
    "https",
    "grpc",
    "api",
    "endpoint",
    "endpoints",
    "request",
    "requests",
    "req",
    "response",
    "responses",
];

/// Key and signing words not already in the wallet list.
const KEY_HANDLING: &[&str] = &[
    "key",
    "keys",
    "keypair",
    "keypairs",
    "keygen",
    "seed",
    "seeds",
    "secret",
    "secrets",
    "sign",
    "signs",
    "signed",
    "signing",
    "signature",
    "signatures",
    "verify",
    "verifies",
    "verified",
    "verification",
    "verifier",
    "pubkey",
    "privkey",
];

/// Peer-to-peer message words beyond the P2P and external-input lists.
const PEER_MESSAGE: &[&str] = &[
    "frame",
    "frames",
    "wire",
    "inbound",
    "outbound",
    "connection",
    "connections",
    "conn",
    "socket",
    "sockets",
];

/// The ADR-0028 risk area `identifier` names, if any: `consensus`,
/// `key-handling`, `rpc` or `peer`, in that precedence order. Identifiers are
/// split into snake-case and camel-case words, so `RpcServer`, `rpc/server.rs`
/// and `src.rpc` match, while `monkey` does not match `key`.
pub fn risky_rust_area(identifier: &str) -> Option<&'static str> {
    let words: BTreeSet<String> = words(identifier).into_iter().collect();
    let has = |list: &[&str]| list.iter().any(|word| words.contains(*word));
    if has(CONSENSUS) || has(CONSENSUS_WORDS) {
        Some("consensus")
    } else if has(WALLET) || has(KEY_HANDLING) {
        Some("key-handling")
    } else if has(RPC) {
        Some("rpc")
    } else if has(P2P) || has(EXTERNAL_WORDS) || has(PEER_MESSAGE) {
        Some("peer")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::risky_rust_area;

    #[test]
    fn classifies_the_four_risk_areas() {
        assert_eq!(risky_rust_area("validate_attestation"), Some("consensus"));
        assert_eq!(
            risky_rust_area("node.src.consensus.State"),
            Some("consensus")
        );
        assert_eq!(risky_rust_area("Ledger::credit"), Some("consensus"));
        assert_eq!(
            risky_rust_area("wallet.src.keys.Wallet.signing_key"),
            Some("key-handling")
        );
        assert_eq!(risky_rust_area("verify_signature"), Some("key-handling"));
        assert_eq!(risky_rust_area("RpcServer"), Some("rpc"));
        assert_eq!(risky_rust_area("json_rpc_handler"), Some("rpc"));
        assert_eq!(
            risky_rust_area("node.src.net.handler.handle_frame"),
            Some("peer")
        );
        assert_eq!(risky_rust_area("parse_p2p_message"), Some("peer"));
    }

    #[test]
    fn ignores_unrelated_names_and_substrings() {
        assert_eq!(risky_rust_area("parse_rows"), None);
        assert_eq!(risky_rust_area("monkey_patch"), None);
        assert_eq!(risky_rust_area("compute_fee"), None);
        assert_eq!(risky_rust_area("collect_rows"), None);
        assert_eq!(risky_rust_area(""), None);
    }
}
