//! Inventory of quantum-vulnerable public-key cryptography (roadmap phase B).
//! It needs only dependencies, imports and one Solidity builtin, so it runs
//! before the call graph exists. Every hit is `info`: an inventory line, not
//! a defect.

use std::collections::BTreeSet;

use pcara_semantic::{
    BindingKind, DependencyKind, DependencyScope, FileRecord, Snapshot, SourceRange,
};

use crate::syntax::{parse, range_of, snippet, solidity_language, text, walk};
use crate::{properties, Confidence, Hit, Severity};

pub(crate) const RULE_ID: &str = "PQC-INV-001";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    Signature,
    KeyExchange,
    Rsa,
    Pairing,
    /// Zero-knowledge proofs and polynomial commitments whose soundness rests
    /// on discrete logarithms or pairings.
    ProofSystem,
    Mixed,
}

impl Family {
    fn as_str(self) -> &'static str {
        match self {
            Self::Signature => "signature",
            Self::KeyExchange => "key-exchange",
            Self::Rsa => "rsa",
            Self::Pairing => "pairing-signature",
            Self::ProofSystem => "proof-system",
            Self::Mixed => "mixed",
        }
    }

    fn timeline(self) -> &'static str {
        match self {
            Self::ProofSystem => "NIST IR 8547 does not cover proof systems, but this one rests on the same discrete-log or pairing assumptions",
            _ => "NIST IR 8547 disallows it after 2035 (weaker key sizes are deprecated from 2030)",
        }
    }

    fn replacement(self) -> &'static str {
        match self {
            Self::Signature => "ML-DSA (FIPS 204), or SLH-DSA (FIPS 205) for long-lived keys, signed alongside the current algorithm during migration",
            Self::KeyExchange => "ML-KEM-768 (FIPS 203), as a hybrid with X25519 during migration",
            Self::Rsa => "ML-KEM (FIPS 203) for encryption and ML-DSA (FIPS 204) for signatures",
            Self::Pairing => "no NIST post-quantum aggregate signature exists yet; plan for ML-DSA or hash-based signatures and protocol changes for aggregation",
            Self::ProofSystem => "no NIST standard covers proof systems; plan for hash-based proofs (STARK or FRI-based) and protocol changes, since a quantum computer could forge proofs",
            Self::Mixed => "ML-DSA (FIPS 204) for signatures and ML-KEM-768 (FIPS 203) for key exchange, as hybrids during migration",
        }
    }
}

struct Entry {
    /// Crate (Rust, `-` and `_` equal), module path (Python) or package
    /// specifier (TypeScript, Solidity); matched exactly or as a prefix.
    name: &'static str,
    algorithm: &'static str,
    family: Family,
}

const fn entry(name: &'static str, algorithm: &'static str, family: Family) -> Entry {
    Entry {
        name,
        algorithm,
        family,
    }
}

const RUST: &[Entry] = &[
    entry("k256", "ECDSA/ECDH on secp256k1", Family::Signature),
    entry("secp256k1", "ECDSA on secp256k1", Family::Signature),
    entry("libsecp256k1", "ECDSA on secp256k1", Family::Signature),
    entry("p256", "ECDSA/ECDH on P-256", Family::Mixed),
    entry("p384", "ECDSA/ECDH on P-384", Family::Mixed),
    entry("p521", "ECDSA/ECDH on P-521", Family::Mixed),
    entry("ecdsa", "ECDSA", Family::Signature),
    entry("ed25519", "Ed25519", Family::Signature),
    entry("ed25519_dalek", "Ed25519", Family::Signature),
    entry("ed25519_zebra", "Ed25519", Family::Signature),
    entry("ed25519_consensus", "Ed25519", Family::Signature),
    entry("x25519_dalek", "X25519", Family::KeyExchange),
    entry(
        "curve25519_dalek",
        "Curve25519 group operations",
        Family::Mixed,
    ),
    entry(
        "schnorrkel",
        "sr25519 (Schnorr on Ristretto25519)",
        Family::Signature,
    ),
    entry("rsa", "RSA", Family::Rsa),
    entry(
        "ring",
        "RSA, ECDSA, Ed25519 and X25519 (ring)",
        Family::Mixed,
    ),
    entry(
        "openssl",
        "RSA and elliptic-curve public-key crypto (OpenSSL)",
        Family::Mixed,
    ),
    entry("bls12_381", "BLS signatures on BLS12-381", Family::Pairing),
    entry("blst", "BLS signatures on BLS12-381", Family::Pairing),
    entry(
        "bls_signatures",
        "BLS signatures on BLS12-381",
        Family::Pairing,
    ),
    entry("w3f_bls", "BLS signatures", Family::Pairing),
    // Zcash: spend-authorization and binding signatures, and proof systems.
    entry(
        "reddsa",
        "RedJubjub and RedPallas signatures (Schnorr on Jubjub and Pallas)",
        Family::Signature,
    ),
    entry(
        "redjubjub",
        "RedJubjub signatures (Schnorr on Jubjub)",
        Family::Signature,
    ),
    entry(
        "halo2",
        "Halo2 proofs over the Pallas and Vesta curves",
        Family::ProofSystem,
    ),
    entry(
        "halo2_proofs",
        "Halo2 proofs over the Pallas and Vesta curves",
        Family::ProofSystem,
    ),
    entry(
        "halo2_gadgets",
        "Halo2 proofs over the Pallas and Vesta curves",
        Family::ProofSystem,
    ),
    entry(
        "bellman",
        "Groth16 proofs over BLS12-381 (bellman)",
        Family::ProofSystem,
    ),
    // The bitcoin crate always pulls in secp256k1 and re-exports it as
    // `bitcoin::secp256k1`, so depending on it means signing on secp256k1.
    entry(
        "bitcoin",
        "ECDSA and Schnorr (BIP-340) on secp256k1 (bitcoin crate)",
        Family::Signature,
    ),
    entry("ecies", "ECIES (ECDH on secp256k1)", Family::KeyExchange),
    entry("snow", "Noise handshakes (X25519)", Family::KeyExchange),
    entry(
        "ethers",
        "ECDSA on secp256k1 (Ethereum signing)",
        Family::Signature,
    ),
    entry(
        "ethers_signers",
        "ECDSA on secp256k1 (Ethereum signing)",
        Family::Signature,
    ),
    entry(
        "alloy_signer",
        "ECDSA on secp256k1 (Ethereum signing)",
        Family::Signature,
    ),
    entry(
        "alloy_signer_local",
        "ECDSA on secp256k1 (Ethereum signing)",
        Family::Signature,
    ),
    entry(
        "solana_sdk",
        "Ed25519 (Solana keypairs and signatures)",
        Family::Signature,
    ),
];

/// Crates that re-export a signature library next to many unrelated types.
/// Their Cargo dependency is always an inventory item, but an import counts
/// only when its path reaches one of the listed signing or key modules, so
/// `use bitcoin::Amount` is not reported.
const RUST_REEXPORTS: &[(&str, &[&str])] = &[(
    "bitcoin",
    &[
        "secp256k1",
        "ecdsa",
        "key",
        "bip32",
        "psbt",
        "sighash",
        "taproot",
        "sign_message",
        "PublicKey",
        "PrivateKey",
        "CompressedPublicKey",
        "XOnlyPublicKey",
        "Keypair",
        "Psbt",
    ],
)];

/// Whether a Rust import of `crate_name` reaches its crypto. True for every
/// crate except the re-exporting ones in [`RUST_REEXPORTS`].
fn rust_import_reaches_crypto(crate_name: &str, target: &str, bindings: &[String]) -> bool {
    let Some((_, modules)) = RUST_REEXPORTS.iter().find(|(name, _)| *name == crate_name) else {
        return true;
    };
    let reaches = |path: &str| {
        path.split("::")
            .next()
            .is_some_and(|segment| modules.contains(&segment))
    };
    match target.split_once("::") {
        Some((_, rest)) => reaches(rest),
        None => bindings.iter().any(|binding| reaches(binding)),
    }
}

const PYTHON: &[Entry] = &[
    entry("ecdsa", "ECDSA", Family::Signature),
    entry("coincurve", "ECDSA on secp256k1", Family::Signature),
    entry("eth_keys", "ECDSA on secp256k1", Family::Signature),
    entry(
        "eth_account",
        "ECDSA on secp256k1 (Ethereum signing)",
        Family::Signature,
    ),
    entry("nacl.signing", "Ed25519", Family::Signature),
    entry("nacl.public", "X25519", Family::KeyExchange),
    entry("nacl", "Ed25519 and X25519 (libsodium)", Family::Mixed),
    entry(
        "cryptography.hazmat.primitives.asymmetric.ec",
        "ECDSA/ECDH",
        Family::Mixed,
    ),
    entry(
        "cryptography.hazmat.primitives.asymmetric.rsa",
        "RSA",
        Family::Rsa,
    ),
    entry(
        "cryptography.hazmat.primitives.asymmetric.ed25519",
        "Ed25519",
        Family::Signature,
    ),
    entry(
        "cryptography.hazmat.primitives.asymmetric.ed448",
        "Ed448",
        Family::Signature,
    ),
    entry(
        "cryptography.hazmat.primitives.asymmetric.x25519",
        "X25519",
        Family::KeyExchange,
    ),
    entry(
        "cryptography.hazmat.primitives.asymmetric.x448",
        "X448",
        Family::KeyExchange,
    ),
    entry(
        "cryptography.hazmat.primitives.asymmetric.dh",
        "Finite-field Diffie-Hellman",
        Family::KeyExchange,
    ),
    entry(
        "cryptography.hazmat.primitives.asymmetric.dsa",
        "DSA",
        Family::Signature,
    ),
    entry("Crypto.PublicKey.RSA", "RSA", Family::Rsa),
    entry("Crypto.PublicKey.ECC", "ECDSA/ECDH", Family::Mixed),
    entry("Cryptodome.PublicKey.RSA", "RSA", Family::Rsa),
    entry("Cryptodome.PublicKey.ECC", "ECDSA/ECDH", Family::Mixed),
    entry(
        "solders.keypair",
        "Ed25519 (Solana keypairs)",
        Family::Signature,
    ),
    entry("py_ecc.bls", "BLS signatures on BLS12-381", Family::Pairing),
    entry(
        "py_arkworks_bls12381",
        "BLS signatures on BLS12-381 (arkworks)",
        Family::Pairing,
    ),
    entry(
        "milagro_bls_binding",
        "BLS signatures on BLS12-381 (Milagro)",
        Family::Pairing,
    ),
    entry("blspy", "BLS signatures on BLS12-381", Family::Pairing),
    entry(
        "ckzg",
        "KZG polynomial commitments over BLS12-381",
        Family::ProofSystem,
    ),
];

const TYPESCRIPT: &[Entry] = &[
    entry(
        "@noble/curves/secp256k1",
        "ECDSA/Schnorr on secp256k1",
        Family::Signature,
    ),
    entry("@noble/curves/ed25519", "Ed25519 and X25519", Family::Mixed),
    entry("@noble/curves/p256", "ECDSA/ECDH on P-256", Family::Mixed),
    entry(
        "@noble/curves/nist",
        "ECDSA/ECDH on NIST curves",
        Family::Mixed,
    ),
    entry(
        "@noble/curves/bls12-381",
        "BLS signatures on BLS12-381",
        Family::Pairing,
    ),
    entry(
        "@noble/curves",
        "elliptic-curve signatures and key exchange",
        Family::Mixed,
    ),
    entry("@noble/secp256k1", "ECDSA on secp256k1", Family::Signature),
    entry("@noble/ed25519", "Ed25519", Family::Signature),
    entry(
        "ethers",
        "ECDSA on secp256k1 (Ethereum signing)",
        Family::Signature,
    ),
    entry(
        "viem/accounts",
        "ECDSA on secp256k1 (Ethereum signing)",
        Family::Signature,
    ),
    entry(
        "web3-eth-accounts",
        "ECDSA on secp256k1 (Ethereum signing)",
        Family::Signature,
    ),
    entry("elliptic", "ECDSA/ECDH (elliptic)", Family::Mixed),
    entry("tweetnacl", "Ed25519 and X25519 (TweetNaCl)", Family::Mixed),
    entry("tiny-secp256k1", "ECDSA on secp256k1", Family::Signature),
    entry("secp256k1", "ECDSA on secp256k1", Family::Signature),
    entry(
        "@solana/web3.js",
        "Ed25519 (Solana keypairs and signatures)",
        Family::Signature,
    ),
    entry(
        "bitcoinjs-lib",
        "ECDSA/Schnorr on secp256k1",
        Family::Signature,
    ),
    entry("node-forge", "RSA (node-forge)", Family::Rsa),
    entry("jsrsasign", "RSA and ECDSA (jsrsasign)", Family::Mixed),
];

const SOLIDITY: &[Entry] = &[
    entry(
        "ECDSA.sol",
        "ECDSA on secp256k1 (ecrecover)",
        Family::Signature,
    ),
    entry(
        "SignatureChecker.sol",
        "ECDSA on secp256k1 (ecrecover)",
        Family::Signature,
    ),
];

fn lookup<'t>(table: &'t [Entry], name: &str, separator: char) -> Option<&'t Entry> {
    table
        .iter()
        .filter(|entry| {
            name == entry.name
                || name
                    .strip_prefix(entry.name)
                    .is_some_and(|rest| rest.starts_with(separator))
        })
        .max_by_key(|entry| entry.name.len())
}

fn hit(entry: &Entry, source: &str, subject: &str, range: SourceRange, snippet: String) -> Hit {
    let verb = match source {
        "cargo-dependency" => "Depends on",
        "call" => "Calls",
        _ => "Imports",
    };
    Hit {
        rule_id: RULE_ID,
        severity: Severity::Info,
        confidence: Confidence::Confirmed,
        message: format!(
            "{verb} `{subject}` ({}), which a large quantum computer can break; {}. Replacement: {}.",
            entry.algorithm,
            entry.family.timeline(),
            entry.family.replacement()
        ),
        range,
        key: format!("pqc {source} {subject}"),
        snippet,
        properties: properties([
            ("algorithm", entry.algorithm.to_string()),
            ("family", entry.family.as_str().to_string()),
            ("replacement", entry.family.replacement().to_string()),
            ("source", source.to_string()),
            ("subject", subject.to_string()),
        ]),
    }
}

/// Crypto dependencies declared in a Cargo manifest.
pub(crate) fn cargo_manifest(snapshot: &Snapshot, file: &FileRecord, text: &str) -> Vec<Hit> {
    let mut hits = Vec::new();
    for package in snapshot
        .packages
        .iter()
        .filter(|package| package.manifest_file_id == file.file_id)
    {
        for dependency in &package.dependencies {
            let crate_name = dependency.package.replace('-', "_");
            let Some(entry) = lookup(RUST, &crate_name, '\0') else {
                continue;
            };
            let (range, line) = manifest_line(text, &dependency.name);
            let mut found = hit(entry, "cargo-dependency", &dependency.package, range, line);
            let scope = match dependency.scope {
                DependencyScope::Normal => "normal",
                DependencyScope::Dev => "dev",
                DependencyScope::Build => "build",
            };
            found
                .properties
                .insert("scope".to_string(), scope.to_string());
            found
                .properties
                .insert("package".to_string(), package.name.clone());
            found.key = format!("{} {scope}", found.key);
            hits.push(found);
        }
    }
    hits
}

/// Line of a dependency key in a manifest; line 1 when it is not found.
fn manifest_line(text: &str, name: &str) -> (SourceRange, String) {
    let mut offset = 0usize;
    for (index, line) in text.split_inclusive('\n').enumerate() {
        let trimmed = line.trim_start();
        let key = trimmed.trim_start_matches('"');
        let matches = key.strip_prefix(name).is_some_and(|rest| {
            let rest = rest.trim_start_matches('"').trim_start();
            rest.starts_with('=') || rest.starts_with('.')
        });
        let header = trimmed.starts_with('[') && trimmed.trim_end().ends_with(&format!(".{name}]"));
        if matches || header {
            let start = offset + (line.len() - trimmed.len());
            let content = line.trim_end_matches(['\n', '\r']);
            let end = offset + content.len();
            let row = index as u32 + 1;
            let range = SourceRange::new(
                row,
                (line.len() - trimmed.len()) as u32 + 1,
                row,
                content.len() as u32 + 1,
                start as u64,
                end as u64,
            );
            return (range, content.trim().to_string());
        }
        offset += line.len();
    }
    (SourceRange::new(1, 1, 1, 1, 0, 0), name.to_string())
}

/// Crypto libraries imported by source files, one hit per file and library.
pub(crate) fn imports(snapshot: &Snapshot) -> Vec<(&FileRecord, Hit)> {
    let files: std::collections::BTreeMap<&str, &FileRecord> = snapshot
        .files
        .iter()
        .map(|file| (file.file_id.as_str(), file))
        .collect();
    let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut hits = Vec::new();
    for dependency in &snapshot.imports {
        if dependency.kind == DependencyKind::Module {
            continue;
        }
        let Some(file) = files.get(dependency.source_file_id.as_str()).copied() else {
            continue;
        };
        let target = dependency.target.as_str();
        let found = match file.language.as_deref() {
            Some("rust") => {
                let first = target.split("::").next().unwrap_or(target);
                let bindings: Vec<String> = dependency
                    .bindings
                    .iter()
                    .map(|binding| binding.imported.clone())
                    .collect();
                if matches!(first, "crate" | "self" | "super")
                    || !rust_import_reaches_crypto(first, target, &bindings)
                {
                    None
                } else {
                    lookup(RUST, first, '\0').map(|entry| (entry, first.to_string()))
                }
            }
            Some("python") => {
                let mut candidates = vec![target.to_string()];
                candidates.extend(
                    dependency
                        .bindings
                        .iter()
                        .filter(|binding| {
                            binding.kind == BindingKind::Named && !binding.imported.is_empty()
                        })
                        .map(|binding| format!("{target}.{}", binding.imported)),
                );
                candidates
                    .iter()
                    .filter_map(|candidate| {
                        lookup(PYTHON, candidate, '.').map(|entry| (entry, entry.name.to_string()))
                    })
                    .max_by_key(|(entry, _)| entry.name.len())
            }
            Some("typescript") => lookup(TYPESCRIPT, typescript_specifier(target), '/')
                .map(|entry| (entry, entry.name.to_string())),
            Some("solidity") => {
                let file_name = target.rsplit('/').next().unwrap_or(target);
                lookup(SOLIDITY, file_name, '\0').map(|entry| (entry, target.to_string()))
            }
            _ => None,
        };
        let Some((entry, subject)) = found else {
            continue;
        };
        if !seen.insert((file.file_id.as_str(), entry.name)) {
            continue;
        }
        hits.push((
            file,
            hit(
                entry,
                "import",
                &subject,
                dependency.range.clone(),
                dependency.target.clone(),
            ),
        ));
    }
    hits
}

/// `@noble/curves/secp256k1.js` names the same module as `.../secp256k1`.
fn typescript_specifier(target: &str) -> &str {
    target
        .strip_suffix(".js")
        .or_else(|| target.strip_suffix(".mjs"))
        .unwrap_or(target)
}

/// `ecrecover(...)` calls in Solidity source.
pub(crate) fn solidity_source(source: &str) -> Vec<Hit> {
    let Some(tree) = parse(source, solidity_language()) else {
        return Vec::new();
    };
    let entry = Entry {
        name: "ecrecover",
        algorithm: "ECDSA on secp256k1 (ecrecover)",
        family: Family::Signature,
    };
    let mut hits = Vec::new();
    walk(tree.root_node(), |node, _| {
        if node.kind() == "call_expression" {
            let callee = node.child_by_field_name("function").unwrap_or(node);
            let called = text(callee, source).trim();
            if called == "ecrecover" {
                hits.push(hit(
                    &entry,
                    "call",
                    "ecrecover",
                    range_of(node),
                    snippet(node, source),
                ));
            }
        }
        true
    });
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_prefers_the_longest_match() {
        let entry = lookup(PYTHON, "nacl.signing", '.').expect("entry");
        assert_eq!(entry.algorithm, "Ed25519");
        let entry = lookup(
            TYPESCRIPT,
            typescript_specifier("@noble/curves/secp256k1.js"),
            '/',
        )
        .expect("entry");
        assert_eq!(entry.name, "@noble/curves/secp256k1");
        let entry = lookup(TYPESCRIPT, "@noble/curves/abstract/weierstrass", '/').expect("entry");
        assert_eq!(entry.name, "@noble/curves");
        assert!(lookup(RUST, "k256x", '\0').is_none());
    }

    #[test]
    fn covers_zcash_bitcoin_and_python_bls_gaps_from_the_benchmark() {
        for (name, algorithm) in [
            ("reddsa", "RedJubjub and RedPallas"),
            ("redjubjub", "RedJubjub"),
            ("halo2", "Halo2"),
            ("halo2_proofs", "Halo2"),
            ("bellman", "Groth16"),
            ("bitcoin", "secp256k1"),
        ] {
            let entry = lookup(RUST, name, '\0').expect(name);
            assert!(entry.algorithm.contains(algorithm), "{name}");
        }
        assert!(
            lookup(RUST, "halo2", '\0').is_some_and(|entry| entry.family == Family::ProofSystem)
        );
        // Hash-only and similarly named crates are not inventory items.
        for name in [
            "bitcoin_hashes",
            "bitcoin_io",
            "bitcoincore_rpc",
            "halo2curves",
            "reddsa_x",
        ] {
            assert!(lookup(RUST, name, '\0').is_none(), "{name}");
        }
        for (name, algorithm) in [
            ("py_arkworks_bls12381", "BLS12-381"),
            ("milagro_bls_binding", "BLS12-381"),
            ("blspy", "BLS12-381"),
            ("ckzg", "KZG"),
        ] {
            let entry = lookup(PYTHON, name, '.').expect(name);
            assert!(entry.algorithm.contains(algorithm), "{name}");
        }
        assert!(lookup(PYTHON, "ckzg2", '.').is_none());
    }

    #[test]
    fn bitcoin_imports_count_only_when_they_reach_keys_or_signatures() {
        let none: Vec<String> = Vec::new();
        for target in [
            "bitcoin::secp256k1::Secp256k1",
            "bitcoin::bip32::DerivationPath",
            "bitcoin::psbt",
            "bitcoin::PublicKey",
        ] {
            assert!(
                rust_import_reaches_crypto("bitcoin", target, &none),
                "{target}"
            );
        }
        for target in [
            "bitcoin::Amount",
            "bitcoin::Address",
            "bitcoin::constants::ChainHash",
            "bitcoin",
        ] {
            assert!(
                !rust_import_reaches_crypto("bitcoin", target, &none),
                "{target}"
            );
        }
        let grouped = vec!["Amount".to_string(), "secp256k1".to_string()];
        assert!(rust_import_reaches_crypto("bitcoin", "bitcoin", &grouped));
        let plain = vec!["Amount".to_string(), "Txid".to_string()];
        assert!(!rust_import_reaches_crypto("bitcoin", "bitcoin", &plain));
        // Other crates are unaffected.
        assert!(rust_import_reaches_crypto(
            "k256",
            "k256::FieldBytes",
            &none
        ));
    }

    #[test]
    fn finds_dependency_lines_in_manifests() {
        let manifest = "[package]\nname = \"node\"\n\n[dependencies]\nk256 = { version = \"0.13\" }\ned25519-dalek.workspace = true\n";
        let (range, line) = manifest_line(manifest, "k256");
        assert_eq!(range.start_line, 5);
        assert_eq!(line, "k256 = { version = \"0.13\" }");
        let (range, _) = manifest_line(manifest, "ed25519-dalek");
        assert_eq!(range.start_line, 6);
    }

    #[test]
    fn finds_ecrecover_calls() {
        let hits = solidity_source(
            "pragma solidity ^0.8.0;\ncontract C { function f(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) { return ecrecover(h, v, r, s); } }\n",
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].snippet, "ecrecover(h, v, r, s)");
    }
}
