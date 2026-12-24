//! CycloneDX 1.7 cryptography bill of materials (CBOM) for a CryptoSec
//! audit (ADR-0029 §2).
//!
//! The CBOM is derived only from the audit's `PQC-INV-001` findings, so it is
//! deterministic: the same audit always gives the same bytes. It lists the
//! quantum-vulnerable algorithms the audited code imports, calls or depends
//! on, where each is used and how exposed it is; it is not an inventory of
//! keys, certificates or protocols in the running system.

use std::collections::{BTreeMap, BTreeSet};

use pcara_semantic::sha256_hex;
use serde_json::{json, Value};

use crate::types::AuditManifest;

/// File name of the CBOM in an audit directory and a bundle.
pub const CBOM_FILE: &str = "cbom.json";
/// Artifact kind of the CBOM in `audit.json`.
pub const CBOM_KIND: &str = "cbom-json";
/// CycloneDX specification version the CBOM follows.
pub const CBOM_SPEC_VERSION: &str = "1.7";

const PQC_RULE: &str = "PQC-INV-001";
const UNRANKED: u64 = 6;

/// What the CBOM states and does not.
const SCOPE: &str = "Quantum-vulnerable algorithms that the audited code imports, calls or \
depends on, from PCARA's PQC-INV-001 inventory. Keys, certificates, protocols and \
configuration of the running system are not inventoried. Exposure is a heuristic \
(ADR-0029) read from names, paths and calls.";

/// CycloneDX algorithm properties pcara can state for an inventory
/// algorithm: primitive, algorithm family, elliptic curve and functions.
/// Only unambiguous values are filled; anything else is left out.
struct Known {
    primitive: &'static str,
    family: Option<&'static str>,
    curve: Option<&'static str>,
    functions: &'static [&'static str],
}

const SIGN: &[&str] = &["sign", "verify"];
const AGREE: &[&str] = &["keygen", "keyderive"];
const NONE: &[&str] = &[];

fn known(algorithm: &str) -> Known {
    let lowered = algorithm.to_ascii_lowercase();
    let has = |needle: &str| lowered.contains(needle);
    let curve = if has("secp256k1") {
        Some("secg/secp256k1")
    } else if has("bls12-381") {
        Some("bls/BLS12-381")
    } else if has("p-256") {
        Some("nist/P-256")
    } else if has("p-384") {
        Some("nist/P-384")
    } else if has("p-521") {
        Some("nist/P-521")
    } else if has("jubjub") && !has("pallas") {
        Some("other/JubJub")
    } else {
        None
    };
    // Several algorithms named before any parenthesis ("ECDSA/ECDH",
    // "Ed25519 and X25519"): only a shared primitive can be stated.
    let head = lowered.split('(').next().unwrap_or(&lowered);
    let mixed = [" and ", "/", ","]
        .iter()
        .any(|separator| head.contains(separator))
        || head.contains("elliptic-curve");
    if mixed {
        let all_signatures = (head.contains("signatures") && !head.contains("key exchange"))
            || head.contains("ecdsa/schnorr")
            || head.contains("ecdsa and schnorr");
        return Known {
            primitive: if all_signatures { "signature" } else { "other" },
            family: None,
            curve,
            functions: NONE,
        };
    }
    if has("proofs") || has("commitments") || has("group operations") {
        return Known {
            primitive: "other",
            family: None,
            curve: if has("curve25519") {
                Some("other/Curve25519")
            } else {
                curve
            },
            functions: NONE,
        };
    }
    if has("bls signatures") {
        return Known {
            primitive: "signature",
            family: Some("BLS"),
            curve,
            functions: SIGN,
        };
    }
    if lowered.starts_with("ed25519") {
        return Known {
            primitive: "signature",
            family: Some("EdDSA"),
            curve: Some("other/Ed25519"),
            functions: SIGN,
        };
    }
    if lowered.starts_with("ed448") {
        return Known {
            primitive: "signature",
            family: Some("EdDSA"),
            curve: Some("other/Ed448"),
            functions: SIGN,
        };
    }
    if lowered.starts_with("ecdsa") {
        return Known {
            primitive: "signature",
            family: Some("ECDSA"),
            curve,
            functions: SIGN,
        };
    }
    if lowered.starts_with("ecies") {
        return Known {
            primitive: "pke",
            family: Some("ECIES"),
            curve,
            functions: &["encrypt", "decrypt"],
        };
    }
    if lowered.starts_with("x25519") || has("(x25519)") {
        return Known {
            primitive: "key-agree",
            family: Some("ECDH"),
            curve: Some("other/Curve25519"),
            functions: AGREE,
        };
    }
    if lowered.starts_with("x448") {
        return Known {
            primitive: "key-agree",
            family: Some("ECDH"),
            curve: Some("other/Curve448"),
            functions: AGREE,
        };
    }
    if has("diffie-hellman") {
        return Known {
            primitive: "key-agree",
            family: Some("FFDH"),
            curve: None,
            functions: AGREE,
        };
    }
    if lowered == "dsa" {
        return Known {
            primitive: "signature",
            family: Some("DSA"),
            curve: None,
            functions: SIGN,
        };
    }
    if has("signatures") {
        return Known {
            primitive: "signature",
            family: None,
            curve,
            functions: SIGN,
        };
    }
    // RSA alone may sign or encrypt; the import does not say which.
    Known {
        primitive: if lowered.starts_with("rsa") {
            "other"
        } else {
            "unknown"
        },
        family: None,
        curve,
        functions: NONE,
    }
}

fn slug(text: &str) -> String {
    let mut out = String::new();
    for character in text.chars() {
        if character.is_ascii_alphanumeric() {
            out.push(character.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    out.trim_end_matches('-').to_string()
}

/// A deterministic UUID (version 5 layout, variant 1) from the audit ID.
fn serial_number(audit_id: &str) -> String {
    let digest = sha256_hex(format!("pcara-cbom-v1\0{audit_id}").as_bytes());
    let hex: Vec<char> = digest.chars().take(32).collect();
    let mut chars = hex.clone();
    chars[12] = '5';
    let variant = u8::from_str_radix(&hex[16].to_string(), 16).unwrap_or(0);
    chars[16] = char::from_digit(u32::from((variant & 0x3) | 0x8), 16).unwrap_or('8');
    let text: String = chars.into_iter().collect();
    format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &text[0..8],
        &text[8..12],
        &text[12..16],
        &text[16..20],
        &text[20..32]
    )
}

fn fact<'a>(finding: &'a Value, key: &str) -> Option<&'a str> {
    finding
        .get("evidence")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find_map(|evidence| evidence.get("facts")?.get(key)?.as_str())
}

/// One inventory finding, as the CBOM uses it.
struct Use {
    algorithm: String,
    family: Option<String>,
    replacement: Option<String>,
    exposure: Option<String>,
    rank: u64,
    file: String,
    line: Option<u64>,
    context: String,
    library: Option<(String, String)>,
}

/// The package URL of a library the finding names, when its ecosystem is
/// certain: a Cargo dependency line, or a TypeScript or JavaScript package.
fn library_of(finding: &Value, file: &str) -> Option<(String, String)> {
    let subject = fact(finding, "subject")?;
    match fact(finding, "source")? {
        "cargo-dependency" => {
            let name = subject.replace('_', "-");
            Some((name.clone(), format!("pkg:cargo/{name}")))
        }
        "import"
            if [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]
                .iter()
                .any(|extension| file.ends_with(extension))
                && !subject.starts_with('.')
                && !subject.starts_with('/') =>
        {
            let mut parts = subject.splitn(3, '/');
            let first = parts.next()?;
            let package = if first.starts_with('@') {
                format!("{first}/{}", parts.next()?)
            } else {
                first.to_string()
            };
            let purl = match package.split_once('/') {
                Some((scope, name)) => {
                    format!("pkg:npm/{}/{name}", scope.replacen('@', "%40", 1))
                }
                None => format!("pkg:npm/{package}"),
            };
            Some((package, purl))
        }
        _ => None,
    }
}

fn uses(findings: &[Value]) -> Vec<Use> {
    let mut out = Vec::new();
    for finding in findings {
        if finding.get("rule_id").and_then(Value::as_str) != Some(PQC_RULE)
            || finding.get("status").and_then(Value::as_str) == Some("false-positive")
        {
            continue;
        }
        let Some(algorithm) = fact(finding, "algorithm") else {
            continue;
        };
        let location = finding
            .get("locations")
            .and_then(Value::as_array)
            .and_then(|locations| locations.first());
        let file = location
            .and_then(|location| location.get("file_path"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let line = location
            .and_then(|location| location.get("range"))
            .and_then(|range| range.get("start_line"))
            .and_then(Value::as_u64);
        let exposure = fact(finding, "exposure").map(str::to_string);
        let rank = fact(finding, "exposure_rank")
            .and_then(|rank| rank.parse().ok())
            .unwrap_or(UNRANKED);
        let mut context = Vec::new();
        if let (Some(source), Some(subject)) = (fact(finding, "source"), fact(finding, "subject")) {
            context.push(format!("{source} of {subject}"));
        }
        if let Some(tier) = &exposure {
            let basis = fact(finding, "exposure_basis").unwrap_or("no basis recorded");
            context.push(format!("exposure {tier} (heuristic): {basis}"));
        }
        out.push(Use {
            algorithm: algorithm.to_string(),
            family: fact(finding, "family").map(str::to_string),
            replacement: fact(finding, "replacement").map(str::to_string),
            exposure,
            rank,
            library: library_of(finding, &file),
            file,
            line,
            context: context.join("; "),
        });
    }
    out
}

fn property(name: &str, value: impl Into<String>) -> Value {
    json!({ "name": name, "value": value.into() })
}

/// Build the CBOM for an audit as canonical pretty JSON with a trailing
/// newline.
pub fn build_cbom(manifest: &AuditManifest, findings: &[Value]) -> String {
    let all = uses(findings);
    let mut by_algorithm: BTreeMap<&str, Vec<&Use>> = BTreeMap::new();
    for one in &all {
        by_algorithm
            .entry(one.algorithm.as_str())
            .or_default()
            .push(one);
    }
    // Most exposed first, then by name.
    let mut algorithms: Vec<(&str, Vec<&Use>)> = by_algorithm.into_iter().collect();
    algorithms.sort_by_key(|(name, list)| {
        (
            list.iter().map(|one| one.rank).min().unwrap_or(UNRANKED),
            name.to_string(),
        )
    });
    let mut components = Vec::new();
    let mut refs: BTreeMap<String, String> = BTreeMap::new();
    let mut used_refs = BTreeSet::new();
    for (name, list) in &algorithms {
        let mut reference = format!("crypto/algorithm/{}", slug(name));
        let mut suffix = 2;
        while !used_refs.insert(reference.clone()) {
            reference = format!("crypto/algorithm/{}-{suffix}", slug(name));
            suffix += 1;
        }
        refs.insert((*name).to_string(), reference.clone());
        let known = known(name);
        let mut properties_of_algorithm = json!({
            "primitive": known.primitive,
            "nistQuantumSecurityLevel": 0,
        });
        if let Some(family) = known.family {
            properties_of_algorithm["algorithmFamily"] = json!(family);
        }
        if let Some(curve) = known.curve {
            properties_of_algorithm["ellipticCurve"] = json!(curve);
        }
        if !known.functions.is_empty() {
            properties_of_algorithm["cryptoFunctions"] = json!(known.functions);
        }
        let best = list
            .iter()
            .min_by_key(|one| one.rank)
            .expect("an algorithm has at least one use");
        let mut occurrences: Vec<Value> = list
            .iter()
            .map(|one| {
                let mut occurrence = json!({ "location": one.file });
                if let Some(line) = one.line {
                    occurrence["line"] = json!(line);
                }
                if !one.context.is_empty() {
                    occurrence["additionalContext"] = json!(one.context);
                }
                occurrence
            })
            .collect();
        occurrences.sort_by_key(|occurrence| occurrence.to_string());
        occurrences.dedup();
        let mut properties = vec![property(
            "pcara:exposure",
            best.exposure
                .clone()
                .unwrap_or_else(|| "unclassified".to_string()),
        )];
        properties.push(property("pcara:exposure_rank", best.rank.to_string()));
        properties.push(property("pcara:exposure_method", "heuristic"));
        if let Some(family) = &best.family {
            properties.push(property("pcara:family", family.clone()));
        }
        if let Some(replacement) = &best.replacement {
            properties.push(property("pcara:replacement", replacement.clone()));
        }
        properties.push(property("pcara:uses", list.len().to_string()));
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": reference,
            "name": name,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": properties_of_algorithm,
            },
            "evidence": { "occurrences": occurrences },
            "properties": properties,
        }));
    }
    // Libraries, and the algorithms each provides.
    let mut libraries: BTreeMap<String, (String, BTreeSet<String>)> = BTreeMap::new();
    for one in &all {
        if let Some((name, purl)) = &one.library {
            let entry = libraries
                .entry(purl.clone())
                .or_insert_with(|| (name.clone(), BTreeSet::new()));
            entry.1.insert(refs[&one.algorithm].clone());
        }
    }
    let mut dependencies = Vec::new();
    for (purl, (name, provides)) in &libraries {
        components.push(json!({
            "type": "library",
            "bom-ref": purl,
            "name": name,
            "purl": purl,
        }));
        dependencies.push(json!({
            "ref": purl,
            "provides": provides.iter().collect::<Vec<_>>(),
        }));
    }
    let project_ref = "project";
    if !libraries.is_empty() {
        dependencies.insert(
            0,
            json!({
                "ref": project_ref,
                "dependsOn": libraries.keys().collect::<Vec<_>>(),
            }),
        );
    }
    let mut project = json!({
        "type": "application",
        "bom-ref": project_ref,
        "name": manifest.project.repository.root_name,
    });
    if let Some(commit) = &manifest.project.repository.commit_sha {
        project["version"] = json!(commit);
    }
    let document = json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": CBOM_SPEC_VERSION,
        "serialNumber": serial_number(&manifest.audit_id),
        "version": 1,
        "metadata": {
            "tools": {
                "components": [{
                    "type": "application",
                    "name": manifest.tools.pcara.product,
                    "version": manifest.tools.pcara.version,
                }],
            },
            "component": project,
            "properties": [
                property("pcara:audit_id", manifest.audit_id.clone()),
                property("pcara:snapshot_id", manifest.snapshot_id.clone()),
                property("pcara:scope", SCOPE),
            ],
        },
        "components": components,
        "dependencies": dependencies,
    });
    format!(
        "{}\n",
        serde_json::to_string_pretty(&document).expect("a JSON value always serializes")
    )
}

/// One row of the report's "Quantum readiness" section.
pub(crate) struct ReadinessRow {
    pub algorithm: String,
    pub exposure: String,
    pub uses: usize,
    pub replacement: String,
}

/// The inventory by algorithm, most exposed first, for reports.
pub(crate) fn readiness_rows(findings: &[Value]) -> Vec<ReadinessRow> {
    let mut by_algorithm: BTreeMap<String, Vec<Use>> = BTreeMap::new();
    for one in uses(findings) {
        by_algorithm
            .entry(one.algorithm.clone())
            .or_default()
            .push(one);
    }
    let mut rows: Vec<(u64, ReadinessRow)> = by_algorithm
        .into_iter()
        .map(|(algorithm, list)| {
            let best = list
                .iter()
                .min_by_key(|one| one.rank)
                .expect("an algorithm has at least one use");
            (
                best.rank,
                ReadinessRow {
                    exposure: best
                        .exposure
                        .clone()
                        .unwrap_or_else(|| "unclassified".to_string()),
                    replacement: best.replacement.clone().unwrap_or_default(),
                    uses: list.len(),
                    algorithm,
                },
            )
        })
        .collect();
    rows.sort_by(|left, right| (left.0, &left.1.algorithm).cmp(&(right.0, &right.1.algorithm)));
    rows.into_iter().map(|(_, row)| row).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_numbers_are_stable_uuids() {
        let serial = serial_number("audit:abc");
        assert_eq!(serial, serial_number("audit:abc"));
        assert_ne!(serial, serial_number("audit:abd"));
        let uuid = serial.strip_prefix("urn:uuid:").expect("urn prefix");
        let parts: Vec<&str> = uuid.split('-').collect();
        assert_eq!(
            parts.iter().map(|part| part.len()).collect::<Vec<_>>(),
            [8, 4, 4, 4, 12]
        );
        assert!(parts[2].starts_with('5'));
        assert!(matches!(
            parts[3].chars().next(),
            Some('8' | '9' | 'a' | 'b')
        ));
    }

    #[test]
    fn only_unambiguous_algorithm_properties_are_filled() {
        let ed = known("Ed25519 (Solana keypairs)");
        assert_eq!(
            (ed.primitive, ed.family, ed.curve),
            ("signature", Some("EdDSA"), Some("other/Ed25519"))
        );
        let k = known("ECDSA/ECDH on secp256k1");
        assert_eq!(
            (k.primitive, k.family, k.curve),
            ("other", None, Some("secg/secp256k1"))
        );
        let bls = known("BLS signatures on BLS12-381 (arkworks)");
        assert_eq!(
            (bls.primitive, bls.family, bls.curve),
            ("signature", Some("BLS"), Some("bls/BLS12-381"))
        );
        assert_eq!(known("X25519").family, Some("ECDH"));
        assert_eq!(known("Noise handshakes (X25519)").primitive, "key-agree");
        assert_eq!(known("RSA").primitive, "other");
        assert_eq!(
            known("Halo2 proofs over the Pallas and Vesta curves").primitive,
            "other"
        );
        assert_eq!(
            known("RedJubjub signatures (Schnorr on Jubjub)").curve,
            Some("other/JubJub")
        );
        assert_eq!(known("Finite-field Diffie-Hellman").family, Some("FFDH"));
        assert_eq!(known("something new").primitive, "unknown");
        assert_eq!(
            known("Ed25519 (Solana keypairs and signatures)").family,
            Some("EdDSA")
        );
        let reddsa = known("RedJubjub and RedPallas signatures (Schnorr on Jubjub and Pallas)");
        assert_eq!((reddsa.primitive, reddsa.curve), ("signature", None));
        assert_eq!(known("Ed25519 and X25519 (libsodium)").primitive, "other");
        assert_eq!(
            known("elliptic-curve signatures and key exchange").primitive,
            "other"
        );
    }

    #[test]
    fn npm_and_cargo_purls() {
        let finding = |source: &str, subject: &str| json!({"evidence": [{"facts": {"source": source, "subject": subject}}]});
        assert_eq!(
            library_of(&finding("cargo-dependency", "ed25519_dalek"), "Cargo.toml"),
            Some((
                "ed25519-dalek".to_string(),
                "pkg:cargo/ed25519-dalek".to_string()
            ))
        );
        assert_eq!(
            library_of(&finding("import", "@noble/curves/secp256k1"), "src/a.ts"),
            Some((
                "@noble/curves".to_string(),
                "pkg:npm/%40noble/curves".to_string()
            ))
        );
        assert_eq!(
            library_of(&finding("import", "elliptic"), "src/a.js"),
            Some(("elliptic".to_string(), "pkg:npm/elliptic".to_string()))
        );
        assert_eq!(library_of(&finding("import", "./ECDSA.sol"), "a.sol"), None);
        assert_eq!(library_of(&finding("import", "nacl"), "a.py"), None);
    }
}
