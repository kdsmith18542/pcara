# ADR-0029 — Ranking quantum-vulnerable cryptography by exposure, and a CycloneDX crypto inventory (CBOM)

**Status:** Accepted — 2026-12-24 (owner approval: "accept it", 2026-12-24, after PRs #29 to #31 were merged; proposed 2026-12-23)  
**Related:** [ADR-0019](ADR-0019-findings-and-first-rules.md) (`PQC-INV-001`), [ADR-0024](ADR-0024-crate-data-flow-for-rules.md), [ADR-0014](ADR-0014-cryptosec-signed-bundles.md), [ADR-0020](ADR-0020-cryptosec-audit-sidecars.md), roadmap Doc "CryptoSec on PCARA: roadmap" ("Post-quantum readiness", phase C and "Output")

## Context

`PQC-INV-001` lists every quantum-vulnerable algorithm a project uses, by
Cargo dependency, import and Solidity `ecrecover` call, with a NIST
replacement. Every line has the same weight, so a project with fifty hits
gets no help deciding where to start. The roadmap's phase C asks for a
ranking: consensus and validator keys, wallet and transaction signing, and
long-lived keys whose public key is already published first; P2P handshakes
next; short-lived session keys last. Its output section asks for a
machine-readable cryptographic bill of materials (CBOM) in CycloneDX.

CycloneDX 1.7 (ECMA-424 2nd edition, schema release 1.7.2) is the current
version. It models algorithms as `cryptographic-asset` components with
`cryptoProperties.assetType = "algorithm"` and `algorithmProperties`
(`primitive`, `algorithmFamily`, `ellipticCurve`, `cryptoFunctions`,
`nistQuantumSecurityLevel`, where 0 means no NIST category is met), and
records where a component was found in `evidence.occurrences`.

## Decision

### 1. Exposure on every `PQC-INV-001` finding

Each finding gains four properties, kept in `pcara check` findings and
SARIF and so in CryptoSec audits:

| `exposure` | `exposure_rank` | Meaning |
|---|---:|---|
| `consensus-or-validator` | 1 | consensus, validator, block production, attestation, voting or staking keys |
| `transaction-or-wallet` | 2 | wallet, keystore and transaction or message signing and verification |
| `long-lived-published` | 3 | node or peer identity, certificates, release or root signing keys |
| `p2p-handshake` | 4 | peer-to-peer and network handshakes and transport encryption |
| `session` | 5 | ephemeral or per-session keys |
| `unclassified` | 6 | no signal |
| `dev-or-build-only` | 7 | dev or build dependencies only; not shipped |

`exposure_basis` names the evidence that decided it (for example
`function sign_attestation (caller of verify_block)`), and
`exposure_method` is `heuristic` today. The tier is the highest one any
signal supports. Signals, in order of strength:

1. the functions that use the imported names (snapshot references from
   the enclosing symbol), and, for Rust, the functions that call them up
   to two calls back, from the same name-based workspace index as
   ADR-0024;
2. the file's path;
3. the name of the package that holds the file.

Test functions (`#[test]`, `test_` names, `tests` or `#[cfg(test)]`
modules) are neither use sites nor callers, and names too common to
follow by name (`new`, `default`, `from`, `fmt`, `serialize` and the
like, or any name with more than twelve callers) end the caller walk. In
Solidity, voting and staking words mean token governance rather than
chain consensus and are ignored; a Solidity use with no other signal is
`transaction-or-wallet`, since contract signature checks verify account
signatures. Files under test, mock, fixture, testing or fuzz directories
are `dev-or-build-only`.

A Cargo dependency line takes the highest tier among that package's
import findings for the same crate, else its own path and package name.
A dependency in `dev-dependencies` or `build-dependencies` only is
`dev-or-build-only`. Severity stays `info`: the ranking orders the
inventory, it does not turn it into defects, so gates are unchanged.

### 2. A CycloneDX 1.7 CBOM in every CryptoSec audit

`cryptosec audit` writes `cbom.json`: a CycloneDX 1.7 JSON document built
from the audit's `PQC-INV-001` findings.

- One `cryptographic-asset` component per algorithm, with
  `algorithmProperties` filled only where the algorithm is unambiguous
  (`primitive`, `algorithmFamily`, `ellipticCurve`, `cryptoFunctions`) and
  `nistQuantumSecurityLevel: 0`.
- `evidence.occurrences` lists every finding location, with its exposure.
- `properties` in the `pcara:` namespace carry the best exposure, the
  family and the NIST replacement.
- Each library (for example `pkg:cargo/k256`) is a `library` component,
  and `dependencies[].provides` links it to the algorithms it provides.
- The document is deterministic: no timestamp, and a serial number
  derived from the audit ID.

The manifest lists it as a `cbom-json` artifact, so manifest digests, bundles
and signatures cover it. Audits written before this change, without
`cbom.json`, stay valid. Reports gain a "Quantum readiness" section that
lists the inventory by exposure.

Tests validate `cbom.json` against the official CycloneDX 1.7.2 JSON
schemas (Apache-2.0), vendored for that purpose.

### 3. What this does not claim

The ranking reads names, paths and calls; it does not prove what a key is
used for. A CBOM lists algorithms the code depends on or imports; it does
not find keys, certificates or protocols, and it is not a complete
cryptographic inventory of the running system. Both say so in their
limitations.

## Consequences

- `PQC-INV-001` findings gain properties; finding IDs do not change.
- New artifact kind `cbom-json` in `cryptosec-audit`, an additive change.
  Bundles of new audits include `cbom.json`; older bundles still verify.
- The benchmark adds an expected exposure to inventory items whose use is
  clear from the code, and reports how many the ranking matches.

## Alternatives considered

- **Raise severity by exposure.** Rejected: gates and comparisons would start
  failing on an inventory, and the tier is a heuristic.
- **CycloneDX 1.6.** Rejected: 1.7 is current and adds
  `algorithmFamily` and `ellipticCurve` enumerations that make the
  inventory queryable.
- **Ship the CycloneDX schema in the binary and validate every audit.**
  Deferred: about 400 KB for a document PCARA itself builds. Tests and CI
  validate it instead.
