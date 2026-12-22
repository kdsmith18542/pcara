# ADR-0019 — First open rules, `pcara check` and a post-quantum inventory

**Status:** Accepted — 2026-12-22 (owner acceptance; proposed 2026-12-17)  
**Related:** [ADR-0006](ADR-0006-output-schemas.md) (schema rules); [ADR-0011](ADR-0011-cryptosec-language-order.md) (CryptoSec scope); [ADR-0012](ADR-0012-cargo-packages-in-snapshot.md) (Cargo packages in the snapshot); [ADR-0013](ADR-0013-cryptosec-module.md) (CryptoSec module); [ADR-0018](ADR-0018-rust-and-solidity-import-bindings.md) (Rust and Solidity import bindings, used by the post-quantum inventory); [`CONTRACTS-V1.md`](../CONTRACTS-V1.md)

This ADR replaces the findings format proposed in the unmerged PR #5 (which was numbered ADR-0014 there). That PR defined its own `findings.schema.json` `0.1.0`. This repository already publishes the normalized `finding` `1.0.0` contract and a SARIF 2.1.0 exporter, so the rules reuse them instead of adding a second findings format.

## Context

CryptoSec needs to report problems, not only describe code. That needs a first set of rules for the code most crypto audits skip (node, consensus and wallet code in Rust), and an inventory of cryptography that a quantum computer could break, so teams can plan the move to the NIST post-quantum standards. The findings must be readable by people and tools that already consume the `finding` contract, including `pcara sarif export` and `pcara cryptosec audit --sarif`.

## Decision

1. **Rules emit normalized findings.** `pcara-rules` produces `finding` `1.0.0` documents. Nothing new is added to the finding contract: the rule's own severity and confidence words are kept in `extensions.pcara` (`severity_label`, `confidence_label`, `rules_version`), and every finding is `status: candidate` with `rule-match` evidence from tool `pcara-rules`.
2. **`pcara check` runs a scan, then the rules.** It accepts every `pcara scan` option and writes, beside `snapshot.json` and `graph.json`:
   - `findings.json`: a JSON array of normalized findings, the same shape CryptoSec writes;
   - `findings.sarif`: SARIF 2.1.0 from the shared `pcara_analyzers::export_sarif`, the same document `pcara sarif export findings.json` produces;
   - `check.json`: a `check-report` `1.0.0` document (new published schema).
3. **`check.json` keeps coverage honest.** A finding list cannot say what was not looked at, and an empty list is not evidence of safety. The check report names the rules that ran, files checked per language, files skipped with the reason, manifests read, and what the rules do not check. It also carries severity counts. It names the `snapshot_id` it was produced against.
4. **Confidence has three states and maps onto the existing enum.** `confirmed` (the code itself shows the fact, such as an import of an ECDSA library or an `unsafe` block) becomes `high`; `likely` (a pattern that usually means a problem) becomes `medium`; `candidate` (a person has to look) becomes `low`. Rules never claim more than they read. Severity `info` is written `informational` in the finding contract.
5. **Rules read source, never run it.** Rules re-parse the files the scan analysed, with the same Tree-sitter grammars. A file is skipped, and listed as skipped, when its content no longer matches the scan's hash, its parse failed, it is vendored or generated, it is not UTF-8, or it is Rust test code. Source paths are resolved inside the scan root only.
6. **First rule set** (`pcara-rules`, open source in the engine):
   - `PQC-INV-001`: post-quantum inventory. Cargo dependencies, imports in Rust, Python, TypeScript and Solidity, and `ecrecover` calls that use RSA, ECDSA, EdDSA, ECDH or similar. Each finding names the algorithm family and the NIST replacement (ML-KEM, ML-DSA, SLH-DSA), at `informational` severity. It uses the import bindings the snapshot already records.
   - `RUST-UNSAFE-001`: `unsafe` blocks, functions, impls and traits.
   - `RUST-SECRET-001`: `#[derive(Debug)]` on a type whose name or fields look like key material.
   - `RUST-ARITH-001`: unchecked `+`, `-`, `*` on amount-like values.
   - `RUST-PANIC-001`: `unwrap`, `expect` and indexing on values that come from untrusted input in the same function.
   - `RUST-NONDET-001`: hash-map iteration order, wall-clock time, randomness and floating point in consensus code.
7. **Finding IDs are stable.** `finding_id` is a hash of rule, path, location key and ordinal, so it is the same across runs and machines. Output is deterministic and covered by golden tests.
8. **Exit code 3.** `pcara check --fail-on <severity>` exits `3` when any finding is at or above that severity, the same code `pcara cryptosec gate` uses for a policy failure. Outputs are written before the exit. Without `--fail-on`, findings never change the exit code. A partial scan still exits `4` unless `--allow-partial` is given.

## Consequences

- The paid CryptoSec product can add rules, triage and reports on top of open, documented contracts. `findings.sarif` from `pcara check` imports into `pcara cryptosec audit --sarif` and arrives as candidate findings.
- Untrusted input is recognised by parameter names and types inside one function. Data flow across functions, call-graph reachability, macro expansion and `overflow-checks` in Cargo profiles are not read yet, and `not_checked` in `check.json` says so in every report.
- Severity and wording of the first rules need tuning against the benchmark corpus. The `rust-crypto` fixture exercises each rule and is not a measure of precision.
- `check-report` is a new published schema (`1.0.0`), mirrored into `crates/pcara-export/schemas/` and registered in `registry.json`.

## Alternatives considered

- **A separate findings schema (PR #5's `findings.schema.json` `0.1.0`).** Rejected: it duplicates `finding` `1.0.0` and would need its own SARIF writer, so two tools would emit differently shaped findings.
- **Findings inside the snapshot.** Rejected: every rule change would move the snapshot schema and every snapshot ID.
- **SARIF as the only format.** Rejected: SARIF has no place for coverage or for the snapshot link.
- **Regex rules.** Rejected: they cannot tell code from comments or know the enclosing function.
