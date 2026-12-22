# ADR-0024 — Data flow within one Rust crate for rules

**Status:** Accepted — 2026-12-22 (owner acceptance; proposed 2026-12-22)  
**Related:** [ADR-0019](ADR-0019-findings-and-first-rules.md) (open rules, `pcara check`), [ADR-0012](ADR-0012-cargo-packages-in-snapshot.md) (Cargo packages in the snapshot), `docs/CRYPTOSEC-BENCHMARK.md`

## Context

Pattern rules look at one function at a time. The CryptoSec benchmark shows
where that stops: most of its remaining published bugs are about data that is
kept or acted on before it is checked, and the check, when there is one,
often sits in a helper function. A rule that cannot see into the helper either
misses the bug or reports every caller of it. The snapshot records symbols,
imports and same-file references, but no call graph or data flow
(`call-graph` and `data-flow` are `unsupported` for every language).

## Decision

1. **A small data-flow pass lives in `pcara-rules`, not in the snapshot.** It
   is an analysis for rules, re-run from source like the other rules, so the
   snapshot schema and snapshot IDs do not change. It can move into the engine
   later if other tools need it.
2. **Scope is one Cargo package.** Checked Rust files are grouped by the
   package whose `root` contains them (ADR-0012); files outside any package
   form one group. Test files and test helpers or mocks are left out, and
   only public functions are reported, so private test functions are not.
3. **Inside a function** a value is followed from a parameter through `let`
   bindings and `for` loops to the calls whose arguments mention it. Closures
   and nested functions are not entered.
4. **Across the crate** every function is indexed by its simple name with the
   simple names it calls. A question such as "does this call verify?" is
   answered by the name itself or by following calls up to three deep. Names
   are not resolved by type: traits, generics, macros, overloads in different
   `impl` blocks and other crates are not followed, and same-named functions
   are merged. This is stated in `check.json`'s `not_checked`.
5. **First user: `RUST-UNVERIFIED-001`.** A public function takes signed data
   (a transaction, block, header, attestation, proof and similar, including
   through a generic bound) and passes it to a storing method on its own state
   (`insert`, `apply`, `push`, `commit`, `put`, `write` and similar) with no
   verification call before it in the function or in the crate functions it
   calls. It is not reported when every call of the function in its Cargo
   workspace comes after the caller passed one of the same values to a
   verification call, or passed a value bound from a verification call's
   result. Call sites are read across the workspace (packages that share a
   `workspace_manifest_path`); verification inside the storing function is
   judged with its own crate's functions. Types whose names say they were verified (`VerifiedUnminedTx`,
   `SemanticallyVerifiedBlock`), database transactions and unsigned
   transaction outputs are not signed data. Medium severity, candidate
   confidence.

## Consequences

- The BDK wallet advisory in the benchmark (unconfirmed transactions applied
  without verifying the wallet's own inputs) is reported at the exact call,
  and the fix commit is quiet there, because its new helper calls a verifier.
- Verification done through renamed values, struct fields, trait calls or
  callers outside the workspace, or by the type system beyond type names, is
  invisible, so storage and fork-choice layers that are fed
  verified data upstream are reported. Each finding is a question for a
  reviewer, and the benchmark doc lists them.
- The same index can later quiet `RUST-UNBOUNDED-001` when a limit lives in a
  helper. Reading callers across a workspace cut only 4 of 28 alarms; following
  values through method results and struct fields needs type information.

## Alternatives considered

- **Add a call graph to the snapshot.** Rejected for now: it would change the
  published snapshot schema and every snapshot ID for an analysis that is
  still name-based and experimental.
- **Use rust-analyzer or rustc's MIR.** Rejected for now: both need the crate
  to build, with its dependencies and build scripts, which ADR-0022 gates.
- **Whole-workspace scope.** Rejected for the first step: same-named functions
  across crates would merge into one, and the cost grows with the workspace.
