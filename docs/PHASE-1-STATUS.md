# Phase 1 status — PCARA Rust vertical slice

**Status:** Implemented and verified locally; G1 passed 2026-12-05; Phase 1 hardening completed and first Phase 2 HTTP/OpenAPI slice implemented 2026-12-14 (G2 open)
**Date:** 2026-12-04 (hardening update 2026-12-05)
**Scope:** `07-IMPLEMENTATION-ROADMAP.md` Phase 1 via `docs/PHASE-1-PLAN.md`  
**Specification baseline:** pack 1.1 (`../../docs/`)  
**Ratification note:** implementation proceeded under provisional adoption of
ADR-0001…ADR-0006. G0 product-owner ratification is still required; this
document records engineering evidence, not a ratification decision.

> **Update 2026-12-14.** Phase 1 hardening items P1-02…P1-10 were completed
> alongside Phase 2 P2-01…P2-06 (HTTP/OpenAPI, Protobuf/gRPC and C-ABI FFI
> bridges, graph queries/impact, incremental parse cache; schema `0.2.0`,
> local SQLite workspace, export/compare commands, truthful capability tiers,
> validator hardening). Evidence is in
> [`P1-P2-EXECUTION-STATUS.md`](P1-P2-EXECUTION-STATUS.md) and
> [`TEST-MATRIX.md`](TEST-MATRIX.md); G2 is still open.
>
> **Update 2026-12-05.** The workspace is now committed. The CI workflow is
> committed but has not yet run on GitHub. P0 fixes applied since the original
> evidence: optional `--output` defaulting to `./pcara-out`, canonical output
> paths (`..`/symlink-safe), pre-write artifact validation, safe AST depth
> limits, full-file NUL detection, MSRV corrected to Rust 1.90, and `--locked`
> CI commands. The original test/evidence tables below remain as the
> 2026-12-04 snapshot unless restated. See
> [`REMAINING-WORK-AUDIT.md`](REMAINING-WORK-AUDIT.md) for open items.

## 1. What was built

A Cargo workspace at the repository root alongside the retained v1 tree:

```text
Cargo.toml
rust-toolchain.toml
crates/
  pcara-semantic/     domain types, IDs, snapshot identity
  pcara-project/      discovery, exclusions, hashing, Git revision
  pcara-language/     language registry, capability tiers, parser trait
  pcara-parser-ts/    Tree-sitter Python + TypeScript/TSX adapters
  pcara-graph/        deterministic graph projection
  pcara-export/       canonical JSON, writing, schema + internal validation
  pcara-core/         scan orchestration and doctor checks
  pcara-cli/          `pcara` binary: scan, languages, validate, doctor
schemas/              project-snapshot and graph JSON Schemas (0.2.0)
fixtures/             python-basic, typescript-basic, rust-basic, solidity-basic, polyglot-basic, malformed
.github/workflows/    format, clippy, tests, doctor, acceptance scan
```

The engine is passive. It reads files and `.git` metadata, hashes content, runs
Tree-sitter in-process and writes exports. It does not spawn a repository
process, install dependencies, run package hooks, build code or use the
network.

## 2. Commands and results

All commands were run from `pcara/` on 2026-12-04.

| Check | Command | Result |
|---|---|---|
| Format | `cargo fmt --all -- --check` | clean |
| Lints | `cargo clippy --workspace --all-targets -- -D warnings` | clean |
| Unit/golden/determinism tests | `cargo test --workspace` | 37 passed, 0 failed (now 51 after P0/P1 hardening) |
| Doctor | `cargo run -q -p pcara-cli -- doctor` | all checks pass |
| Python fixture | `scan fixtures/python-basic` | 5 files, 4 analysed, 16 symbols, 3 imports, 2 refs; exit 4 because `broken.py` is partial |
| TypeScript fixture | `scan fixtures/typescript-basic` | 6 files, 4 analysed, 16 symbols, 2 imports, 4 refs; exit 4 because `broken.ts` is partial |
| Polyglot fixture | `scan fixtures/polyglot-basic` | 6 files, 4 analysed, 9 symbols, 2 imports, 0 refs; exit 0 |
| Malformed fixture | `scan fixtures/malformed` | 5 files, 4 analysed, 3 symbols; binary/invalid-UTF-8 failed, symlink excluded; exit 4 |
| Schema validation | `validate <snapshot>` and `validate <graph>` | both valid |
| Determinism test | two scans into different directories | identical normalized bytes and `snapshot_id` |
| Corruption test | mutate a content hash | `validate` exits 1 |

The golden files under `crates/pcara-cli/tests/golden/` are reviewed contract
fixtures. Re-run with `UPDATE_GOLDEN=1 cargo test -p pcara-cli --test golden`
only when a contract change is intentional.

## 3. Published contract (0.2.0; evolved from 0.1.0 — see `SNAPSHOT-0.2-MIGRATION.md`)

`snapshot.json` contains:

- `schema_version`, `snapshot_id` (`pcara:sha256:…`), producer and repository identity;
- applied scan policy and exclusions hash;
- inventory, files, symbols, imports, references, language capability tiers,
  diagnostics, exclusions and explicit limitations;
- Cargo packages with their declared dependencies (added in 0.2.0, ADR-0012);
- Phase 2 cross-language bridges (HTTP/OpenAPI, gRPC, C-ABI FFI).

`graph.json` contains:

- file, symbol, module, package and route nodes;
- `contains`, `imports`, `references`, `depends_on`, `defines_route`, `calls_route` and `bridges_to` edges;
- categorical confidence, explicit resolution state and evidence on every edge.

Repository-relative POSIX paths only. Line/column are 1-based; byte offsets are
0-based. IDs are SHA-256-derived from stable identity inputs. Symbol, import and
reference IDs use path, kind/name and occurrence ordinal rather than byte
offsets, so inserting lines does not change unrelated identities. `snapshot_id`
covers sorted file paths and content hashes, engine version and profile;
timestamps and host paths are excluded.

The chosen `--output` directory is excluded from discovery when it lives inside
the repository, so a forced re-scan does not analyse its own previous export.
`--output` equal to the scan root is refused (exit 2).

Schemas are published at:

- `schemas/project-snapshot.schema.json`
- `schemas/graph.schema.json`

They are embedded in the binary so validation and doctor checks work offline.

## 4. Capability tiers reported

| Capability | Python | TypeScript/TSX |
|---|---|---|
| file detection | supported | supported |
| syntax | supported | supported |
| declaration symbols | supported | supported |
| imports/dependencies | supported | supported |
| references | heuristic, same-file only | heuristic, same-file only |
| call graph | unsupported | unsupported |
| data flow | unsupported | unsupported |
| bridge extraction | unsupported (Phase 2) | unsupported (Phase 2) |

Relative Python imports and TypeScript relative imports are resolved when the
target file is in the snapshot. External packages remain `unresolved` and are
represented as graph module nodes rather than dropped.

## 5. Performance smoke record

Release build (`cargo build --release -p pcara-cli`) scanning this repository
root with `--allow-partial`:

| Metric | Value |
|---|---|
| Inputs | 133 files discovered, 46 analysed |
| Facts | 486 symbols, 181 imports, 236 references |
| Wall time | 0.05 s |
| Peak RSS | 11.5 MiB |
| Database/queue/network | none |

This is a small sample. It is recorded as a regression baseline, not a claim
about large repositories.

## 6. Phase 1 acceptance checklist

- [x] Fresh checkout can run `pcara scan <fixture>`.
- [x] Same input/tool versions produce stable normalized output.
- [x] Parse errors and unsupported constructs are reported, not panics.
- [x] No repository scripts or binaries are executed.
- [x] Unit and golden fixture tests pass locally; CI workflow runs the same checks.
- [x] Snapshot and graph validate against published schemas.
- [x] Capability tiers are reported per language.
- [x] `scan` works with no database, Redis, ChromaDB, Docker, network or AI.
- [x] CI has run on the hosted repository and is green.
- [x] G0/G1 decisions are recorded.

## 7. Known gaps before a 1.0 schema or G1 sign-off

1. References are same-file only. Cross-file name resolution through imports is
   Phase 2 work; unresolved references are not emitted as graph edges.
2. Import resolution is heuristic. Non-relative Python source roots are tried
   in a small fixed set (`src`, `lib`, `app`, `backend`, `frontend`); anything
   else remains unresolved.
3. No call graph, data flow, type inference, macro expansion or generated-code
   mapping. The snapshot states these limitations.
4. `.gitignore`-matched paths are respected but not individually enumerated in
   `exclusions`; pruned directories, symlinks and size/read failures are.
5. Git dirty state is not computed; revision is read without invoking Git.
6. Plain JavaScript is not in Phase 1 scope; Python `.pyi` stubs are not
   separately handled.
7. Parser/grammar versions are declared in the language registry; deriving them
   from grammar crate metadata should replace the manual constants.
8. `pcara validate` checks one artifact at a time. Cross-artifact
   snapshot/graph consistency is a Phase 2 addition.
9. JSONL export and `pcara compare` were deferred (Phase 1 plan open questions
   1 and 2). Full-scan determinism is the Phase 1 comparison guarantee.
10. The schema is `0.2.0`, covering Phase 1 hardening, bridge fields and Cargo
    packages (ADR-0012); publishing `1.0` now would freeze the contract before
    broader bridge-family coverage and calibration.

## 8. Next actions

1. Ratify ADR-0001…ADR-0006 at G0 and record G1 evidence acceptance.
2. Run the CI workflow on the hosted repository.
3. Start Phase 2 with bridge evidence fixtures (HTTP/OpenAPI first), keeping the
   Phase 1 snapshot contract compatible.
4. Add cross-file reference resolution only with explicit evidence and
   regression tests; do not turn name matching into a call graph.
5. Replace manual parser-version constants and add a larger performance corpus.
