# Phase 1 implementation plan — PCARA Rust vertical slice

**Status:** Implemented (M1.1–M1.6); see [`PHASE-1-STATUS.md`](PHASE-1-STATUS.md) for evidence. Depends on G0 ratification of ADR-0001…ADR-0006; implementation proceeded under provisional adoption.
**Date:** 2026-12-03  
**Scope:** Phases 1 only (`../07-IMPLEMENTATION-ROADMAP.md` §3). Phase 2 bridges are planned separately.  
**Related:** `CURRENT_STATE.md`; `docs/adr/`; specification pack `../../docs/02-PCARA-TECHNICAL-ARCHITECTURE.md` §2–§6.

## 1. Goal and non-goals

Goal: a fresh checkout can run

```sh
cargo run -p pcara-cli -- scan fixtures/polyglot-basic --output /tmp/pcara-out
```

and produce a stable, schema-valid JSON snapshot and graph for Python and TypeScript, with per-language capability reporting, without Postgres, Redis, ChromaDB, Docker, network or AI.

Non-goals for Phase 1:

- No call graph, data-flow, type inference, macro expansion or compiler adapters.
- No languages beyond Python and TypeScript (Rust, C, C++, Go, C#, Java, Solidity, Vyper are deferred).
- No bridge extraction (Phase 2), no AI (Phase 3), no hosted API, no UI migration.
- No repository script/binary execution. Parsing is passive.
- No incremental engine beyond recording content hashes for Phase 2 (full scan only is acceptable in Phase 1).

## 2. Workspace and crate responsibilities

Create only the crates that have a first tested responsibility:

```text
pcara/
  Cargo.toml                     # workspace, resolver = "2", shared lints/profile
  crates/
    pcara-core/                  # facade, config, errors, scan orchestration
    pcara-project/               # discovery, ignore/exclusion rules, snapshot identity
    pcara-language/              # language registry, parser adapter trait, capability tiers
    pcara-parser-ts/             # tree-sitter bindings for Python + TypeScript
    pcara-semantic/              # normalized files/symbols/imports/source ranges
    pcara-graph/                 # nodes, edges, in-memory graph, deterministic ordering
    pcara-export/                # snapshot/graph JSON + JSONL, schema validation hooks
    pcara-cli/                   # clap entry point: scan, languages, doctor, validate
  schemas/
    project-snapshot.schema.json
    graph.schema.json
  fixtures/
    python-basic/
    typescript-basic/
    polyglot-basic/
    malformed/
  docs/adr/                      # existing
```

Dependency direction: `pcara-cli` → `pcara-core` → (`pcara-project`, `pcara-language`, `pcara-graph`, `pcara-export`) → `pcara-semantic`; `pcara-parser-ts` implements `pcara-language` traits. No crate depends on the CLI, the web layer or a database.

Proposed external crates (pin exact versions in `Cargo.lock`): `clap` (derive), `serde`/`serde_json`, `thiserror`, `sha2`, `hex`, `walkdir` or `ignore`, `tree-sitter`, `tree-sitter-python`, `tree-sitter-typescript`, `jsonschema` (dev/validation), `insta` or a small golden-file harness (dev). Do not add an async runtime in Phase 1.

## 3. Contract draft (v0.1)

These fields are the minimum; names may change before the 1.0 schema, but the shape is the Phase 1 target. `schema_version` is `"0.1.0"` during Phase 1 and becomes `"1.0.0"` at the Phase 1 gate if the compatibility rules hold.

### 3.1 Snapshot

```json
{
  "schema_version": "0.1.0",
  "snapshot_id": "pcara:sha256:...",
  "producer": {"product": "pcara", "product_version": "0.1.0", "engine_version": "0.1.0"},
  "repository": {"root_name": "polyglot-basic", "vcs": "none", "revision": null},
  "profile": "default",
  "created_at": "2026-12-03T00:00:00Z",
  "files": [ /* FileRecord */ ],
  "symbols": [ /* Symbol */ ],
  "imports": [ /* Dependency */ ],
  "languages": [ /* LanguageCapability */ ],
  "diagnostics": [ /* Diagnostic */ ],
  "limitations": ["reference-resolution: unresolved", "call-graph: unsupported"]
}
```

### 3.2 FileRecord

`file_id`, repository-relative POSIX `path`, `content_sha256`, `size_bytes`, `language`, `generated` (nullable bool), `vendored` (bool), `parse_status` (`parsed` | `partial` | `failed` | `skipped`), `parse_errors` (array of range/message).

### 3.3 Symbol

`symbol_id`, `file_id`, `language`, `kind` (`module` | `class` | `function` | `method` | `variable` | `interface` | `type` | `other`), `name`, `qualified_name`, `range` (`start_line`, `start_column`, `end_line`, `end_column`, `start_byte`, `end_byte`), `signature` (nullable), `exported` (nullable), `evidence` (`{method: "tree-sitter", parser: "...", parser_version: "..."}`).

### 3.4 Dependency (import/module edge)

`source_file_id`, `target` (raw module/import string), `target_file_id` (nullable, only when resolved), `kind` (`import` | `require` | `include` | `module`), `range`, `resolution` (`resolved` | `unresolved` | `heuristic`), `evidence`.

### 3.5 Graph

`nodes` (one per file and symbol, with stable IDs and labels) and `edges` (`contains`, `imports`, `declares`, `references` where available). Every edge has `edge_id`, `source`, `target`, `kind`, `confidence`, `evidence`. **Phase 1 amendment (2026-12-05):** reference edges are emitted only when a same-file target is unambiguous. Unresolved references are not emitted; the omission is declared in snapshot `limitations`. A cross-file resolver and an explicit unresolved-reference model are Phase 2 deliverables. This supersedes the earlier draft expectation that unresolved edges would be emitted in Phase 1.

### 3.6 Determinism

- Sort files by relative path, symbols by (path, start_byte, kind, name), edges by (source, target, kind, evidence).
- Exclude `created_at`, absolute paths, host names and durations from stable comparison.
- `snapshot_id` = SHA-256 over a canonical serialization of sorted file content hashes + engine version + profile. Re-running on identical input/tool versions reproduces it.
- JSON is canonical: UTF-8, LF, 2-space indent for human output; a compact canonical form is used for hashing.

## 4. CLI behavior

| Command | Phase 1 output |
|---|---|
| `pcara scan <path> --output <dir>` | writes `snapshot.json` + `graph.json`; prints a one-line summary to stderr unless `--json` |
| `pcara languages <path>` | table/JSON of detected languages, file counts, capability tiers |
| `pcara validate <file>` | schema + internal-reference validation; exit 0/1 |
| `pcara doctor` | workspace writability, schema availability, parser versions |

Exit codes follow ADR-0002. `scan` refuses to overwrite an existing output unless `--force`. It never writes outside `--output`.

## 5. Language support for Phase 1

| Language | Detection | Syntax | Symbols | Imports | References | Call graph | Data flow |
|---|---|---|---|---|---|---|---|
| Python | `.py` | Tree-sitter | classes, functions, methods, variables (declaration-level) | `import` / `from` | name-based, unresolved | unsupported | unsupported |
| TypeScript | `.ts`, `.tsx` | Tree-sitter | classes, interfaces, functions, methods, types, exported declarations | `import` / `export from` | name-based, unresolved | unsupported | unsupported |

Capability tiers are written per language in every snapshot. `pcara languages` must show the same truth.

## 6. Fixtures and tests

Fixtures:

- `python-basic/`: package with classes, functions, relative/absolute imports, one syntax error file, one vendored directory that must be excluded.
- `typescript-basic/`: classes, interfaces, type aliases, imports, `tsx` file, one malformed file.
- `polyglot-basic/`: small Python + TypeScript pair with a shared JSON config; no bridge claim yet.
- `malformed/`: empty file, binary-ish file, invalid UTF-8, deep path, symlink escape attempt.

Test layers:

1. Unit tests per crate (discovery rules, hash/ID stability, range normalization, exclusion logic).
2. Golden CLI tests: run the binary against each fixture, compare canonical snapshot/graph JSON (with volatile fields removed).
3. Schema validation: every golden output validates against `schemas/*.json`.
4. Negative tests: malformed files produce `partial`/`failed` with diagnostics, not panics; symlink/path traversal is refused; unsupported extension is skipped visibly.
5. Determinism test: two runs produce identical canonical bytes/snapshot ID.
6. Performance smoke: record wall time and peak RSS on a medium fixture; store the numbers for gate G1.

CI: a single job that runs `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test --workspace`, and the golden CLI tests. v1 Compose is not part of Phase 1 CI.

## 7. Milestones

| Milestone | Deliverable | Evidence |
|---|---|---|
| M1.1 | Workspace + CI skeleton, `pcara doctor` | `cargo test` green; CI job |
| M1.2 | Project discovery, exclusions, content hashing, snapshot identity | unit + fixture tests |
| M1.3 | Python parser adapter + normalized symbols/imports | golden `python-basic` |
| M1.4 | TypeScript/TSX adapter + capability registry | golden `typescript-basic` |
| M1.5 | Graph + JSON/JSONL export + schema validation | `pcara validate` + golden `polyglot-basic` |
| M1.6 | CLI polish, determinism, error/exit-code tests, performance record | gate G1 report |

Gate G1 evidence must include: elapsed time, where time went, achieved capability tiers, known limitations, and whether the same input reproduces the same output. If Rust delivery is not acceptable, reopen pack ADR-002 before widening languages.

## 8. Acceptance checklist (from `../07-IMPLEMENTATION-ROADMAP.md`)

- [x] Fresh checkout runs `pcara scan <fixture>`.
- [x] Same input/tool versions produce stable normalized output (excluding volatile fields).
- [x] Parse errors and unsupported constructs are reported.
- [x] No repository scripts or binaries are executed.
- [x] Unit and golden fixture tests pass in CI.
- [x] Snapshot and graph validate against published schemas.
- [x] Capability tiers are reported per language.
- [x] `pcara scan` works with no database, Redis, ChromaDB, Docker, network or AI.

## 9. Risks and open questions

| Risk | Mitigation |
|---|---|
| TypeScript grammar complexity (TSX, decorators) inflates the slice | Start with `.ts` + `.tsx` fixtures; report unsupported constructs explicitly; do not chase full semantic parity. |
| Tree-sitter symbol extraction is not name resolution | Mark references unresolved; do not claim call graph; plan compiler adapters for later. |
| Golden files become brittle | Use canonical JSON, explicit volatile-field filtering, and review diffs as contract changes. |
| Snapshot IDs change unexpectedly | Hash only stable inputs; test determinism across runs and machines; document ID inputs. |
| Scope creep from v1 languages | Enforce the two-language limit; defer Go/Java/C#/Rust/C/C++ to measured demand. |
| Performance on large repos | Add path/size limits and a benchmark fixture; do not optimize before correctness. |

Open questions for G0/G1:

1. Should Phase 1 emit JSONL in addition to JSON, or defer JSONL to Phase 2 when collections grow?
2. Is a minimal `pcara compare` needed for the Phase 1 gate, or is full-scan determinism enough?
3. Which repository fixture should be the first “real” performance sample, given the corpus must be safe to clone and redistribute?
4. Do we publish the 1.0 schema at the end of Phase 1 or keep 0.x until Phase 2 bridge fields exist?
