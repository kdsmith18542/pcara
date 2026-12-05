# PCARA remaining-work audit and execution plan

**Date:** 2026-12-05  
**Baseline:** `main` at `5b41d2b` plus an uncommitted working tree  
**Specification:** Polyglot.Guru / PCARA pack 1.1 (`../../docs/`)  
**Status:** Audit complete; execution not started.  
**Method:** source inspection plus local verification, not status-document review.
Four independent audits covered the Rust engine, spec/ADR conformance, the v1
stack, and CI/release hygiene. All Cargo commands ran under
`flock -w 7200 /tmp/opencode/compile.lock`.

## 0. Progress update — 2026-12-05

P0 execution started after the audit. Current status:

| Item | Status | Evidence |
|---|---|---|
| P0-01 v1 baseline committed | Done | commit `08076bd` |
| P0-02 Phase 1 committed | Done | commit `e3aaded` |
| P0-03 CI committed | Done | hosted run 47562189644 green (Rust, MSRV, v1 config/auth) |
| P0-04 build contract | Done | toolchain pinned to 1.100.1; MSRV 1.90 job; `--locked` |
| P0-05 CLI contract | Done | `scan <fixture>` defaults to `./pcara-out`; ADR-0002 reserves exit 3 |
| P0-06 output canonicalization | Done | `..`/symlink/root tests pass |
| P0-07 stack safety | Done | deep-nesting scan is partial, not a crash |
| P0-08 pre-write validation | Done | invalid profile/date/range/target/evidence rejected |
| P0-09 unresolved references | Done — contract amended | Phase 1 defers unresolved emission to Phase 2 and declares it in snapshot limitations (2026-12-05) |
| P0-10 v1 profile gate | Done | `docker compose config --services` is empty by default |
| P0-11 socket + JWT | Done | socket removed; JWT fail-closed with runtime test; ports bound to localhost |
| P0-12 docs truth | Done | README, status, ADRs, Makefile, env example, branding updated |
| P0-13 gate review | Done | G0 passed; G1 passed 2026-12-05; see `docs/G0-G1-REVIEW.md` |
| P1-01 stable semantic IDs | Done | IDs use path/kind/qualified-name/ordinal; line-shift regression test added |
| P1-04 validator hardening | Partial | dates, ranges, evidence and pre-write validation done; cross-artifact checks pending |
| P1-05 generated detection | Done | repository-relative path test added |
| P1-06 edge semantics | Partial | full-file NUL, uppercase module names and error wording fixed; byte columns/subdir VCS remain |

Local verification after the fixes: 51 tests pass, fmt/clippy clean, all four
fixtures scan and validate, and `doctor` passes. Hosted CI run
[47562189644](https://github.com/kdsmith18542/pcara/actions/runs/47562189644)
is green; G1 is recorded as passed in `docs/G0-G1-REVIEW.md`.

## 1. Verdict
| Area | State |
|---|---|
| Phase 0 audit | Content complete; G0 not signed |
| Phase 1 Rust slice | Real and working locally; not committed or gate-ready |
| Phase 2 bridge graph | Not started |
| Phase 3 contracts/extensions/AI | Not started |
| v1 Python stack | Still the default runtime; R1–R10 mostly open |
| Phases 4–9 (PolyForge/CryptoSec) | No code; gated/exploratory by design |

The project is **not** at a gate. The immediate objective is to make the
existing work reproducible, safe to start, and honest, then take G0/G1.
Do not begin Phase 2 until the P0 items in §3 are complete.

## 2. Verified current state

- Rust workspace: 8 crates, ~5.3k lines, Python + TypeScript/TSX Tree-sitter
  parsing, snapshot/graph JSON, schema 0.1.0, CLI `scan` / `languages` /
  `validate` / `doctor`.
- `cargo fmt --check`: clean. `cargo clippy --workspace --all-targets -- -D
  warnings`: clean. `cargo test --workspace`: **37 passed, 0 failed** (13
  golden CLI + 24 unit). `doctor`: pass. Four fixture scans validate.
- Self-scan reproduces the status-doc counts: 133 files discovered, 46
  analysed, 486 symbols, 181 imports, 236 references; release smoke 0.05 s,
  ~10.8 MiB.
- Determinism holds for ordinary paths; output-path edge cases and invalid
  inputs break it (§4).
- **Everything above is untracked.** `git ls-files` returns nothing for
  `Cargo.toml`, `Cargo.lock`, `crates/`, `schemas/`, `fixtures/`, `.github/`,
  `docs/adr/`, or `docs/PHASE-1-*`. A fresh clone is v1 only.
- v1 Compose has 9 services and no profiles, so `docker compose up` still
  starts it by default. The 16 v1 baseline fixes are uncommitted and
  load-bearing.

## 3. P0 — gate blockers (execute in order)

| ID | Task | Owner | Depends on | Acceptance | Est. |
|---|---|---|---|---|---|
| P0-01 | Commit the v1 baseline fixes as their own commit(s), before any Phase 1 content. | Platform | — | `git diff` contains no v2 files; v1 still starts as before; commit message records the 16 fixes. | S |
| P0-02 | Commit the Phase 1 workspace in logical commits (crates, schemas, fixtures, docs, CI, ADRs). | Rust engineer | P0-01 | `git archive HEAD` contains `Cargo.toml`, `Cargo.lock`, `crates/`, `schemas/`, `fixtures/`, CI. | M |
| P0-03 | Make CI real: run the committed workflow on push/PR, require fmt, clippy, tests, doctor, all four fixture scans, validation, determinism. Add `--locked`, `permissions`, timeouts. | Platform | P0-02 | CI run is green on the branch and linked from the G1 report; a fresh clone reproduces it locally. | S |
| P0-04 | Fix the build contract: pin an exact toolchain, commit `Cargo.lock`, raise or fix MSRV (tree-sitter 0.27 requires Rust 1.90, not 1.85), add `--locked`. | Rust engineer | P0-02 | `cargo build --locked` on a clean checkout with the pinned toolchain; documented MSRV matches `Cargo.toml` and CI. | S/M |
| P0-05 | Align the CLI contract: make `pcara scan <fixture>` work without `--output` or amend ADR-0002/G1 acceptance; define exit 3 (or remove it from the contract). | Rust engineer + product owner | P0-02 | Acceptance command in the roadmap runs verbatim; exit-code tests cover 0/1/2/4 (and 3 if retained). | S |
| P0-06 | Canonicalize `--output` and exclusion paths against the scan root (resolve `..` and symlinks). | Rust engineer | — | Tests: `--output repo/sub/..`, symlinked output, and `--output` equal to root are all refused; rescan cannot ingest its own export. | S |
| P0-07 | Make AST traversal stack-safe and add deep-nesting/fuzz regression tests. | Rust engineer | — | A 40 KB file with 20k nested parentheses produces a diagnostic/partial result, never exit 134 or a crash. | M |
| P0-08 | Validate before writing: reject empty profile, empty import targets, invalid dates, reversed ranges, missing edge evidence, policy/profile mismatch. | Rust engineer | — | `scan` never exits 0 with artifacts that `pcara validate` rejects; invariant tests run on every fixture. | S/M |
| P0-09 | Resolve the unresolved-reference contract: emit `unresolved` edges as specified, or formally amend the plan and schema. Add regression coverage. | Rust engineer + product owner | — | Tests assert the chosen behavior; schema/docs/code agree. | S/M |
| P0-10 | Gate v1 behind a `legacy` Compose profile and explicit `make v1-*` targets; rewrite the default quick start around the Rust CLI. | Platform | P0-01 | `docker compose up` starts no v1 services by default; documented v1 commands are explicit; README points to Rust first. | M |
| P0-11 | Remove the Docker socket mount and make v1 auth fail closed. | Platform | P0-10 | Compose has no `/var/run/docker.sock`; API refuses to start when `JWT_SECRET` is unset or the placeholder; Compose passes the secret. | S |
| P0-12 | Correct status/README claims: fresh checkout, CI, scan command, capability tiers, unresolved references, ADR-0005 status, repo URL. | Docs/release | P0-01…P0-09 | No doc claims behavior that a fresh clone + CI cannot demonstrate; ADR-0005 has one status. | S |
| P0-13 | Prepare and hold the G0/G1 review package. | Product owner | P0-01…P0-12 | ADRs ratified/rejected, actual-vs-estimate recorded, blockers closed or explicitly waived, gate decision written. | S |

**P0 exit criteria**

- A fresh clone builds with the pinned toolchain and passes CI.
- `pcara scan <fixture>` works as the roadmap states, for all four fixtures,
  and every successful scan validates.
- No P0 path can crash, write into its own input, or emit invalid artifacts.
- v1 is opt-in, has no Docker socket, and cannot start with a default JWT
  secret.
- Documentation describes only behavior demonstrated by the committed tree.
- G0/G1 decisions are recorded, not implied.

## 4. Phase 1 hardening backlog (P1)

| ID | Work | Owner | Acceptance | Est. |
|---|---|---|---|---|
| P1-01 | Stable semantic IDs: stop deriving symbol/edge IDs from `start_byte`; add file- and symbol-level diff matching tests. | Rust | Inserting a line does not change identity for unchanged declarations; diff distinguishes modified from add/remove. | L |
| P1-02 | Preserve import bindings (imported names, aliases, `from . import models`); add cross-file resolver with evidence. | Rust | Binding fixtures cover Python relative/absolute and TS named/default/namespace imports; unresolved stays visible. | L |
| P1-03 | Truthful capability tiers: report achieved tiers from scan results, not static constants; include imports and bridge-extraction in CLI output. | Rust | Malformed fixture does not claim syntax “supported” for failed files; CLI matches snapshot. | S |
| P1-04 | Harden `validate`: dates, ranges, evidence, profiles, policy and cross-artifact consistency. | Rust | Negative tests for each invariant fail validation with actionable messages. | M |
| P1-05 | Fix discovery: generated/vendored detection must use repo-relative paths and parse-relevant rules. | Rust | Repo under a `/generated/` parent is not blanket-marked; vendored fixture behaves as documented. | S |
| P1-06 | Fix edge semantics: uppercase extensions, byte vs character columns, NUL beyond 8 KB, `vcs` for subdirectory scans, read-error wording. | Rust | Targeted tests for each case; diagnostics name the actual failure. | S/M |
| P1-07 | Extend the snapshot contract toward docs/06 §5: origin/commit/tree hash, completeness, artifacts, analysis metadata; include policy + parser/grammar versions in `snapshot_id`. | Rust + architecture | Schema 0.2 proposal and migration note; determinism tests updated. | M |
| P1-08 | Add JSONL export, DOT/GraphML, human report, and `compare` (at least file-level). | Rust | Golden tests for each format; compare exits predictably. | M |
| P1-09 | Decide and, if in scope, implement SQLite/content-addressed local store (ADR-0005). | Architecture + Rust | Decision recorded; if implemented, backup/export and no-service startup tests pass. | L |
| P1-10 | Strengthen tests: raw-byte determinism, `..`/symlink outputs, depth/fuzz, successful-scan-validates, dates/ranges/evidence, Unicode/CRLF/BOM/NUL, import bindings; run all fixtures in CI. | Rust | CI coverage report maps every P0/P1 fix to a test. | M |

## 5. Phase 2 — bridge graph (not started)

| ID | Work | Owner | Acceptance | Est. |
|---|---|---|---|---|
| P2-01 | Bridge/identity ADR and schema 0.2: Bridge record, evidence with file/range/extractor/version/facts, `confirmed`/`candidate`/`inferred`/`unresolved`, expanded node/edge kinds. | Architecture + Rust | ADR ratified; schema and types merged before extractors. | L |
| P2-02 | HTTP/OpenAPI extractor: routes, decorators, URL templates, methods, OpenAPI operations, generated clients. | Rust | Positive and negative fixtures; confirmed vs candidate distinguished; removing either endpoint updates/removes the bridge. | L |
| P2-03 | Protobuf/gRPC extractor. | Rust | Service/method/package correlation fixtures; versioned package IDs tested. | L |
| P2-04 | C-ABI FFI extractor. | Rust | Header/export/consumer fixtures for C/Rust/Python (`ctypes`/CFFI). | L |
| P2-05 | Graph queries: path traversal, connected components, cycles, impact/blast radius. | Rust | CLI `graph`, `query`, `impact`; deterministic golden outputs. | M/L |
| P2-06 | Snapshot diff + incremental invalidation with SQLite/content-addressed cache; `--no-cache` and cache inspection. | Rust | Incremental result equals full scan on mutation corpus; deleted/renamed endpoints leave no stale edges. | L |
| P2-07 | Real-repository G2 corpus (at least two OSS polyglot repos) and evidence report. | Product + Rust | Reproducible commands, pinned commits, measured precision/recall and known misses. | L |

Docs estimate Phase 2 at 40–65 engineer-days. Treat that as optimistic until
P1-01/P1-02/P2-01 are done.

## 6. Phase 3 — integration, extension protocol, AI (not started)

| ID | Work | Owner | Acceptance | Est. |
|---|---|---|---|---|
| P3-01 | Publish versioned snapshot, graph, finding, extension-manifest, artifact and event schemas. | Architecture | Schema registry/package; compatibility fixtures; no drift between code and schema. | M/L |
| P3-02 | External process adapter + conformance suite (timeout, cancellation, malformed output, version rejection, failure propagation, output limits). | Rust | Conformance tests against a recorded-fixture mock; CI holds no live key. | L |
| P3-03 | Wrap or port one v1 analyzer behind the protocol, preserving behavior and provenance. | Rust + v1 | Parity fixtures; findings/edges preserve source and tool version. | L |
| P3-04 | SARIF importer and normalized finding mapping. | Rust | Round-trip/import fixtures; candidate/validated states preserved. | M |
| P3-05 | AI provider layer: `ModelProvider`/`EmbeddingProvider`, OpenRouter/Gemini/local adapters, egress policy, request records, budget cap, structured-output validation. | AI/platform | No provider by default; denial path recorded; model/usage/cost per call; scan works offline. | L |
| P3-06 | React UI migration and FastAPI parity matrix; do not expand FastAPI into the long-lived backend. | Frontend + platform | Parity matrix signed; mocks removed; API port/config fixed. | L |

Docs estimate Phase 3 at 45–75 engineer-days.

## 7. v1 legacy backlog

| ID | Work | Owner | Acceptance | Est. |
|---|---|---|---|---|
| V1-01 | Remove frontend mocks and fake language choices (Java/Go/Rust); surface errors and unknown states. | Frontend | No fake “completed” results; only implemented languages selectable. | S |
| V1-02 | Fix job lifecycle: per-language fan-out + aggregator (or reject multi-language), idempotent completion, retry/DLQ, Redis-failure rollback/reconciliation. | Platform | No job lost to wrong worker; multi-language completion is accurate; Redis outage leaves a recoverable state. | L |
| V1-03 | Harden clone: HTTPS allow-list, depth/time/size limits, per-job workdir, redact credentials in logs/DB/queue. | Platform | SSRF/oversize/timeout tests; tokens never appear in logs or rows. | M |
| V1-04 | Disable RAG by default or add the egress/provider layer; remove stale Gemini/model claims until then. | Platform | No request-path model load; no source egress without policy; endpoint documented as disabled. | M |
| V1-05 | Lock and audit dependencies; remove unused/GPL/plotting packages; pin images/digests; add SBOM. | Platform | Lockfiles committed, `pip-audit`/`npm audit` clean or triaged, SBOM published. | M |
| V1-06 | Add v1 CI or explicitly document “not built/tested”; make smoke test poll completion. | Platform | CI job or an enforced exclusion; smoke test fails when a job stays pending. | M |
| V1-07 | Migrations and indexes: Alembic baseline; stop `create_all` at import; restore indexes via migration. | Platform | Fresh DB migrates; no startup DDL; index DDL tested. | M |
| V1-08 | Dev hardening: bind DB/Redis/Chroma to localhost, Redis auth, resource limits, non-root, read-only mounts. | Platform | Ports not LAN-exposed; compose config audit passes. | M |
| V1-09 | Fix API port/config defaults and docs; mark v1 legacy everywhere. | Frontend + docs | Local `npm start` reaches API; no stale feature claims. | S |

Freeze prerequisites: V1-01, V1-02 (or explicit unsupported-language restriction),
V1-03, V1-04, V1-05, P0-10, P0-11. Do not archive v1 until Phase 3 parity
(ADR-0004).

## 8. Release and engineering hygiene

| ID | Work | Owner | Acceptance | Est. |
|---|---|---|---|---|
| R-01 | Fix crate metadata (description, versions, repository URL) and make crates packageable. | Release | `cargo package` succeeds for publishable crates; metadata matches the real remote. | M |
| R-02 | Publish schemas with the binary/release; add meta-validation and drift tests. | Release | Release artifact includes schemas; CI fails if embedded schema differs from `schemas/`. | M |
| R-03 | Add CHANGELOG, SECURITY, CONTRIBUTING, NOTICE/third-party inventory, SBOM. | Release | Files exist and are linked from README; licence inventory reviewed. | S/M |
| R-04 | Add `cargo audit`/`cargo deny`, coverage, fuzz targets, and a benchmark corpus with thresholds. | Release | CI runs scanners; benchmark records small/medium/large results. | M/L |
| R-05 | Define install/distribution path (`cargo install`, release binaries) and a release workflow. | Release | Documented install on a clean machine; tagged release produces binaries + checksums. | M |

## 9. Decisions register

| ID | Decision | Owner | Needed by |
|---|---|---|---|
| D-01 | Ratify/reject ADR-0001…0006; correct ADR-0005 status. | Product owner | G0 |
| D-02 | Ratify/reject ADR-0010 business model. | Product owner | G0/Phase 9 |
| D-03 | SQLite local store: Phase 1, Phase 2, or deferred? | Architecture | P1-09 |
| D-04 | `--output` optional? Exit 3 semantics? | Product owner + Rust | P0-05 |
| D-05 | Unresolved references: emit edges or amend contract? | Architecture | Resolved 2026-12-05: defer to Phase 2; Phase 1 limitation is explicit |
| D-06 | Schema 1.0 timing; one contract package or separate finding/extension packages? | Architecture | P2/P3 |
| D-07 | Branding/domain: Polyglot.Guru vs PCARA; canonical repo URL; schema `$id` domain. | Product owner | P0-12 |
| D-08 | Hosted control plane: FastAPI vs .NET; REST vs gRPC; event broker; artifact store. | Architecture | Phase 3/9 |
| D-09 | G2 real-repository corpus. | Product owner | P2-07 |
| D-10 | Five OpenRouter verification items; default provider/model allowlists; third-party licence review. | Product owner + AI | P3-05 |

## 10. Claim vs. verified reality

| Claim | Reality |
|---|---|
| Fresh checkout runs the Rust engine | False; no Rust artifact is tracked. |
| CI runs the checks | False as delivered; workflow is untracked and never ran. |
| `pcara scan <fixture>` | Fails; `--output` is required. |
| Parse errors do not panic | False; deep nesting aborts with stack overflow (exit 134). |
| Output equal to root/self-ingestion is prevented | Bypassed by `..` and symlink aliases. |
| Unresolved references are never dropped | Superseded 2026-12-05: Phase 1 contract now defers unresolved references to Phase 2 and declares the limitation in the snapshot. |
| Capability tiers are achieved | Static, not scan-derived; failed files can still report syntax support. |
| ADR-0005 ratified | Contradictory text; no SQLite implementation. |
| v1 is not on the v2 path | True by intent, false in default operation: Compose still starts it first. |

## 11. Audit evidence

Environment: all commands from `pcara/`; Cargo work serialized under
`flock -w 7200 /tmp/opencode/compile.lock`.

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | clean |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean |
| `cargo test --workspace` | 37 passed, 0 failed |
| `cargo run -q -p pcara-cli -- doctor` | pass |
| Fixture scans | python-basic 5/4/16/3/2 exit 4; typescript-basic 6/4/16/2/4 exit 4; polyglot-basic 6/4/9/2/0 exit 0; malformed 5/4/3 exit 4 |
| Double-scan determinism | graphs byte-identical; snapshots equal after normalizing `created_at` |
| Self-scan | 133 discovered / 46 analysed / 486 symbols / 181 imports / 236 references; 0.05 s / ~10.8 MiB |
| Git delivery state | 16 modified + 70 untracked; HEAD has no Rust/CI/schemas/fixtures |
| v1 Compose | 9 services, no profiles; Docker socket at `docker-compose.dev.yml:67`; JWT fallback at `auth.py:9` |

Primary code references: `crates/pcara-cli/src/main.rs:44-45,173-186`;
`crates/pcara-parser-ts/src/common.rs:53-85,128-138`;
`crates/pcara-graph/src/lib.rs:113-118`;
`crates/pcara-export/src/lib.rs:71-104`;
`crates/pcara-project/src/lib.rs:466-480`;
`Cargo.toml:17-19`; `rust-toolchain.toml:2`;
`docs/adr/README.md:7-13`; `docs/PHASE-1-STATUS.md:125,129,160`;
`services/api-gateway/analysis.py:29-53`, `auth.py:9`, `rag.py:28-32`;
`frontend/src/pages/Analysis.js:55-86`, `Dashboard.js:36-58`.

## 12. Execution guardrails

1. Do not start Phase 2 until P0-01…P0-12 are closed.
2. Do not tag or archive v1 until its security prerequisites are met and the
   Phase 3 parity matrix exists.
3. Do not commit generated outputs, `target/`, `data/repos/`, or `.env`.
4. Every CPU/memory-heavy command stays inside
   `flock -w 7200 /tmp/opencode/compile.lock`.
5. Every gate claim must be reproducible from a fresh clone and a CI run URL.
