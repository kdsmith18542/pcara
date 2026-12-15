# G0 and G1 gate review

**Date:** 2026-12-05  
**Scope:** PCARA Phase 0/Phase 1 only  
**Decision owner:** product owner (delegated to the engineering agent for this review)  
**Evidence base:** `CURRENT_STATE.md`, `docs/PHASE-1-STATUS.md`,
`docs/REMAINING-WORK-AUDIT.md`, committed tree and CI.

## G0 — repository audit and architecture lock

**Decision: PASSED (2026-12-05), with Phase 3 AI verification deferred.**

| G0 requirement | Evidence | Status |
|---|---|---|
| Source-linked component inventory | `CURRENT_STATE.md` §§2–3 | Met |
| `keep`/`port`/`replace`/`defer`/`remove` dispositions | `CURRENT_STATE.md` §3 | Met |
| Baseline build/test report | `CURRENT_STATE.md` §8; v1 repairs committed | Met |
| No source deleted during Phase 0 | v1 retained; no deletion commits | Met |
| Rust workspace/API decisions approved | ADR-0001…ADR-0006 accepted | Met |
| Effort estimate | `CURRENT_STATE.md` §11; Phase 2/3 ranges retained | Met |
| Business-model memo | ADR-0010 accepted as direction (A + selective D); Phase 9 remains gated | Met |
| Branding/domain | README now states Polyglot.Guru product / PCARA engine; UI migration is Phase 3 | Met for engine docs |
| Third-party licence inventory | 141 resolved Rust packages: all offer MIT/Apache/Unlicense/BSD/Zlib terms; no unknown licences. Two offer an LGPL alternative with a permissive option. v1's unused GPL `pylint`/`astroid` packages are flagged in V1-05. | Met at screening level; NOTICE/SBOM is R-03 |
| OpenRouter verification | No AI provider is implemented; the five unverified items are a hard prerequisite for Phase 3, not for the deterministic engine. | Deferred with owner |

**ADR status after G0**

- ADR-0001…ADR-0004 and ADR-0006: **Accepted**.
- ADR-0005: **Accepted**; SQLite/content-addressed workspace is scoped to
  Phase 2. Phase 1 remains stateless and exports JSON.
- ADR-0010: **Accepted as direction** (free local engine, paid hosted
  collaboration/history, CryptoSec services); hosted billing and the five open
  questions remain Phase 9 work.

G0 does not authorize Phase 4–9 or hosted work.

## G1 — Phase 1 Rust vertical slice

**Decision: PASSED (2026-12-05).**  
Hosted CI run: https://github.com/kdsmith18542/pcara/actions/runs/47562189644  
All jobs green: Rust workspace (fmt, clippy, 51 tests, release build,
doctor, all four fixture scans/validations), MSRV 1.90, and legacy v1
config/auth policy.

| G1 requirement | Evidence | Status |
|---|---|---|
| Fresh checkout runs `pcara scan <fixture>` | Workspace committed; default output `./pcara-out` | Met |
| Stable normalized output | Double-scan determinism test; IDs now ordinal-based and survive line shifts | Met |
| Parse errors/unsupported constructs reported | Malformed fixture; deep-nesting test; diagnostics | Met |
| No repository scripts/binaries executed | Passive Tree-sitter parsing; no process spawn | Met |
| Unit/golden tests in CI | 51 local tests; hosted CI run 47562189644 green | Met |
| No DB/Redis/Chroma/Docker/network/AI for scan | `doctor` and fixture scans | Met |
| Capability tiers reported | Snapshot/CLI tiers; static registry limitation remains | Met with documented limitation |
| Performance evidence | Release self-scan 0.05 s / ~10.8 MiB; 133 files / 46 analysed | Met for small sample |

**Effort record (approximate).** Phase 1 implementation and audit span
2026-12-03 to 2026-12-05. The slice was built in one focused pass; exact
engineer-hours were not instrumented. The original Phase 1 estimate was 25–40
engineer-days for a production-grade slice; this vertical slice is smaller and
should not be used to re-estimate Phase 2 without the bridge work.

**Known G1 limitations (accepted):**

1. References are same-file heuristic only; unresolved references are deferred
   to Phase 2 (contract amended 2026-12-05).
2. Import resolution is heuristic and does not preserve imported names/aliases.
3. Capability tiers are static registry values, not scan-derived failure rates.
4. No call graph, data flow, type inference, JSONL, compare or incremental cache.
5. SQLite workspace and graph queries are Phase 2.
6. Perf evidence is one small self-scan; no medium/large corpus or budget yet.

## G2 — Phase 2 bridge graph

**Decision: PASSED (2026-12-15), with the corpus limitations recorded in
[`G2-CORPUS.md`](G2-CORPUS.md).**

| G2 requirement | Evidence | Status |
|---|---|---|
| Evidence-backed HTTP/OpenAPI, Protobuf/gRPC and C-ABI FFI bridges | `pcara-bridges` + fixtures `http-openapi`, `grpc-basic`, `ffi-c-basic`; 95 workspace tests | Met |
| Confirmed vs candidate distinction | ADR-0007 state rules; validator multiplicity checks; 22 path-only candidates on `fastapi-template` kept tentative | Met |
| Graph query/impact | `pcara query` / `pcara impact`; graph unit + CLI deterministic tests | Met |
| Snapshot diff / incremental equivalence | `pcara compare`; SQLite parse cache warm/no-cache mutation tests | Met |
| At least two real open-source polyglot repositories | Pinned `fastapi-template` `a79cf1c` and `otel-demo` `59dae12`; `scripts/g2_corpus.py` | Met |
| Reproducible commands, measured precision/recall, known misses | `docs/G2-CORPUS.md`: HTTP 23/23 confirmed, P=1.000 R=1.000; gRPC 10/10 confirmed, P=1.000 R=1.000; misses/limits listed | Met |

Corpus calibration exposed real-world extractor gaps that were fixed:
FastAPI router prefix/include composition across files, multi-line decorators,
generated `@hey-api/openapi-ts` SDK calls, compact `rpc Name(Request)` syntax,
and generated TypeScript `protobufPackage` imports. The G2 corpus has since been
extended for Phase 2 completion (2026-12-15) to a third pinned repository
(`ctypesgen-demo`) covering real FFI, and `otel-demo` now exercises Go/C#/JS
gRPC servers and generated-code provenance (see `PHASE-2-COMPLETION.md` and the
updated `G2-CORPUS.md`). Message-queue, shared-config, generated-code adapters
and YAML OpenAPI parsing are implemented with documented pattern-based limits;
the corpus remains small and does not claim general accuracy.

## Conditions and follow-ups

1. ~~Push the committed branch and make the CI run green.~~ Done:
   https://github.com/kdsmith18542/pcara/actions/runs/47562189644
2. ~~Publish the workflow/run URL in this document.~~ Done above.
3. ~~Complete R-03 (NOTICE/SBOM) before any public binary release.~~ Done
   2026-12-14 (`NOTICE`, `THIRD_PARTY.md`, `sbom.cdx.json`).
4. Re-verify the five OpenRouter items before implementing any AI adapter.
5. Phase 2 starts with the bridge/identity ADR and schema 0.2, not extractors.
6. Phase 4–9 remain gated; G2 unlocks Phase 3 integration work, not hosted or
   exploratory product phases.
