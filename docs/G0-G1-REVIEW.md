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

## G2 — not started

Phase 2 may begin now that G1 is recorded as passed.

- evidence-backed HTTP/OpenAPI and Protobuf/C-ABI bridges;
- confirmed vs candidate distinction;
- graph query/impact and snapshot diff/incremental equivalence;
- at least two real open-source polyglot repositories;
- measured precision/recall and known misses.

No Phase 2 code has been started.

## Conditions and follow-ups

1. ~~Push the committed branch and make the CI run green.~~ Done:
   https://github.com/kdsmith18542/pcara/actions/runs/47562189644
2. ~~Publish the workflow/run URL in this document.~~ Done above.
3. Complete R-03 (NOTICE/SBOM) before any public binary release.
4. Re-verify the five OpenRouter items before implementing any AI adapter.
5. Phase 2 starts with the bridge/identity ADR and schema 0.2, not extractors.
