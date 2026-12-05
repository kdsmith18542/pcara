# ADR-0001 — Workspace layout and non-destructive migration

**Status:** Proposed (Phase 0, 2026-12-03) — pending G0 ratification  
**Supersedes:** none  
**Related:** specification pack ADR-002, ADR-003, ADR-007; `../02-PCARA-TECHNICAL-ARCHITECTURE.md` §2

## Context

The v1 application lives at the repository root under `services/`, `frontend/`, `database/` and `docs/`. The target architecture is a Cargo workspace rooted at `pcara/`, with crates for the engine, a versioned schema directory and fixtures. Phase 0 must not delete or rewrite v1 (`../07-IMPLEMENTATION-ROADMAP.md` §2), and Phase 3 explicitly keeps FastAPI as a compatibility layer until a parity matrix supports migration.

## Decision

1. The Cargo workspace lives at the repository root (`pcara/Cargo.toml`) alongside the existing v1 tree. A crate is added only when it has a tested responsibility; no empty placeholder directories.
2. The proposed crate set is adopted as a name budget, not a mandate to create all of it: `pcara-core`, `pcara-project`, `pcara-language`, `pcara-parser-ts`, `pcara-semantic`, `pcara-graph`, `pcara-bridges`, `pcara-rules`, `pcara-incremental`, `pcara-export`, `pcara-plugin-protocol`, `pcara-cli`, and optionally `pcara-daemon`.
3. Existing v1 paths stay where they are during Phases 0–2. `services/api-gateway` remains the compatibility service even though the target diagram calls the eventual home `services/legacy-api`; renaming is deferred until after the Phase 3 parity decision and must not break the v1 Compose baseline.
4. New non-code assets use `schemas/` for published JSON Schemas and `fixtures/` for golden and malformed inputs. They are added with the first consumer, not in advance.
5. Dependency direction is one-way: `pcara-cli` and `pcara-daemon` depend on `pcara-core`; lower-level crates never depend on the CLI or web layer.
6. `apps/web` is a future home for the migrated React app. The current `frontend/` stays in place until the API/data contracts are stable.

## Consequences

- The repository remains runnable as v1 while the Rust core is built beside it.
- There is no big-bang directory move and no need to keep two copies of the v1 source.
- Some paths in the specification's target diagram (`services/legacy-api`, `apps/web`) are aspirational until Phase 3; documentation must say so.
- CI must eventually build both the Rust workspace and the retained v1 Compose stack, or explicitly scope the v1 job as a migration check.

## Alternatives considered

- **Separate repository for the Rust engine.** Rejected for Phases 0–3: it would duplicate contracts, fixtures and review context while the bridge design is unproven. Reconsider only if the engine needs an independent release cadence.
- **Move v1 into a `legacy/` subtree immediately.** Rejected: it would break Compose paths, the Makefile and the baseline evidence for no Phase 1 benefit.
