# ADR-0004 — v1 API and frontend retention

**Status:** Proposed (Phase 0, 2026-12-03) — pending G0 ratification  
**Related:** specification pack ADR-003; `../07-IMPLEMENTATION-ROADMAP.md` Phase 3

## Context

The v1 FastAPI gateway and React UI are the only working product surfaces. The target architecture replaces the analysis core with a Rust engine but does not require a simultaneous rewrite of the web layer. A blind rewrite would lose the only end-to-end behavior while the new contracts are still being proven.

## Decision

1. The FastAPI gateway remains available as a **compatibility/migration layer**. No new product capabilities are added to it during Phases 1–2. Defects are fixed only when they block the baseline or a migration test.
2. The React frontend is retained as a source of UI assets and flows. It is migrated to the new engine after snapshot/graph/finding contracts are stable, not before.
3. The compatibility API must be able to serve existing v1 data (users, repositories, jobs) while the new engine is introduced. A parity matrix is required before any replacement decision.
4. The v1 API is not the hosted control plane by default. The hosted framework remains an open decision (specification pack `../docs/README.md`, open decisions); choosing it requires a new ADR.
5. The v1 Docker socket mount, hard-coded Gemini model and untrusted build execution are **not** retained as architecture. They are recorded as v1 defects in `CURRENT_STATE.md` §9 and must not influence the v2 design.
6. Removal of any v1 service requires: the parity matrix, a migration path for stored data, and the Phase 3 acceptance gate.

## Consequences

- The project keeps a demonstrable UI/API while the Rust core is built.
- v1 debt (Redis queue, Postgres-only store, ChromaDB, Gemini RAG) does not become a hidden dependency of the core.
- The repository temporarily contains two analysis paths; tests must state which path they exercise.

## Alternatives considered

- **Replace FastAPI with the Rust daemon immediately.** Rejected: no contract parity, no migration path, and it would block UI feedback during Phase 1.
- **Freeze v1 completely and remove it from the repo.** Rejected: Phase 0 forbids deleting source and the baseline is useful migration evidence.
