# ADR-0003 — Tree-sitter strategy and capability tiers

**Status:** Accepted (2026-12-05) — G0 ratified  
**Related:** `../02-PCARA-TECHNICAL-ARCHITECTURE.md` §3.2; `../07-IMPLEMENTATION-ROADMAP.md` Phase 1  
**Amended by:** [ADR-0011](ADR-0011-cryptosec-language-order.md) (proposed): Rust is added as the third language and Solidity is next.

## Context

v1 mixes Python `ast`, regex heuristics and compiler build commands (`dotnet`, `tsc`, `go`, `mvn`/`gradle`). The target wants a common incremental syntax layer without pretending that syntax parsing is semantic analysis. The specification requires per-language capability reporting and forbids call-graph/data-flow claims in Phase 1.

## Decision

1. Tree-sitter is the syntax and declaration-extraction layer for the Rust engine. It supplies `file-detection`, `syntax`, declaration-level `symbols`, and import/dependency edges.
2. Tree-sitter alone does **not** supply resolved references, call graphs, data flow, macro expansion, overload resolution or generated symbols. References derived from Tree-sitter are marked `unresolved` or `heuristic` with evidence.
3. Compiler, language-server or dedicated-analysis adapters may enrich a language later, but each fact must record its source. No adapter executes project code as part of a core scan (ADR-004).
4. Phase 1 supports exactly **two languages: Python and TypeScript**. Rationale: Python is the safest v1 asset and fixture source; TypeScript exercises the adapter boundary and is the client side of the first HTTP/OpenAPI bridge slice in Phase 2. Other languages are not Phase 1 work, regardless of v1 analyzer existence.
5. The language registry declares, per language: stable ID and aliases, extensions/content detection, grammar identity and version, supported capability tier, known limitations and fixture coverage.
6. Grammar revisions are pinned in the workspace lockfile; the achieved grammar/parser version is written into every snapshot and capability report.
7. The capability report is part of `pcara scan` output and `pcara languages`; it must state unsupported constructs rather than silently omit them.

## Consequences

- Phase 1 has a defensible, testable scope and a clear gate G1 measurement.
- Bridge work in Phase 2 can proceed from schemas/manifests even where call graphs are unavailable.
- C#, Java, Go, Rust, C, C++, Solidity and Vyper remain `defer`/P1+ until measured demand and adapter readiness.
- Existing regex analyzers are migration evidence (fixtures and expected results), not the parser architecture.

## Alternatives considered

- **Use `swc`/`oxc` or a compiler API for TypeScript in Phase 1.** Rejected for the first slice: it adds a large semantic dependency before the graph/export contract is proven. Revisit if Tree-sitter cannot produce the required declaration/import fidelity.
- **Port all five v1 languages at once.** Rejected: it would delay the vertical slice and repeat the v1 breadth-first mistake.
