# ADR-0006 — Output schemas and versioning

**Status:** Proposed (Phase 0, 2026-12-03) — pending G0 ratification  
**Related:** `../02-PCARA-TECHNICAL-ARCHITECTURE.md` §6; `../06-SHARED-CONTRACTS-INTEGRATION.md` §3, §5

## Context

v1 writes unversioned Python dictionaries keyed by absolute container paths. There is no snapshot identity, source range, provenance or compatibility rule. CryptoSec and PolyForge must consume PCARA output without importing its internals, so the export contract must be stable and validated.

## Decision

1. Publish versioned JSON Schemas under `schemas/` for at least: `project-snapshot`, `graph`, `finding`, and `extension-manifest`.
2. Every export carries:
   - `schema_version` as semantic version (`MAJOR.MINOR.PATCH`);
   - `product`, `product_version`, `engine_version`;
   - `snapshot_id` (content-derived, immutable), `repository` identity and commit;
   - selected profile, analysis timestamp, tool/parser versions;
   - completeness/limitations and the achieved capability tier per language.
3. Paths in exports are repository-relative POSIX paths. Absolute host paths, container paths and usernames are forbidden.
4. Source locations preserve start/end line and column, byte offsets where available, and the file content hash.
5. Graph nodes and edges carry stable IDs and provenance. Every edge states its extraction method, confidence, and whether it is `confirmed`, `candidate`, `inferred` or `unresolved`. AI output never creates a graph fact.
6. Findings carry rule ID, severity, confidence, evidence, remediation guidance and the tool/version that produced them. A finding is not a certification of security.
7. Formats:
   - canonical JSON for snapshots, graphs and findings;
   - JSONL for streaming collections;
   - SARIF for supported finding types;
   - graph `dot` (and GraphML only if a consumer requires it);
   - Markdown/HTML human reports, clearly derived from the same data.
8. Compatibility rules: minor versions may add optional fields; consumers ignore unknown optional fields; removing/renaming fields or changing required behavior requires a major version. Producers publish schemas and fixtures with every release.
9. Determinism: identical input and tool versions produce identical normalized output. Volatile fields (timestamps, duration, host) live in a clearly marked metadata block and are excluded from stable comparisons. IDs are stable where semantic identity permits; ID changes caused by unavoidable semantic changes are recorded.
10. `pcara validate <snapshot-or-export>` checks schema and internal references. CI runs the same validation over golden fixtures.

## Consequences

- Phase 1 must produce a schema before it can claim a stable snapshot.
- Schema changes become reviewable contract changes, not incidental code edits.
- Consumers can build compatibility tests against published fixtures without a live PCARA service.
- v1 JSON blobs are migration input only; they are not the v2 contract.

## Alternatives considered

- **Use the database row shape as the contract.** Rejected: persistence layout is an implementation detail and cannot be shared across products.
- **Protobuf as the only export.** Rejected for Phase 1: JSON is easier to inspect, diff and validate; binary/protobuf can be added as an export format later behind the same schema versioning rules.
