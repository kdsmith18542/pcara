# Snapshot and graph schema 0.1.0 → 0.2.0 migration note

**Date:** 2026-12-14  
**Scope:** PCARA project snapshot and graph JSON exports  
**Schemas:** `schemas/project-snapshot.schema.json`, `schemas/graph.schema.json`  
**ADR:** ADR-0006 (output schemas/versioning), ADR-0007 (bridge identity)

Schema `0.2.0` is a minor-version evolution for the Phase 1 hardening backlog
and the first Phase 2 bridge slice. The version remains pre-1.0 while the
contract is being validated; existing fields keep their meaning except for the
explicit renames below.

## Snapshot changes

| Area | 0.1.0 | 0.2.0 |
|---|---|---|
| `schema_version` | `"0.1.0"` | `"0.2.0"` |
| `repository.revision` | commit SHA or null | renamed `repository.commit_sha` |
| `repository` | `root_name`, `vcs`, `revision`, `dirty` | adds `origin` (credential-redacted remote URL or null), `tree_hash` (Git tree hash when readable from loose objects or null); v1 and subdirectory scans now discover the enclosing Git repository |
| `inventory.completeness` | absent | `complete`, `partial` or `failed`, derived from file parse statuses |
| `artifacts` | absent | `{ graph_sha256: "sha256:…", file_manifest_sha256: "…" }`; `graph_sha256` matches canonical graph export bytes and is checked across the pair |
| `analysis` | absent | `{ engine_version, parser_versions: [{language_id, parser, parser_version, grammar, grammar_version}] }` |
| `imports[].bindings` | absent | ordered array of `{ imported, local, kind, target_file_id, target_symbol_id }` preserving Python aliases/wildcards/packages and TypeScript named/default/namespace imports |
| `bridges` | absent | ordered array of evidence-backed Bridge records (ADR-0007); empty when no cross-language bridge is found |
| `evidence` | `method`, `parser`, `parser_version` | optional `file_path`, `range`, `facts` (omitted when absent for backward-friendly output) |
| `snapshot_id` inputs | schema/engine/profile + sorted file paths and hashes | adds scan policy fields (exclusion hash, max size, symlink/hidden flags, excluded directory names sorted) and sorted language parser/grammar versions |
| canonical JSON | struct insertion order | object keys sorted deterministically via `serde_json::Value`, two-space indent, trailing LF |

## Graph changes

- `node.kind` adds `route` for normalized HTTP route nodes projected from bridges.
- `edge.kind` adds `defines_route`, `calls_route`, `bridges_to`.
- `node` and `edge` evidence objects accept the same optional `file_path`,
  `range` and `facts` fields as snapshot evidence.
- Cross-file references resolved through imported bindings are emitted with
  `resolution: "resolved"` and `confidence: "high"`; unresolved references
  remain visible in the snapshot with `resolution: "unresolved"` and are not
  emitted as graph edges.

## Consumer migration checklist

1. Accept `schema_version: "0.2.0"` and reject unknown major versions.
2. Read commit identity from `repository.commit_sha`; treat `origin` and
   `tree_hash` as nullable.
3. Treat `dirty: null` as unknown (dirty state is still not computed without
   executing Git).
4. Consume `inventory.completeness` to surface partial/failed scans.
5. Verify `artifacts.graph_sha256` against canonical graph bytes when pairing
   exports; use `pcara validate <export-dir>` or pass both files.
6. Consume `imports[].bindings` rather than parsing `target` strings for
   imported names/aliases.
7. Consume `bridges` and preserve `state`/`evidence`; never promote a
   `candidate` to `confirmed` without independent evidence.
8. Regenerate stored 0.1.0 fixtures with `pcara scan`; `pcara validate` only
   accepts the current embedded schema (`0.2.0`).

## Compatibility fixtures

- Golden snapshots/graphs under `crates/pcara-cli/tests/golden/` are regenerated
  for 0.2.0 and cover `python-basic`, `typescript-basic`, `polyglot-basic`,
  `malformed` and `http-openapi`.
- Validator negative tests cover schema, internal reference, range, policy
  hash, manifest hash and cross-artifact digest invariants.
