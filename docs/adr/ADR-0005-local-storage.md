# ADR-0005 — Local workspace storage

**Status:** Accepted (2026-12-05) — G0 ratified; SQLite implementation scoped to Phase 2  
**Related:** `../01-MASTER-SPECIFICATION.md` ADR-009; `../02-PCARA-TECHNICAL-ARCHITECTURE.md` §6; `../06-SHARED-CONTRACTS-INTEGRATION.md` §5

## Context

v1 stores everything in PostgreSQL and depends on Redis and ChromaDB. The target is local-first: a single CLI/library that works on a developer machine and in CI with no services. The specification recommends SQLite plus a content-addressed artifact directory but left ratification to Phase 0.

## Decision

**Accepted.** Phase 1 remains stateless (exports only); the SQLite workspace is implemented with Phase 2 incremental analysis. Local mode will use:

- a single SQLite database, default `<workspace>/.pcara/workspace.db`, configurable by flag or environment;
- a content-addressed artifact directory, default `<workspace>/.pcara/artifacts/`, with objects stored under `sha256/<first-two-hex>/<full-hex>`;
- SQLite for snapshot metadata, file inventory, graph indexes, incremental hashes and caches;
- immutable snapshot and export JSON stored as artifacts; the database indexes them and never mutates an existing snapshot;
- WAL journal mode, `foreign_keys=ON`, a bounded `busy_timeout`, and a single-writer discipline for the CLI;
- schema migrations with an explicit `schema_version` table; `create_all` is not used;
- PostgreSQL, Redis and ChromaDB are **not** required in local mode and are not started by the core;
- export/import remains the interchange path between local and hosted modes. A local workspace can be rebuilt from exports plus source.

Additional rules:

1. `.pcara/` is git-ignored by default. It may contain absolute paths and caches, but published exports must use repository-relative POSIX paths.
2. No secrets, API keys or credentials are written to the workspace. Provider keys come from the environment or OS keychain (specification pack ADR-008).
3. In Phase 2, `pcara doctor` verifies the workspace is writable, the schema version is supported, and the artifact directory is consistent.
4. SQLite is a cache/index, not a second source of truth for published contracts. A corrupt workspace can be discarded and rebuilt by scanning the repository again.
5. Encryption at rest is out of scope for Phase 1. If hosted/team mode requires it, add it through a separate ADR rather than assuming SQLCipher.

## Consequences

- Local scans work with no Docker, database server, queue, vector store or network.
- Backup is the workspace file plus the artifact directory; integrity checks are possible without a server.
- Hosted mode keeps PostgreSQL as its own concern; cross-project reads use contracts, not the local SQLite file.
- The v1 Postgres schema is migration input, not the v2 local schema.

## Alternatives considered

- **Keep PostgreSQL for local mode.** Rejected: violates local-first, adds a service and credentials, and slows CI.
- **Store everything as loose JSON files only.** Rejected: graph queries and incremental invalidation need indexes; SQLite gives them in one file.
- **DuckDB.** Not selected in Phase 0; SQLite is simpler for transactional metadata and has ubiquitous availability. Revisit if analytical graph queries outgrow SQLite.
