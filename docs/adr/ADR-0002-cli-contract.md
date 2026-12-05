# ADR-0002 — CLI contract

**Status:** Proposed (Phase 0, 2026-12-03) — pending G0 ratification  
**Related:** `../02-PCARA-TECHNICAL-ARCHITECTURE.md` §5; `../07-IMPLEMENTATION-ROADMAP.md` Phases 1–3

## Context

The v1 product is an HTTP/UI application. The specification requires a scriptable CLI and library that work locally without PostgreSQL, Redis, ChromaDB, the hosted API or AI. The CLI is the Phase 1 acceptance surface (`pcara scan <fixture>`), so its command names, output rules and exit codes must be decided before implementation.

## Decision

Adopt the proposed command shape, with Phase 1 implementing only the subset needed for the vertical slice:

| Command | Phase | Purpose |
|---|---|---|
| `pcara scan <path> [--profile <name>] [--output <dir>]` | 1 | Analyze a repository and write a snapshot/graph export |
| `pcara languages <path>` | 1 | Report detected languages and achieved capability tier |
| `pcara doctor` | 1 | Check local configuration, writable workspace and parser availability |
| `pcara graph <path> [--format json\|jsonl\|dot\|graphml]` | 2 | Export or query the graph |
| `pcara impact <path> --changed <file-or-symbol> [--depth <n>]` | 2 | Impact traversal over the graph |
| `pcara compare <snapshot-a> <snapshot-b>` | 2 | Snapshot diff |
| `pcara query <snapshot> --expression <query>` | 2 | Read-only graph query |
| `pcara validate <snapshot-or-export>` | 1 | Validate an export against its schema |

Rules:

1. Default output is a versioned JSON snapshot plus a graph export in a caller-selected directory; when `--output` is omitted the CLI uses `./pcara-out` in the current working directory. Machine-readable output goes to stdout only when explicitly requested; diagnostics go to stderr.
2. Exit codes are `0` success, `1` execution/analysis error, `2` invalid arguments/configuration, `3` analysis completed but a configured policy threshold failed, `4` partial/incomplete analysis. Exit `3` is reserved until a policy engine exists; Phase 1 never emits it. No exit code implies “secure” or “vulnerability-free”.
3. Command names, flags and output shapes are stable within a major version. Removing/renaming a flag requires a major version.
4. The CLI and the library call the same engine facade; the CLI must not contain analysis logic that the library lacks.
5. `scan` never executes repository code (ADR-004). It never requires a database, queue, vector store or network.
6. `--output` writes only inside the requested directory; the CLI refuses to overwrite an existing snapshot unless `--force` is explicit.

## Consequences

- Phase 1 can accept a narrow CLI without committing to graph/impact commands.
- Golden tests invoke the CLI as a process, which also tests exit codes and stable output.
- A daemon/web API can reuse the same facade later.

## Alternatives considered

- **HTTP-first API for v2.** Rejected: it contradicts local-first and makes CI/desktop use depend on a server.
- **No CLI, library only.** Rejected: the specification's acceptance gate is explicitly a CLI scan.
