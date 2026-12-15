# ADR-0007 — Bridge identity, evidence and state model

**Status:** Accepted (2026-12-14); G2 value gate passed 2026-12-15; Phase 2 completed 2026-12-15 — see [`../G2-CORPUS.md`](../G2-CORPUS.md) and [`../PHASE-2-COMPLETION.md`](../PHASE-2-COMPLETION.md)  
**Related:** `../02-PCARA-TECHNICAL-ARCHITECTURE.md` §3.4–§3.5; `../06-SHARED-CONTRACTS-INTEGRATION.md` §5; `../07-IMPLEMENTATION-ROADMAP.md` Phase 2; `SNAPSHOT-0.2-MIGRATION.md`

## Context

The Phase 1 snapshot had files, symbols, imports, references and a graph with
`contains`, `imports` and `references` edges. It had no cross-language bridge
record, no explicit bridge certainty state, and no evidence shape that names
the extractor, source range and supporting facts. Phase 2 begins with an
HTTP/OpenAPI bridge slice, followed by gRPC/Protobuf and C-ABI FFI. Those
extractors need one shared, versioned representation before any of them ship.

The roadmap requires that cross-language links be evidence-backed and
distinguish confirmed relationships from candidates. A name-only match must
never be promoted to a confirmed bridge.

## Decision

1. **Schema 0.2.0 publishes `bridges` on the project snapshot.** Every bridge
   has:
   - `bridge_id` — `bridge:sha256:…`, derived from kind, state, both endpoint
     identities (role, file, method, path/target, symbol or range) and both
     evidence extractors;
   - `kind` — `http`, `grpc`, `ffi`, `message`, `shared_schema`,
     `shared_config`, `generated` or `other`;
   - `state` — `confirmed`, `candidate`, `inferred` or `unresolved`;
   - `confidence` — categorical `high`, `medium` or `low` (never a fabricated
     numeric probability);
   - `source` and `target` — endpoints carrying `file_id`, repository-relative
     `file_path`, optional `symbol_id`, `role` (`server`, `client`, `schema`,
     `consumer`, `producer`, `other`), optional HTTP/RPC `method`, `target`
     identifier (route template, RPC method, exported symbol) and exact range;
   - `evidence` — one or more records, each naming `file_path`, `range`,
     `extractor`, `extractor_version` and a string-fact map. A confirmed bridge
     requires at least two independent evidence records and two independent
     endpoint records.
2. **State rules for the initial HTTP/OpenAPI extractor:**
   - `confirmed`: normalized path and HTTP method match on two independently
     extracted endpoints (for example Python route decorator ↔ TypeScript
     client call, OpenAPI operation ↔ client call, or OpenAPI ↔ route);
   - `candidate`: normalized path matches but methods differ or one method is
     unknown; path-only matches are never confirmed;
   - `inferred` and `unresolved` are reserved for later adapters that model
     partial correlation or explicit unresolved bridge references.
3. **Extraction is passive and deterministic.** Extractors read repository
   bytes and structured definitions (JSON/YAML OpenAPI, `.proto` service
   definitions, C headers, config files, shared schema/package identifiers and
   source-level usage) without executing project code, package hooks, code
   generators or build tools. Unknown constructs are reported as limitations,
   not guessed. Implemented families: HTTP/OpenAPI (P2-02 + YAML P2-08),
   Protobuf/gRPC including non-Python servers (P2-03 + P2-12), C-ABI FFI
   (P2-04 + P2-13 calibration), message queues (P2-09), shared configuration
   (P2-10) and generated-code provenance (P2-11).
   - **Message queues:** confirmed only when broker and normalized topic match;
     unknown-broker topic matches stay `candidate`; different known brokers are
     never bridged.
   - **Shared configuration:** confirmed only for explicit key lookups against
     parsed config keys; non-config documents (OpenAPI, dashboards, manifests)
     are excluded.
   - **Generated code:** requires an explicit generated marker plus an explicit
     schema path reference or unique proto package; ambiguous references are
     omitted.
   - **Non-Python gRPC/FFI:** package/service/method or exported-symbol identity
     must agree across independent endpoint evidence; unknown packages remain
     candidates or are omitted.
4. **Graph projection:** the graph adds a `route` node per normalized route
   identity and emits `defines_route` (server/schema side), `calls_route`
   (client side) and `bridges_to` edges. Every edge carries extractor evidence
   and resolution/confidence derived from the bridge state. AI output never
   creates a bridge or graph edge.
5. **Schema evolution:** adding bridge fields or new bridge kinds is a minor
   version change while existing fields keep meaning. Removing or renaming a
   field requires a major schema change.
6. **Corpus gate:** synthetic fixtures prove extractor behavior and negative
   cases. Gate G2 requires real open-source polyglot repositories, pinned
   commits, reproducible commands and measured precision/recall. G2 passed on
   2026-12-15 and was extended after Phase 2 completion with `ctypesgen-demo`
   FFI calibration: `fastapi-template` HTTP 23/23, `otel-demo` gRPC 24 confirmed
   bridge records / 12 unique RPC identities, `ctypesgen-demo` FFI 1/1, all
   P=R=1.000; corpus limits and known misses are recorded in
   [`../G2-CORPUS.md`](../G2-CORPUS.md).

## Consequences

- Snapshot/graph validation now enforces bridge endpoint references, evidence
  presence and confirmed-state evidence multiplicity.
- The first HTTP/OpenAPI slice ships in `pcara-bridges` with positive,
  negative and endpoint-removal tests plus `fixtures/http-openapi`.
- Later gRPC/Protobuf (including non-Python servers), C-ABI FFI, message-queue,
  shared-config and generated-code adapters reuse the same bridge model and
  supply independent evidence before any bridge is marked confirmed.
- Consumers must preserve the original bridge state and evidence; they may
  filter candidates but must not promote them without their own validation.

## Alternatives considered

- **Reuse the graph edge as the only bridge record.** Rejected: edges do not
  carry independent multi-source evidence or a cross-language endpoint model
  clearly enough for consumers.
- **Use one `match_quality` string instead of state + categorical confidence.**
  Rejected: mixes certainty semantics with extraction quality and invites
  uncalibrated numeric scores.
- **Mark matching paths as confirmed even when methods differ.** Rejected:
  HTTP method mismatch is a real semantic difference; it remains a candidate.
