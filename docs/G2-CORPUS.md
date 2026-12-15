# Gate G2 real-repository bridge corpus

**Date:** 2026-12-15  
**Scope:** Phase 2 bridge extractors, graph queries/impact and incremental cache  
**Decision:** G2 **PASSED** (see §6)  
**Reproducer:** [`scripts/g2_corpus.py`](../scripts/g2_corpus.py)  
**Schema under test:** `0.2.0` (`project-snapshot` + `graph`)

## 1. Corpus

Two public polyglot repositories were cloned at pinned commits. Neither is
vendored in this repository; the reproducer clones them into
`target/g2-corpus/` (or reuses an existing checkout at the pinned commit).

| Corpus | Repository | Commit | Bridge family | Files | Symbols |
|---|---|---|---|---:|---:|
| `fastapi-template` | `https://github.com/fastapi/full-stack-fastapi-template.git` | `a79cf1cd4c4b3884b24a9361844726736ae423fb` | HTTP/OpenAPI | 210 | 1,028 |
| `otel-demo` | `https://github.com/open-telemetry/opentelemetry-demo.git` | `59dae1269a8d2665b94159d25332ca7a67d00a3e` | Protobuf/gRPC | 563 | 1,305 |

`fastapi-template` is a FastAPI + SQLModel backend with a generated
`@hey-api/openapi-ts` TypeScript SDK. Its backend composes routers across
multiple Python modules (`app.include_router(api_router,
prefix=settings.API_V1_STR)` → `api_router.include_router(items.router)` →
`APIRouter(prefix="/items")`).

`otel-demo` is a polyglot microservice demo with a shared `demo.proto`
(`package oteldemo`), generated TypeScript protobuf bindings
(`src/frontend/protos/demo.ts`) and TypeScript frontend RPC gateways. Its
microservices are implemented in Go, C#, C++, JavaScript and Python, so it
exercises cross-file schema-to-client correlation rather than Python servicer
correlation.

## 2. Reproduce

From the repository root:

```sh
# Build the release binary (uses the shared machine compile lock)
flock -w 7200 /tmp/opencode/compile.lock cargo build --release --locked -p pcara-cli

# Clone pinned commits if needed, scan, validate, compare to reviewed ground truth
python3 scripts/g2_corpus.py --pcara target/release/pcara \
  --corpus-dir target/g2-corpus --output-dir target/g2-output

# Machine-readable results
python3 scripts/g2_corpus.py --pcara target/release/pcara \
  --corpus-dir target/g2-corpus --output-dir target/g2-output --json
```

The script never executes repository code. It runs only `git` to obtain the
pinned commits, then invokes `pcara scan --allow-partial --force --json` and
`pcara validate` and compares the resulting confirmed bridges with the reviewed
ground-truth list below. It exits non-zero if a checkout differs from its pinned
commit, validation fails, precision/recall is below 1.0, or candidate checks
fail.

## 3. Ground truth and metrics

Ground truth was reviewed from the pinned source tree, independently of the
scanner output:

- **fastapi-template (HTTP):** the 23 distinct `(method, full route template)`
  pairs exposed by the FastAPI route decorators after router prefix
  composition, each with a matching client call in
  `frontend/src/client/sdk.gen.ts`.
- **otel-demo (gRPC):** the 10 RPCs declared in `pb/demo.proto` and invoked by
  the TypeScript frontend gateways under `src/frontend/gateways/rpc/`, resolved
  through `export const protobufPackage = "oteldemo"` in the imported generated
  binding.

A **confirmed** bridge is a true positive when its normalized identity matches
a ground-truth pair (`(method, normalized path)` for HTTP;
`(package, service, method)` for gRPC). Precision = true positives / confirmed
bridges; recall = true positives / expected ground-truth bridges. Candidate
bridges are reported separately because ADR-0007 requires path-only,
method-mismatched matches to stay tentative rather than be promoted.

## 4. Observed results (2026-12-15)

Snapshot IDs produced by the pinned runs:

- `fastapi-template`: `pcara:sha256:455132b2513b557cd8004582c261dac61ffd5cc9961ae5b976ad892f5fe9882d`
- `otel-demo`: `pcara:sha256:3c873cdb10ea900cf2456c0dade58c2706dbec4814f47df6e59c90e89d894606`

Raw result JSON:

```json
[
  {
    "name": "fastapi-template",
    "kind": "http",
    "commit": "a79cf1cd4c4b3884b24a9361844726736ae423fb",
    "files": 210,
    "symbols": 1028,
    "confirmed": 23,
    "candidates": 22,
    "expected_confirmed": 23,
    "true_positive": 23,
    "precision": 1.0,
    "recall": 1.0,
    "missing": [],
    "extra": [],
    "candidate_checks_passed": true
  },
  {
    "name": "otel-demo",
    "kind": "grpc",
    "commit": "59dae1269a8d2665b94159d25332ca7a67d00a3e",
    "files": 563,
    "symbols": 1305,
    "confirmed": 10,
    "candidates": 0,
    "expected_confirmed": 10,
    "true_positive": 10,
    "precision": 1.0,
    "recall": 1.0,
    "missing": [],
    "extra": [],
    "candidate_checks_passed": true
  }
]
```

Both snapshot/graph export pairs pass `pcara validate` (schema, internal,
policy/manifest hash and cross-artifact checks).

### Candidate audit

`fastapi-template` produces 22 HTTP candidates in addition to 23 confirmed
bridges. Every candidate shares a normalized path with a real route and has a
different method — for example `GET /api/v1/items/` paired with the client's
`POST /api/v1/items/`. They are the full cross-method product for the five
multi-method paths (`users/`, `users/me`, `users/{user_id}`, `items/`,
`items/{id}`), all left in `candidate` state per ADR-0007. `otel-demo` produces
zero candidates.

## 5. Extractor fixes driven by the corpus

The initial 2026-12-14 fixture-tested extractors produced **zero** bridges on
both repositories. Calibration exposed and fixed these concrete gaps, each
covered by unit regression tests:

1. **FastAPI router composition:** resolve `APIRouter(prefix=...)`,
   `include_router(..., prefix=...)`, imported router objects and string
   settings constants (`settings.API_V1_STR`) across Python files; parse
   multi-line route decorators.
2. **Generated TypeScript SDK clients:** recognize `@hey-api/openapi-ts`-style
   `.method<T>({ url: '...' })` calls in generated files.
3. **Compact protobuf RPC syntax:** parse `rpc GetCart(GetCartRequest)` without
   requiring whitespace before `(`.
4. **Generated protobuf package resolution:** read `export const
   protobufPackage = "..."` and resolve relative TypeScript imports to the
   generated module, so schema-client bridges are confirmed by package, service
   and method rather than left package-unknown.

## 6. Gate decision and known misses

**G2 decision: PASSED (2026-12-15).** The Phase 2 acceptance requirements —
evidence-backed HTTP/OpenAPI, Protobuf/gRPC and C-ABI FFI extractors;
confirmed/candidate separation; graph query/impact; snapshot diff and
incremental cache equivalence on the mutation corpus; and at least two real
open-source polyglot repositories with pinned commits, reproducible commands,
measured precision/recall and known misses — are met. Evidence for extractors
and incremental equivalence is in `P1-P2-EXECUTION-STATUS.md` and
`TEST-MATRIX.md`; this report covers the real-repository corpus.

Known misses and limits (not hidden by the 100% figures on this corpus):

- **No server-side gRPC bridging for non-Python services.** PCARA extracts
  Python `*Servicer` methods; `otel-demo`'s Go/C#/C++/JavaScript servers are
  outside the current parser/extractor scope, so only schema ↔ TypeScript
  client bridges are measured.
- **HTTP servers must be Python decorator routes.** Other backend frameworks
  and non-Python route definitions are not extracted. The `otel-demo` frontend
  `fetch` to its Go shipping service is therefore not a bridge.
- **Router prefixes are source-scanned, not executed.** Dynamic prefixes,
  computed include paths and conditional router registration resolve to the
  declared/static value; unknown expressions fall back to the decorator-local
  path rather than guessing. YAML OpenAPI documents are still unsupported.
- **No payload/schema matching.** Confirmation is method + normalized path
  (HTTP) or package + service + method (gRPC); message fields and request bodies
  are not compared.
- **FFI is fixture-verified only.** The two-repository corpus exercises HTTP and
  gRPC; the C-ABI extractor is covered by synthetic/mutation tests
  (`fixtures/ffi-c-basic`) but has not yet been calibrated against a real C/Python
  or Rust repository.
- **Corpus size is small and skewed.** These repositories have clean static
  router composition and generated clients; 100% precision/recall here is not a
  claim of the same accuracy on arbitrary repositories. The extractor keeps
  uncertain relationships as candidates rather than inflating confirmed recall.
- **Message queue, shared-config and generated-code bridge adapters remain
  unimplemented** and are tracked in `REMAINING-WORK-AUDIT.md`.
