# Gate G2 real-repository bridge corpus

**Date:** 2026-12-15  
**Scope:** Phase 2 bridge extractors (including P2-08…P2-13 completion),
graph queries/impact and incremental cache  
**Decision:** G2 **PASSED** (2026-12-15); extended with real FFI calibration after
Phase 2 completion (see §6)  
**Reproducer:** [`scripts/g2_corpus.py`](../scripts/g2_corpus.py)  
**Schema under test:** `0.2.0` (`project-snapshot` + `graph`)

## 1. Corpus

Three public repositories are cloned at pinned commits. None is vendored in
this repository; the reproducer clones them into `target/g2-corpus/` (or reuses
an existing checkout at the pinned commit) and checks out the pinned tree.

| Corpus | Repository | Commit | Bridge family | Files | Symbols |
|---|---|---|---|---:|---:|
| `fastapi-template` | `https://github.com/fastapi/full-stack-fastapi-template.git` | `a79cf1cd4c4b3884b24a9361844726736ae423fb` | HTTP/OpenAPI | 210 | 1,028 |
| `otel-demo` | `https://github.com/open-telemetry/opentelemetry-demo.git` | `59dae1269a8d2665b94159d25332ca7a67d00a3e` | Protobuf/gRPC + generated bindings | 563 | 1,359 |
| `ctypesgen-demo` | `https://github.com/ctypesgen/ctypesgen.git` | `a90952dd6056a47455e788d97968744b46af5684` | C header ↔ Python ctypesgen wrapper (FFI) | 58 | 1,277 |

`fastapi-template` is a FastAPI + SQLModel backend with a generated
`@hey-api/openapi-ts` TypeScript SDK. Its backend composes routers across
multiple Python modules (`app.include_router(api_router,
prefix=settings.API_V1_STR)` → `api_router.include_router(items.router)` →
`APIRouter(prefix="/items")`).

`otel-demo` is a polyglot microservice demo with a shared `demo.proto`
(`package oteldemo`, `go_package = "genproto/oteldemo"`), generated TypeScript
and Go bindings, Go/C#/JavaScript servers, and TypeScript gateway clients.

`ctypesgen-demo` is the ctypesgen repository with a real C header
`demo/demolib.h` (`trivial_add`) and generated Python ctypes wrapper
`demo/pydemolib.py` using `_libs["demolib.so"].has("trivial_add", "cdecl")` /
`.get("trivial_add", "cdecl")` lookups.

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

The script never executes repository code. It runs only `git` to obtain and
check out the pinned commits, then invokes `pcara scan --allow-partial --force
--json` and `pcara validate` and compares the resulting confirmed bridges with
the reviewed ground-truth list below. It exits non-zero if a checkout differs
from its pinned commit, validation fails, precision/recall is below 1.0, or
candidate checks fail.

## 3. Ground truth and metrics

Ground truth was reviewed from the pinned source tree, independently of the
scanner output:

- **fastapi-template (HTTP):** the 23 distinct `(method, full route template)`
  pairs exposed by the FastAPI route decorators after router prefix
  composition, each with a matching client call in
  `frontend/src/client/sdk.gen.ts`.
- **otel-demo (gRPC):** 12 distinct `(package, service, method)` identities:
  the 10 RPCs invoked by TypeScript frontend gateways plus the server-implemented
  `PaymentService.Charge` (JavaScript) and
  `ProductCatalogService.SearchProducts` (Go). Bridge records include
  schema↔client, schema↔server and server↔client evidence; the metric compares
  unique confirmed identities.
- **ctypesgen-demo (FFI):** the single `trivial_add` function declared in
  `demo/demolib.h` and consumed by the generated ctypesgen wrapper in
  `demo/pydemolib.py`.

A **confirmed** bridge is a true positive when its normalized identity matches
a ground-truth entry. Precision = true positives / confirmed identities;
recall = true positives / expected ground-truth identities. Candidate bridges
are reported separately because ADR-0007 requires path-only,
method-mismatched or unknown-broker matches to stay tentative rather than being
promoted.

## 4. Observed results (2026-12-15)

Snapshot IDs produced by the pinned runs:

- `fastapi-template`: `pcara:sha256:455132b2513b557cd8004582c261dac61ffd5cc9961ae5b976ad892f5fe9882d`
- `otel-demo`: `pcara:sha256:7a756ae7475957733d7a5cf1c24121ba6437790d474b87ff72ba9d9afb757882`
- `ctypesgen-demo`: `pcara:sha256:8f07960f744721b5d6cd5e3c0b057b0f1f8924d01757a1259128e494402208af`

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
    "symbols": 1359,
    "confirmed": 24,
    "candidates": 0,
    "expected_confirmed": 12,
    "true_positive": 12,
    "precision": 1.0,
    "recall": 1.0,
    "missing": [],
    "extra": [],
    "candidate_checks_passed": true
  },
  {
    "name": "ctypesgen-demo",
    "kind": "ffi",
    "commit": "a90952dd6056a47455e788d97968744b46af5684",
    "files": 58,
    "symbols": 1277,
    "confirmed": 1,
    "candidates": 0,
    "expected_confirmed": 1,
    "true_positive": 1,
    "precision": 1.0,
    "recall": 1.0,
    "missing": [],
    "extra": [],
    "candidate_checks_passed": true
  }
]
```

All snapshot/graph export pairs pass `pcara validate` (schema, internal,
policy/manifest hash and cross-artifact checks).

### Additional observed bridges

- `otel-demo` produces 6 `generated` bridges from `pb/demo.proto` to the
  checked-in generated Go/TypeScript bindings (`demo.pb.go`,
  `demo_grpc.pb.go`, `demo.ts`), each backed by an explicit `source:` header
  path and generator marker.
- `otel-demo` gRPC breakdown: 10 schema↔client, 8 schema↔server, and 6
  server↔client bridge records across Go, C# and JavaScript servers.
- No false message-queue or shared-config bridges were emitted on the pinned
  corpora after tightening config-file selection (Grafana dashboards and
  manifests are ignored).

### Candidate audit

`fastapi-template` produces 22 HTTP candidates in addition to 23 confirmed
bridges. Every candidate shares a normalized path with a real route and has a
different method — for example `GET /api/v1/items/` paired with the client's
`POST /api/v1/items/`. They are the full cross-method product for the five
multi-method paths (`users/`, `users/me`, `users/{user_id}`, `items/`,
`items/{id}`), all left in `candidate` state per ADR-0007. `otel-demo` and
`ctypesgen-demo` produce zero candidates.

## 5. Extractor fixes driven by the corpus

The initial 2026-12-14 fixture-tested extractors produced **zero** bridges on
the first two repositories. Calibration exposed and fixed these concrete gaps,
each covered by unit regression tests:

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
5. **Non-Python gRPC servers (P2-12):** resolve Go embedded
   `Unimplemented<Service>Server` types and `go_package` import paths, C#
   `ServiceBase` inheritance with `csharp_namespace`/package matching, and
   JS/TS `addService` handler maps; fixes added server-side RPC identities on
   `otel-demo` without breaking client bridges.
6. **FFI ctypesgen wrapper (P2-13):** recognize `.has("symbol", ...)` /
   `.get("symbol", ...)` in ctypesgen-generated Python wrappers in addition to
   direct `lib.symbol` access.
7. **Bridge input retention (P2-08):** retain file content for non-language
   bridge inputs (`.proto`, `.h`, `.json`, `.yaml`, `.js`, `.go`, `.cs`, config
   files) after the upstream Cargo-manifest content-retention merge, restoring
   YAML/JSON OpenAPI, proto, header and non-Python server extraction in CLI
   scans.

## 6. Gate decision and known misses

**G2 decision: PASSED (2026-12-15); Phase 2 completion extension verified
2026-12-15.** The Phase 2 acceptance requirements — evidence-backed HTTP/OpenAPI
(JSON + YAML), Protobuf/gRPC, C-ABI FFI, message-queue, shared-config and
generated-code bridges; confirmed/candidate separation; graph query/impact;
snapshot diff and incremental cache equivalence; and real open-source polyglot
repositories with pinned commits, reproducible commands, measured
precision/recall and known misses — are met. Evidence for extractors,
incremental equivalence and completion items is in
`docs/P1-P2-EXECUTION-STATUS.md`, `docs/PHASE-2-COMPLETION.md` and
`docs/TEST-MATRIX.md`; this report covers the real-repository corpus.

Known misses and limits (not hidden by the 100% figures on this corpus):

- **HTTP servers must be Python decorator routes.** Other backend frameworks
  and non-Python HTTP route definitions are not extracted. OpenAPI JSON/YAML
  can still match clients/servers where evidence agrees.
- **Router prefixes are source-scanned, not executed.** Dynamic prefixes,
  computed include paths and conditional router registration resolve to the
  declared/static value; unknown expressions fall back to the decorator-local
  path rather than guessing.
- **No payload/schema matching.** Confirmation is method + normalized path
  (HTTP), package + service + method (gRPC), broker + topic (message queue),
  config key + explicit lookup (shared config), schema reference/package
  (generated) or symbol name (FFI); message fields and request bodies are not
  compared.
- **Non-Python gRPC coverage is framework-pattern based.** Go embedded server
  types/registration, C# `ServiceBase` overrides and JS/TS `addService` maps
  are covered; C++/Java/Python-async frameworks and dynamic registration are
  not. Package resolution depends on proto options/import paths/namespaces;
  otherwise endpoints remain candidates or are not linked.
- **Message-queue and shared-config adapters are pattern-based.** Unsupported
  client libraries, dynamic topic/key construction, broker configuration files
  and runtime dependency injection are not interpreted.
- **Generated-code bridges require explicit evidence.** A generated marker plus
  an explicit schema path or unique proto package is required; ambiguous
  packages/unknown references are not bridged and generators are never run.
- **FFI calibration is one real repository plus synthetic fixtures.** C
  preprocessor macros, function pointers, variadic declarations and non-header
  shared-library APIs are not fully modeled.
- **Corpus size is small and skewed.** These repositories have clean static
  routing/config patterns; 100% precision/recall here is not a claim of the
  same accuracy on arbitrary repositories. Uncertain relationships remain
  candidates (HTTP) or are omitted rather than inflating confirmed recall.
