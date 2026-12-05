# CURRENT_STATE — PCARA v1 baseline audit

**Phase:** 0 (repository audit and architecture lock)  
**Date:** 2026-12-03  
**Repository:** `/media/keith/Data2/polyglot.guru/pcara`  
**Git snapshot:** `5b41d2b310fc7634231c30a911f17a2c5d753807` (`main`) plus an uncommitted local baseline-patch working tree  
**Specification baseline:** Polyglot.Guru / PCARA specification pack 1.1 (`../docs/`)  
**Status:** Audit complete for the v1 baseline; awaiting G0 ratification. No source was deleted. Baseline build/test evidence is recorded in §8.

> **Update 2026-12-04:** the Phase 1 Rust vertical slice is implemented beside
> the v1 tree. See [`docs/PHASE-1-STATUS.md`](docs/PHASE-1-STATUS.md) for
> commands, contract shape, test/golden evidence and known gaps. The v1 audit
> below is unchanged and remains the Phase 0 evidence.

## 1. Purpose and method

This document records what the v1 repository actually does before any v2 implementation work starts. It is the Phase 0 input required by `07-IMPLEMENTATION-ROADMAP.md` §2 and the evidence base for gate G0.

Method:

- Read every source, configuration, Compose, Dockerfile and data-model file in the repository.
- Built and started the v1 stack with `docker compose -f docker-compose.dev.yml`.
- Ran the repository's only test (`test-setup.py`) against the running stack.
- Compared observed behavior with the target architecture in the specification pack.
- Classified each component as `keep`, `port`, `replace`, `defer` or `remove`; nothing is deleted in Phase 0.

The v1 code is Python/Node/C# plus Docker Compose. It is **not** a Rust engine, and the v2 claim in `docs/v2_technical_spec.md` about existing Go/Rust microservices is not supported by the tree. The target Rust layout and the v1 migration position are already recorded in `../docs/01-MASTER-SPECIFICATION.md` (ADR-002, ADR-003) and `../docs/02-PCARA-TECHNICAL-ARCHITECTURE.md` §2.

## 2. Repository inventory

Tracked implementation files (66 files, ~7.1k lines of source/config; excludes `node_modules`, `.git`, caches and vendored Docker data):

```text
pcara/
  docker-compose.dev.yml      9 services, 3 named volumes, host ports 3001/5433/6380/8001/8081
  Makefile, start-dev.sh      v1 operator entry points
  test-setup.py              integration smoke test (register → repository → analysis job)
  database/init/01-init.sql  Postgres bootstrap (extension only; index DDL disabled)
  services/
    api-gateway/             FastAPI 1.0.0: auth, repositories, analysis jobs, RAG
    analyzers/
      python/                Python AST + regex analysis worker
      javascript/            Node image + Python worker + regex/tsc analysis
      csharp/                .NET 8 SDK image + Python worker + dotnet build analysis
      go/                    Go image + Python worker + go build/vet analysis (not in Compose)
      java/                  OpenJDK 17 image + Python worker + Maven/Gradle analysis (not in Compose)
    polyglot-analyzer/       regex cross-language “bridge” heuristics
  frontend/                  React 18 / CRA 5 / MUI 5 UI
  docs/                      v1 blueprint (pcara.md) and v2 direction (v2_technical_spec.md)
```

The file inventory is small enough to audit directly. There are no unit tests, no CI configuration, no migrations, no schemas, no generated fixtures and no benchmark harness.

## 3. Component inventory and disposition

| Component | Observed behavior (source) | Disposition | Rationale |
|---|---|---|---|
| React frontend (`frontend/src`) | 5 pages: Login, Register, Dashboard, Repositories, Analysis; JWT in `localStorage`; polling every 5 s; mock dashboard and mock analysis fallback | **keep / port** | Reusable UI shell and flows. Mock fallbacks must be removed before it can be trusted. Migrate after v2 contracts stabilize (`../docs/07` Phase 3). |
| FastAPI gateway (`services/api-gateway`) | Auth, repository create/list/get, analysis job create/status, RAG query; startup creates tables | **keep as compatibility layer** | `../docs/01` ADR-003 and `../docs/07` Phase 3 say keep FastAPI during migration; do not expand it into the long-lived v2 backend. |
| JWT auth (`auth.py`) | HS256, 30 min access token, no refresh/revocation; default secret `your-secret-key-here` | **port semantics / replace implementation** | Useful for v1 parity; not acceptable as-is for hosted mode. |
| SQLAlchemy models (`models.py`) | users, repositories, analysis_jobs, analysis_results, dependencies, polyglot_dependencies | **port schema meaning / replace persistence** | Local v2 uses SQLite (ADR-009); hosted schema can reuse the entities, not the ad-hoc DDL. |
| PostgreSQL 15 (`docker-compose.dev.yml`) | Primary store; tables created by FastAPI on startup | **defer (hosted only)** | Not part of local-first core. Keep only for v1 and hosted control plane. |
| Redis 7 (`analysis.py`, workers) | One `analysis_queue` and one `polyglot_analysis_queue`; `BRPOP` from workers | **replace** | Queue semantics are broken (§6.2) and Redis is not part of the local core. Replace with a defined local task contract / PolyForge adapter later. |
| Python analyzer (`services/analyzers/python`) | `ast` parsing + regex heuristics; safe (no project execution) | **port** | Best v1 asset: safe parsing, symbol/import extraction, complexity and security heuristics; port logic and fixtures, not the Docker worker. |
| JavaScript/TypeScript analyzer | Regex extraction + `npx tsc --noEmit` when `tsconfig.json` exists | **port (logic) / replace (parser)** | The regex logic and fixtures are useful; `tsc` execution on an untrusted repo violates ADR-004. Replace parsing with Tree-sitter. |
| C# analyzer | Regex/XML extraction + `dotnet build --no-restore` | **defer / replace** | P1 language. `dotnet build` executes project code and must not run in core analysis. |
| Go analyzer | Regex extraction + `go build ./...` and `go vet ./...` | **defer / replace** | Not started by Compose. `go build` executes project code. |
| Java analyzer | Regex/XML extraction + `mvn compile` or `gradle compileJava` | **defer / replace** | Not started by Compose. Maven/Gradle execution is untrusted code execution. |
| Polyglot analyzer (`services/polyglot-analyzer`) | Regex discovery of languages, API URLs, shared config/resources, build files; graph and insights | **port (patterns/fixtures) / replace (evidence model)** | The product idea matches the target bridge layer, but v1 matches strings, not evidenced endpoints. See §6.3. |
| RAG service (`rag.py`) | Per-request `SentenceTransformer` load, ChromaDB HTTP client, hard-coded `gemini-pro` | **replace** | Violates ADR-006/ADR-008: no provider abstraction, no egress policy, model hard-coded, heavy per-request initialization, source sent to Gemini. |
| ChromaDB | Vector store for public docs and code analysis | **remove from core / defer hosted** | Not needed for deterministic local scans; optional retrieval adapter later. |
| Docker Compose / Makefile / `start-dev.sh` | v1 dev orchestration; fixed host ports; bind mounts | **defer** | Keep v1 runnable during migration; local v2 must run without Docker. |
| `test-setup.py` | Register → create repository → create analysis job; no completion assertion | **keep as v1 smoke test** | Useful baseline evidence; insufficient as a v2 test suite. Replace with golden/contract tests in Phase 1. |
| `docs/pcara.md`, `docs/v2_technical_spec.md` | Historical blueprint and directional v2 note | **keep as historical** | Not authoritative; `v2_technical_spec.md` contains unsupported migration claims (§2, §4). |
| `database/init/01-init.sql` | UUID extension; index DDL commented out | **replace** | Index creation before SQLAlchemy tables caused first-start failure. Use migrations, not init-time DDL. |
| `.env.example` / `.env` | Placeholder secrets only (verified identical) | **keep out of git** | `.env` is git-ignored; both contain placeholders, not live keys. |

## 4. Runtime topology (observed)

Compose starts 9 services:

| Service | Image / runtime | Host port | Observed role |
|---|---|---|---|
| `postgres` | `postgres:15-alpine` | 5433 | primary DB |
| `redis` | `redis:7-alpine` | 6380 | queues |
| `chromadb` | `chromadb/chroma:latest` | 8001 | vector store |
| `api-gateway` | python:3.11-slim + FastAPI | 8081 | HTTP API |
| `python-analyzer` | python:3.11-slim | — | Python jobs |
| `csharp-analyzer` | .NET 8 SDK | — | C# jobs |
| `javascript-analyzer` | node:18-alpine | — | JS/TS jobs |
| `polyglot-analyzer` | python:3.11-slim | — | cross-language jobs |
| `frontend` | node:18-alpine + CRA | 3001 | UI |

`go-analyzer` and `java-analyzer` exist in the tree but are **not** defined in `docker-compose.dev.yml`. The README and docs describe them as part of the product; that is currently false.

The API gateway mounts the host Docker socket (`docker-compose.dev.yml:67`). No code uses it, but it gives the gateway full control of the host Docker daemon. This must be removed.

## 5. API surface (observed)

| Method | Path | Auth | Behavior |
|---|---|---|---|
| GET | `/health` | none | static healthy response; does not check DB/Redis/Chroma |
| POST | `/auth/register` | none | creates user, returns 30 min JWT; no email validation or rate limit |
| POST | `/auth/login` | none | verifies password, returns JWT |
| POST | `/repositories` | bearer | creates repository row; no URL validation |
| GET | `/repositories` | bearer | lists only the caller's repositories |
| GET | `/repositories/{id}` | bearer | ownership checked |
| POST | `/analysis` | bearer | verifies repository ownership, creates job, pushes to Redis |
| GET | `/analysis/{job_id}` | bearer | ownership checked through repository |
| POST | `/rag/query` | bearer | optional repository context, then calls Gemini |

Missing for a usable v1: repository update/delete, job list, cancellation, pagination, health dependencies, rate limits, token refresh/revocation, structured errors and OpenAPI examples. There is no idempotency or duplicate-job protection.

Startup calls `init_database()` at import (`main.py:22`), which blocks up to 60 s waiting for Postgres and then runs `Base.metadata.create_all`. This is the only schema mechanism; there are no Alembic migrations despite `alembic` being installed.

## 6. Analysis behavior

### 6.1 Language analyzers

All five analyzers expose the same five analysis types: `syntax_analysis`, `dependency_analysis`, `complexity_analysis`, `security_analysis`, `architecture_analysis`. The Python implementation uses `ast`; the other four are predominantly regex/XML heuristics.

| Language | Syntax check | Dependency extraction | Complexity | Security |
|---|---|---|---|---|
| Python | `ast.parse` (`python_analyzer.py:79`) | imports via `ast` (`:153`) | `ast` cyclomatic count (`:197`) | function-name blocklist (`:259`) |
| JavaScript/TypeScript | `npx tsc --noEmit` if `tsconfig.json` (`javascript_analyzer.py:93`) plus regex | import/require regex (`:219`) | regex brace counting (`:270`) | regex pattern blocklist (`:371`) |
| C# | `dotnet build --no-restore` (`csharp_analyzer.py:92`) plus regex | `using` regex + `.csproj/.sln` XML (`:187`) | regex brace counting (`:255`) | regex pattern blocklist (`:348`) |
| Go | `go build ./...` and `go vet ./...` (`go_analyzer.py:90`, `:110`) plus regex | import regex + `go.mod` (`:208`) | regex brace counting (`:266`) | regex pattern blocklist (`:358`) |
| Java | `mvn compile` or `gradle compileJava` (`java_analyzer.py:93`, `:114`) plus regex | import regex + `pom.xml`/`build.gradle` (`:224`) | regex brace counting (`:310`) | regex pattern blocklist (`:403`) |

**Critical:** C#, JavaScript, Go and Java execute build tooling in the cloned repository (`dotnet build`, `npx tsc`, `go build/vet`, `mvn/gradle`). This directly contradicts ADR-004 and the specification's untrusted-input rule. Python is the only analyzer that does not execute project code. The current C# and JavaScript workers are started by Compose, so this is reachable today.

Outputs are dictionaries keyed by **absolute container paths** (for example `file_stats[file_path]`), which are host-path-dependent, unstable across runs and unsuitable as a snapshot contract. There is no source range (line/column/byte offset), no content hash, no parser version and no evidence object.

### 6.2 Queue and job lifecycle

`AnalysisService.start_analysis` pushes one JSON job to `analysis_queue` and, when more than one language is requested, a second copy to `polyglot_analysis_queue` (`analysis.py:42-53`).

All four language workers `BRPOP` the **same** `analysis_queue` (`python/worker.py:31`, `csharp/worker.py:31`, `javascript/worker.py:32`, `go/worker.py:31`). Each worker checks whether its language is in `languages`; if not, it logs “does not require … analysis, skipping” and returns **without requeueing** (`python/worker.py:53-55` and equivalents). Consequences:

- A job can be consumed by the wrong worker and silently lost.
- A multi-language job is processed for only one language; the other requested language is never handled.
- A C# worker can drop a Python-only job (and vice versa).
- The polyglot worker and language workers update the same `analysis_jobs` row concurrently; the last writer wins `status`, `progress` and `results`.
- `GET /analysis/{id}` can report `completed` while another requested language never ran.

This is a confirmed behavioral defect, not a theoretical risk. The repository's only test does not detect it because it starts one Python-only job and never waits for completion.

**Dynamic confirmation (2026-12-03 20:36 local):** after the smoke test created job 1 with `languages=["python"]`, the `csharp-analyzer` worker popped it and logged `Job 1 does not require C# analysis, skipping`. The job remained `pending` at progress 0 and the `analysis_queue` was empty. A later Python-only job (job 3) completed only after the C#/JS workers were paused, confirming that worker selection, not the Python analyzer, caused the loss.

### 6.3 Polyglot / bridge heuristics

`PolyglotAnalyzer` discovers languages by extension (`polyglot_analyzer.py:103`), then:

- `find_api_dependencies` (`:145`) searches for URL-like strings (`/api/...`, `/vN/...`, `localhost:PORT`, `127.0.0.1:PORT`) and records the file and language.
- `find_shared_resources` (`:178`) records config/data files whose basename appears in more than one language's files.
- `find_config_dependencies` (`:226`) regexes `PORT`, `DATABASE_URL`, `API_KEY`, `REDIS_URL`.
- `find_build_dependencies` (`:260`) inventories Docker/Make/Gradle/Maven/npm/pip/Go/Cargo/CMake files.
- `detect_communication_patterns` (`:291`) looks for HTTP, queue, DB and file-sharing strings.
- `build_dependency_graph` (`:338`), `identify_hotspots` (`:443`) and `generate_recommendations` (`:468`) summarize the regex hits.

There is no OpenAPI/protobuf/IDL parsing, no route/decorator extraction, no client-generation correlation, no HTTP method pairing, no source ranges and no confidence/provenance field. A URL string is recorded as an `api_call` without evidence that a server route exists. This is a candidate generator only; it cannot be used as the v2 “confirmed bridge” layer without replacement.

### 6.4 RAG

`RAGService.__init__` loads `all-MiniLM-L6-v2` via `sentence-transformers` and constructs a Gemini `gemini-pro` model on **every** `/rag/query` request (`main.py:226`, `rag.py:28-32`). It queries ChromaDB collections and then sends the concatenated context and user question to Gemini (`rag.py:75-117`). There is:

- no provider abstraction and no model configuration;
- no data-class/egress policy, no per-call request record, no budget cap;
- no grounding check; the model response is returned directly;
- no handling for a missing/placeholder `GEMINI_API_KEY` before the call;
- a multi-gigabyte model load on the request path.

## 7. Data model

Six tables are declared in `services/api-gateway/models.py`:

- `users` — id, username (unique), email (unique), `hashed_password`, active flag, timestamps.
- `repositories` — id, name, url, description, owner FK, timestamps.
- `analysis_jobs` — id, repository FK, status, progress, languages JSON, analysis_types JSON, results JSON, error_message, started/completed/created timestamps.
- `analysis_results` — id, job FK, file_path, language, analysis_type, results JSON, created_at.
- `dependencies` — id, job FK, source/target file and language, dependency_type, metadata JSON.
- `polyglot_dependencies` — id, job FK, source/target file and language, dependency_type, metadata JSON.

Observed issues:

- No migrations; `create_all` is the schema source of truth.
- No foreign-key cascade or delete policy; no repository delete endpoint anyway.
- `analysis_results` has no relationship and no uniqueness constraint; repeated jobs duplicate rows.
- `metadata` was a reserved SQLAlchemy attribute; the local patch renames the Python attribute to `meta_data` while mapping the DB column name back to `metadata` (`models.py:85`, `:98`; `polyglot-analyzer/database_client.py:33`). This is a compatibility patch, not a schema design.
- Worker copies of the models are not generated from a shared schema; drift is already visible (`server_default="now()"` in the polyglot client vs `func.now()` in the gateway).
- No snapshot ID, commit SHA, content hash, parser/tool version, evidence or capability tier.

## 8. Baseline verification

### 8.1 Build history

A clean `docker compose -f docker-compose.dev.yml up --build` on `5b41d2b` did not work with current base images. The observed defects from `../docs/07` §2 are reproduced here with their current status:

| # | Defect | Status in this working tree |
|---|---|---|
| 1 | JS/C# images: `pip install` rejected by PEP 668 | **Patched** locally with `--break-system-packages` in both Dockerfiles |
| 2 | Python analyzer pins non-existent `ast-decompiler==1.1.0` | **Patched** (pin removed; nothing imports it) |
| 3 | Postgres init creates indexes before SQLAlchemy tables | **Patched** (index DDL commented out; proper fix is a migration) |
| 4 | Reserved SQLAlchemy attribute `metadata` | **Patched** (`meta_data` attribute mapped to `metadata` column) |
| 5 | `chromadb==0.4.18` + NumPy 2 (`np.float_` removed) | **Patched** (`numpy<2`) |
| 6 | API gateway image pulls several GB of CUDA PyTorch | **Not fixed** (image is CPU-only logic; CUDA wheels are wasted time/disk) |
| 7 | Go/Java analyzers exist but are not started; RAG hard-codes `gemini-pro` | **Not fixed** (Go/Java absent from Compose; `rag.py:32` still hard-codes the model) |
| 8 | `sentence-transformers==2.2.2` imports removed `cached_download` from current `huggingface_hub`; gateway fails at import | **Patched and verified** (`sentence-transformers==5.7.0`); gateway imports, starts and `/health` returns 200 |
| 9 | `passlib==1.7.4` + unpinned `bcrypt` 5.1.0: registration returns 500 (`ValueError: password cannot be longer than 72 bytes` inside passlib backend detection) | **Patched and verified** (`bcrypt==4.0.1`); registration passes |
| 10 | Worker SQLAlchemy metadata declares `analysis_jobs.repository_id` FK but never defines the `repositories` table; `update_job_status` raises `InvalidRequestError` and the job stays pending | **Patched locally** (minimal `Repository` model added to all five `database_client.py` files); job 3 completed |

The local patches are uncommitted on purpose. Phase 0 must not rewrite v1; they are recorded here and in `git diff` as evidence of broken paths.

### 8.2 Stack and smoke-test result

The rebuilt API gateway was verified with the compile lock in place.

**Verification commands:**

```sh
flock -w 7200 /tmp/opencode/compile.lock docker compose -f docker-compose.dev.yml build api-gateway
docker compose -f docker-compose.dev.yml up -d api-gateway
curl -sS http://localhost:8081/health
python3 test-setup.py
```

**Observed results (2026-12-03 20:28–20:38 local):**

1. **Build:** `api-gateway` rebuilt under `flock -w 7200 /tmp/opencode/compile.lock`; both the `sentence-transformers==5.7.0` and `bcrypt==4.0.1` changes are in the image.
2. **Startup/health:** `docker compose up -d --no-deps api-gateway` → container `Up`; `GET /health` returned `200 {"status":"healthy",...}`.
3. **Smoke test:** `python3 test-setup.py` passed all four checks: health, user registration, repository creation, analysis-job creation. It created user 1, repository 1 and job 1.
4. **Analysis processing (not covered by the smoke test):**
   - Job 1 (`python`, from the smoke test) was consumed by `csharp-analyzer` and dropped. Status stayed `pending`, progress 0. This is the §6.2 defect reproduced live.
   - Job 2 (`python`) hit the missing-`repositories`-metadata defect (#10) before the patch and stayed `pending`.
   - Job 3 (`python`, created with C#/JS workers paused and after the #10 patch) reached `completed`, progress 100, `files_analyzed: 0` for `octocat/Hello-World` (which has no Python files). Worker log: `Job 3 completed successfully`.
   - Jobs 1 and 2 remain `pending` in the dev database as evidence; they are not silently cleaned up.
5. **Frontend:** `GET http://localhost:3001/` returned `200` while the stack was up.

**Result:** **API/auth/DB path passes; analysis fan-out does not.** The v1 baseline starts and serves, but a job can be lost depending on which worker dequeues it. That is a confirmed functional defect, not a test artifact. The Phase 0 baseline is therefore recorded as “runnable with known defects”, not “clean”.

## 9. Security and risk register

Ordered by risk; all are inputs to Phase 1/3 design, not accepted v1 behavior.

| ID | Risk | Evidence | Required direction |
|---|---|---|---|
| R1 | Untrusted build execution in analyzers | `csharp_analyzer.py:92` (`dotnet build`), `javascript_analyzer.py:93` (`npx tsc`), `go_analyzer.py:90,110` (`go build/vet`), `java_analyzer.py:93,114` (`mvn/gradle`) | Core parsing must not execute project code (ADR-004). Any build/test execution belongs to a separately sandboxed worker (PolyForge phase). |
| R2 | Host Docker socket exposed to API gateway | `docker-compose.dev.yml:67` | Remove; no core service needs it. |
| R3 | Network egress of source code to Gemini without policy | `rag.py:75-117`, `main.py:226` | Provider abstraction, data-class egress policy and per-call records (`../docs/02` §8, `../docs/06` §11.1). No provider by default. |
| R4 | Default JWT secret and no rotation | `auth.py:9` | Fail closed when `JWT_SECRET` is unset; add expiry/refresh/revocation for hosted mode. |
| R5 | Arbitrary repository URL cloned with no size/time/allow-list controls | `worker.py:85-98` in each analyzer | Allow-list/SSRF controls, shallow clone, size/time limits, isolated workdir, no host secrets. |
| R6 | Job loss / incorrect completion due to shared queue | §6.2; live: job 1 stayed `pending` after `csharp-analyzer` skipped it (§8.2) | Replace queue semantics; idempotent job IDs, explicit per-language fan-out and aggregation. |
| R7 | Fake analysis results shown on API failure | `frontend/src/pages/Analysis.js:53-56`, `Dashboard.js:36-58` | Remove mocks from production paths; show errors and unknown states. |
| R8 | Absolute container paths and unstable outputs | analyzer `file_stats` keys; no schema | Normalize to repo-relative paths, source ranges and content hashes in the snapshot contract. |
| R9 | No tests/CI and no schema validation | no `.github`, no unit tests | Phase 1 golden fixtures and schema validation in CI. |
| R10 | Unpinned transitive dependencies | `requirements.txt`; CUDA/PyTorch resolution; `cached_download` breakage | Lock the v2 dependency graph; do not repeat unpinned v1 installs. |

## 10. Gap analysis against the target specification

| Target requirement | v1 reality | Gap |
|---|---|---|
| Rust workspace at repository root (`../docs/02` §2) | None | Greenfield Phase 1 |
| Local CLI `pcara scan <path>` with no DB/Redis/Chroma/AI | HTTP/UI only; requires 9 containers | Greenfield Phase 1 |
| Immutable snapshot identity and content hashes | None | Greenfield Phase 1 |
| Normalized language-neutral symbols/references/ranges | Dicts keyed by absolute paths | Model and parser work |
| Capability tiers per language | No tier reporting; regex vs AST mixed | Parser registry and tests |
| Evidence-backed cross-language bridges | Regex URL/config matching | Bridge model and adapter work |
| Versioned JSON/JSONL/SARIF exports | JSON blobs in DB only | Export/schema work |
| Extension protocol with conformance tests | Fixed Python worker classes | Protocol work |
| AI provider abstraction + egress policy | Hard-coded Gemini RAG | Replace |
| SQLite local store | Postgres only | ADR-009 ratification |
| No repository execution | Four analyzers execute build tools | R1 remediation |

## 11. Effort estimate for Phases 1–3

Planning ranges only; they are not calendar commitments. Assumes one experienced Rust engineer with fixture support, no major scope growth, and gate reviews after Phases 1 and 2. The v1 remediation above is **not** included.

| Phase | Scope | Engineer-days |
|---|---|---|
| 1 | Cargo workspace, project discovery/path safety, two Tree-sitter languages, normalized model, graph, JSON snapshot/export, CLI, golden fixtures, CI, capability reporting | 25–40 |
| 2 | Bridge model + provenance, OpenAPI/HTTP slice, protobuf/gRPC or C-ABI slice, graph queries, snapshot diff/incremental invalidation, real-repository evidence | 40–65 |
| 3 | Versioned schemas, external process adapter + conformance suite, one v1 analyzer wrap/port, SARIF import, AI provider abstraction + egress policy + request records, UI parity assessment | 45–75 |
| **Total** | Phases 1–3 | **110–180** |

For a team of 2–3 engineers with parallel tracks (engine/parsers vs bridges/contracts), the range is roughly 3–5 months including gate reviews. Re-estimate at G1 and G2; the estimates are most sensitive to the bridge-extraction scope and the second-language adapter boundary.

## 12. Phase 0 decisions and open items

The following ADRs are drafted in `docs/adr/`:

- **ADR-0001** — workspace layout and non-destructive migration path.
- **ADR-0002** — CLI commands, outputs and exit codes.
- **ADR-0003** — Tree-sitter strategy and capability tiers.
- **ADR-0004** — v1 API/frontend retention.
- **ADR-0005** — local storage (ratifies pack ADR-009: SQLite + content-addressed artifacts).
- **ADR-0006** — output schemas and versioning.
- **ADR-0010** — business-model memo (proposed, not ratified).

Phase 0 checklist status:

- **Branding/domain:** the repository presents itself as “PCARA” only (`README.md`, FastAPI title, UI title). Polyglot.Guru presentation is not implemented; the product/engine naming split still needs to be applied to user-facing surfaces.
- **Bridge inventory:** complete in this document (§6.3). There are no bridge fixtures or golden expectations in the repository, so Phase 2 must create them from scratch.
- **Third-party licence inventory:** not started. v1 dependencies and the planned Tree-sitter grammars, model providers, ChromaDB, Torch and Docker base images must be reviewed before bundling or redistribution. CryptoSec tool licences remain unverified in the pack.
- **OpenRouter verification:** not repeated in this run. The four items in `../docs/02` §8.2 remain “verify before implementation” (embeddings endpoint, rate-limit headers, credit-balance endpoint, default prompt retention, fallback semantics).
- **Effort estimate:** recorded in §11; re-estimate at G1/G2.
- **Baseline verification:** complete with a known-defect result (§8.2). The API path is verified; job fan-out is not.

Still open for G0: ratification of ADR-0001…ADR-0006 and ADR-0010 by the product owner, confirmation of the hosted control-plane framework, the licence inventory, and the OpenRouter verification items.

## 13. Next actions

1. Finish the baseline verification (API gateway health + `test-setup.py`) and record it in §8.
2. Review and ratify ADR-0001…0006 and the ADR-0010 memo.
3. Freeze v1 as a reference; do not add features to it.
4. Begin Phase 1 with the Cargo workspace and the first two language adapters; stop at gate G1 for measured evidence.
5. Treat every item in §9 as an input to Phase 1/3 design; do not carry v1 execution behavior into the Rust core.

## Appendix A — source map for key claims

| Claim | Source |
|---|---|
| API endpoints | `services/api-gateway/main.py:77-245` |
| JWT default secret | `services/api-gateway/auth.py:9` |
| Startup table creation | `services/api-gateway/main.py:22`, `services/api-gateway/init_db.py:27-34` |
| Shared queue and skip loss | `services/api-gateway/analysis.py:42-53`; `services/analyzers/*/worker.py:31-55` |
| Build-tool execution | `services/analyzers/csharp/csharp_analyzer.py:92`; `javascript/javascript_analyzer.py:93`; `go/go_analyzer.py:90,110`; `java/java_analyzer.py:93,114` |
| Regex bridge heuristics | `services/polyglot-analyzer/polyglot_analyzer.py:145-379` |
| RAG hard-coded model / per-request load | `services/api-gateway/rag.py:28-32`; `main.py:226` |
| Docker socket mount | `docker-compose.dev.yml:67` |
| Go/Java absent from Compose | `docker-compose.dev.yml` service list |
| Mock frontend data | `frontend/src/pages/Analysis.js:53-56`; `frontend/src/pages/Dashboard.js:36-58` |
| Frontend default API port mismatch | `frontend/src/services/api.js:3` (`8080`) vs Compose `REACT_APP_API_URL` (`8081`) |
| SQLAlchemy `metadata` patch | `services/api-gateway/models.py:85,98`; `services/polyglot-analyzer/database_client.py:33` |
