# P3-06 — FastAPI parity matrix and React UI contract migration

**Date:** 2026-12-15  
**Status:** Implemented and verified  
**Scope:** Audit the legacy v1 React frontend against the FastAPI compatibility
API, record a signed endpoint/UI parity matrix, and align the UI with the stable
PCARA normalized finding contract without expanding FastAPI.  
**Authoritative API:** `services/api-gateway/main.py`  
**UI contract adapter:** `frontend/src/services/contracts.js`  
**Contract source:** `schemas/finding.schema.json` (`1.0.0`), `schemas/registry.json`

## 1. Decision and constraints

- FastAPI remains a **compatibility layer only** for the legacy v1 stack.
  No endpoint was added or changed in P3-06, and no normalized-findings or
  aggregate-jobs endpoint was added to it.
- The legacy v1 Compose stack remains opt-in behind the `legacy` profile. The
  React UI is part of that migrated legacy stack, not the long-lived backend or
  the primary Rust CLI path.
- The UI must surface errors and unknown states honestly. It must not fabricate
  findings, counts, provenance, completed statuses or legacy metrics.
- Stable PCARA normalized findings are rendered when a job result contains a
  `results.findings` array (schema `1.0.0`). Legacy analyzer-specific output is
  shown separately and is never converted into invented normalized findings.
- Evidence and verification for this task are in §5 and
  `docs/TEST-MATRIX.md`.

## 2. FastAPI endpoint ↔ UI consumer parity matrix

Every route declared in `services/api-gateway/main.py` is listed below.

| Method and path | Auth | Request / response surface | UI consumer(s) | Parity disposition |
|---|---|---|---|---|
| `GET /health` | none | `{status, timestamp}` | None (infrastructure health check only) | Out of UI scope; no UI health dependency claimed. |
| `POST /auth/register` | none | `UserCreate {username,email,password}` → `{access_token,token_type,user}` | `frontend/src/services/AuthContext.js` (`register`), `pages/Register.js` | Aligned. Token/user persisted; API errors surfaced. |
| `POST /auth/login` | none | `UserLogin {username,password}` → `{access_token,token_type,user}` | `frontend/src/services/AuthContext.js` (`login`), `pages/Login.js` | Aligned. 401/interceptor clears stale session. |
| `POST /repositories` | bearer | `RepositoryCreate {name,url,description}` → repository object | `frontend/src/pages/Repositories.js` (`handleAddRepository`) | Aligned. Clone-URL validation errors surfaced from FastAPI `detail`. |
| `GET /repositories` | bearer | repository array (`id,name,url,description,created_at,updated_at`) | `pages/Repositories.js` (table), `pages/Dashboard.js` (real count only) | Aligned. Only the actual list length is shown; failures render unavailable/unknown. |
| `GET /repositories/{repository_id}` | bearer | repository object or `404` detail | `pages/Repositories.js` (`handleViewDetails` details dialog) | Aligned. Previously dead “View Details” icon is now wired to this endpoint with loading/error/empty states. |
| `POST /analysis` | bearer | `AnalysisRequest {repository_id,languages,analysis_types}` → `{job_id,status}` | `pages/Repositories.js` (`handleRunAnalysis` configuration dialog) | Aligned. Only `python`, `javascript`, `csharp` and the five legacy analysis types are selectable; queue `503` and validation `400` errors are surfaced. |
| `GET /analysis/{job_id}` | bearer | `{job_id,status,progress,started_at,completed_at,error_message,results}` | `pages/Analysis.js` polling loop; rendering via `services/contracts.js` | Aligned to the legacy envelope and PCARA contract adapter. Unknown status/progress remain unknown; `error_message` is shown; normalized findings, diagnostics, components and legacy sections render honestly. |
| `POST /rag/query` | bearer | Always `503` (RAG disabled in legacy v1) | None | Intentionally disabled. No UI affordance was added; no provider/egress is invoked by the v1 UI. Documented in `README.md` and `test_rag_disabled.py`. |

### Known API gaps and disposition (no FastAPI expansion)

| Gap | Disposition in P3-06 |
|---|---|
| No aggregate analyses/jobs list endpoint | `Dashboard.js` displays “Not exposed” with an explicit explanation for Total Analyses and Active Jobs, and marks Recent Analyses unavailable instead of showing numeric zeros or fake records. |
| No normalized findings producer in FastAPI v1 | `Analysis.js` uses the pure JS adapter to detect `results.findings`. When absent it states “Not included” and shows legacy analyzer sections separately. When present it renders and validates the schema `1.0.0` finding envelope. |
| Legacy single-language and aggregated multi-language result shapes differ | Adapter normalizes both shapes, preserves per-component counts/findings, and handles the `polyglot` cross-language component without inventing missing fields. |
| RAG endpoint intentionally returns 503 | No UI query screen; disabled state is documented and preserved. |

## 3. UI data-contract migration

### 3.1 `frontend/src/services/contracts.js`

A framework-free CommonJS adapter usable in React and directly testable with
Node:

- `normalizeAnalysisJob(raw)` returns `{job, summary, findings, diagnostics, components, legacy, warnings}`.
- **Job envelope:** keeps `job_id`/`status`/`progress`/timestamps/`error_message`/`resultsPresent` as present or `null`/unknown; never defaults progress to `0` or status to `completed`.
- **Normalized finding detection:** scans `results.findings`, `results.legacy_output.findings`, and per-component `findings` (including component `legacy_output.findings`), deduplicating repeated `finding_id` values.
- **Absent vs empty:** `findings.present === false` means no findings array was supplied (legacy compatibility result); `present === true` with zero items means a real empty findings list. The UI distinguishes “Not included” from “No normalized findings were reported.”
- **Schema `1.0.0` validation:** lightweight structural validation of the finding envelope (`schema_version`, digest-shaped `finding_id`/`snapshot_id`, producer, rule/title/description/category, severity/confidence/status enums including namespaced statuses, locations/graph entities, evidence tool/version/kind, arrays and extensions). Invalid findings are retained and marked invalid with explicit issues rather than dropped or silently repaired.
- **Finding fields rendered:** `finding_id`, `rule_id`, `title`, `description`, `category`, distinct `severity` / `confidence` / `status`, producer, snapshot ID, source locations/ranges, graph entities, evidence (`tool@tool_version`, kind, producer, location, description, facts), impact, preconditions, remediation, limitations, unknowns and extension keys.
- **Legacy separation:** extracts legacy `syntax_analysis`, `complexity_analysis.high_complexity_functions`, `security_analysis`, and `dependency_analysis` totals per component without labeling them as normalized findings.
- **Helpers:** severity/confidence/finding-status/job-status chip colors, location/range formatting, producer formatting, evidence provenance formatting and timestamp formatting with safe unknown/invalid handling.

### 3.2 Page changes

| File | Change |
|---|---|
| `frontend/src/pages/Analysis.js` | Migrated to `contracts.normalizeAnalysisJob`. Surfaces job `error_message`, failed-without-message, completed-without-results and unrecognized-shape states; renders normalized findings cards (schema `1.0.0`), diagnostics, component summaries (including multi-language/polyglot) and separate collapsible legacy syntax/complexity/security/dependency sections. Displays normalized findings as “Not included” when the legacy API does not supply them. |
| `frontend/src/pages/Dashboard.js` | Removed hardcoded numeric zeros and fake recent analyses. Shows the real `GET /repositories` count, loading/unavailable states, and “Not exposed” / “Not available” explanations for aggregate job metrics. |
| `frontend/src/pages/Repositories.js` | Wired “View Details” to `GET /repositories/{repository_id}` in a dialog with loading, error, empty and field-unknown states; retained allowed legacy languages/types and legacy multi-language heuristic notice. |
| `frontend/src/App.js` | Added an authenticated catch-all route redirecting unknown paths to `/dashboard`. |
| `frontend/src/services/contracts.js` | Added normalized contract adapter and pure helper functions. |
| `frontend/tests/contracts.test.cjs` | Added dependency-free Node tests covering schema fixtures, SARIF round-trip findings, legacy single/multi-language results, absent/empty/deduplicated findings, invalid finding reporting, unknown fields and `legacy_output` normalization. |

## 4. Legacy v1 opt-in and documentation

The v1 Python/Docker application and React UI remain legacy migration material,
not the default runtime:

- `docker compose config --services` starts no v1 services by default.
- `docker compose -f docker-compose.dev.yml --profile legacy up --build`
  explicitly starts the legacy stack (frontend `http://localhost:3001`, API
  `http://localhost:8081`).
- FastAPI remains the compatibility gateway for the legacy stack; P3-06 adds no
  long-lived backend endpoints or behavior.
- `POST /rag/query` remains intentionally disabled with HTTP 503; no source or
  query text is sent to an external provider by the v1 UI.
- The primary PCARA path remains the local Rust CLI/engine; legacy UI alignment
  does not claim it is the Phase 4–9 hosted product UI.

## 5. Verification and sign-off

### Verification evidence

Run from the repository root (2026-12-15):

```sh
node --test frontend/tests/contracts.test.cjs
python3 services/api-gateway/test_v1_ui_policy.py
python3 services/api-gateway/test_auth_secret.py
python3 services/api-gateway/test_rag_disabled.py
python3 services/api-gateway/test_v1_clone.py
python3 services/api-gateway/test_v1_hardening.py
python3 services/api-gateway/test_v1_job_lifecycle.py
```

Observed results are recorded in the P3-06 section of
`docs/P1-P2-EXECUTION-STATUS.md`: Node adapter tests and the legacy Python policy
suite pass, and a production React build (`CI=true npm run build`) compiled
successfully in an isolated temporary dependency install. The legacy frontend
container installs its npm dependencies when the `legacy` profile is started.

### Sign-off

**Decision:** PASSED — P3-06 parity matrix approved for the legacy v1 UI
compatibility scope.  
**Decision owner:** product owner (delegated to the engineering agent for this
review, consistent with the delegation recorded in `docs/G0-G1-REVIEW.md`).  
**Signed:** `pcara-engineering-agent (delegated product-owner reviewer) — 2026-12-15`  
**Signature scope:** delegated engineering sign-off; a separate human
product-owner countersignature was not available in this environment.

**Review checklist**

- [x] Every route in `services/api-gateway/main.py` is mapped to a UI consumer
      or an explicit no-UI disposition.
- [x] No fake/mock metrics, findings or completed job states remain; unknown and
      unavailable states are explicit.
- [x] UI supports normalized finding schema `1.0.0` fields and provenance while
      preserving legacy output separately.
- [x] Legacy v1 remains opt-in and documented; FastAPI was not expanded.
- [x] Adapter tests and legacy UI policy tests pass.

## 6. Remaining work (not part of P3-06)

Phase 2 is now complete (including message-queue, shared-config, generated-code,
YAML OpenAPI, non-Python gRPC servers and real FFI calibration; see
`docs/PHASE-2-COMPLETION.md`). The release/ops follow-ups (cross-platform
release binaries, digest-pinned images, coverage gate) were completed on
2026-12-15. An optional first-party CryptoSec EVM static-audit module slice was
added around the core ([`CRYPTOSEC-EVM.md`](CRYPTOSEC-EVM.md)); Phase 4 and the
remaining CryptoSec laboratory/hosted phases (6–9) remain gated/exploratory by
design.
