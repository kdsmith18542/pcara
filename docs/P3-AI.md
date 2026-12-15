# P3-05 — Optional AI provider, egress policy and request records

**Date:** 2026-12-15  
**Status:** Implemented and verified  
**Crate:** `crates/pcara-ai`  
**CLI:** `pcara ai status [--json]` (offline, makes no network calls)  
**Fixtures:** `fixtures/ai-v1/` (recorded responses served by a loopback mock server)

## 1. Offline default and provider interfaces

`pcara-ai` is optional and is not used by deterministic scans or the core CLI
pipeline. Nothing in the crate performs network I/O unless a caller explicitly
constructs a provider adapter and passes it to `AiGateway`.

- `ModelProvider` trait: `id()`, `is_local()`, `capabilities()` (`streaming`,
  `structured_output`, `tool_calls`, `max_context`), `complete(request, routing)`.
- `EmbeddingProvider` trait: `id()`, `is_local()`, `embed(texts, model, routing)`.
- `ModelResponse` records content, actual `model_used` (may differ from the
  requested model), `upstream_provider`, finish reason, token usage/cost,
  provider metadata and validated `structured_output`.
- Constructors `OpenRouterProvider::from_env()` (`OPENROUTER_API_KEY`),
  `GeminiProvider::from_env()` (`GEMINI_API_KEY`) and
  `LocalOpenAiProvider::from_env()` (`PCARA_LOCAL_AI_URL`) return `None` when
  not explicitly configured. `EgressPolicy::default()` has no configured
  providers and denies every request.
- `pcara ai status --json` reports environment configuration state without
  contacting any provider or printing any key.

## 2. Egress policy (`06` §11.1)

`EgressPolicy` is restrictive by default and evaluates every call before it can
reach a provider. Unclassified requests are treated as `sensitive`.

| Data class | Local runtime | Hosted configured provider | Routing applied to hosted requests |
|---|---|---|---|
| `public` | allowed | allowed | `data_collection: allow`, `zdr: false` |
| `metadata` | allowed | allowed | `data_collection: deny`, `zdr: false` |
| `excerpt` | allowed | allowed | `data_collection: deny`, `zdr: false` |
| `full-source` | allowed | requires explicit `allow_full_source(provider)` project opt-in | `data_collection: deny`, `zdr: true` |
| `sensitive` | allowed | requires non-empty written `authorize_sensitive(provider, engagement_id)` | `data_collection: deny`, `zdr: true` |

- Fallbacks are off by default (`allow_fallbacks: false`).
- `require_parameters: true` is set when structured output or tools are
  requested.
- Denied requests never call the provider, are recorded with
  `policy.decision = "denied"`, include the reason, and return
  `AiError::PolicyDenied`.
- Before egress, message contents and tool strings are redacted for private-key
  blocks, bearer tokens, API-key/token/secret/password assignments, `sk-*`
  keys, Google `AIza*` keys and URL userinfo. Only a SHA-256 content hash is
  recorded; prompt content is never stored in request records.

## 3. Adapters

- **`OpenRouterProvider`**: `POST {base}/chat/completions` with
  `Authorization: Bearer <key>`; per-request `provider.data_collection`,
  `provider.zdr`, `provider.allow_fallbacks`, `provider.require_parameters`;
  `response_format` JSON schema when structured output is requested; optional
  tools; no `HTTP-Referer`/`X-Title` identifying the user/project; bounded
  exponential retry for 429/5xx; parses actual `model`, `provider`, usage
  (`prompt_tokens`, `completion_tokens`, `cost`).
- **`GeminiProvider`**: `POST {base}/models/{model}:generateContent` with
  `x-goog-api-key` header (never query-string key); system instructions,
  generation config, structured output hint, usage metadata and actual model;
  `batchEmbedContents` embedding adapter. Tool-call mapping is explicitly
  reported as `Unsupported` rather than guessed.
- **`LocalOpenAiProvider`** (`is_local = true`): OpenAI-compatible
  `/chat/completions` and `/embeddings` for local runtimes (Ollama,
  llama.cpp server, vLLM); allows all data classes because traffic stays local.
- API keys are held in a masked wrapper (`SecretString`), masked from `Debug`,
  never serialized, and redacted from transport/HTTP error bodies.
- **OpenRouter embeddings are intentionally not implemented** because the
  endpoint/existence remains an unverified OpenRouter item (`02` §8.2, D-10).

## 4. Budget caps and structured output

- `BudgetTracker` wraps a per-run `RunBudget { max_tokens, max_cost }`.
  - Before a call, requests are denied if the token/cost budget is exhausted or
    if `max_output_tokens` cannot fit in remaining tokens (no provider call).
  - After a response, usage is charged; if totals exceed a cap, the response is
    rejected with `BudgetExceeded` and the call is recorded as `failed` with its
    usage, and subsequent calls are denied.
- `response_schema` results are parsed as JSON and validated with `jsonschema`
  before returning. Invalid JSON or schema violations return
  `StructuredOutputInvalid`, record a failed call, and never return partial
  success.
- `cargo audit`/egress tests confirm no API key or prompt content appears in
  request records, errors or `Debug` output.

## 5. Request records

Every call (allowed, denied, or failed) emits a `RequestRecord` with
`schema_version: "1.0"`, request/correlation IDs, optional snapshot ID,
provider adapter/requested+used model/upstream provider, data class, policy
decision/reason, routing directives, token/cost usage, content hash, RFC 3339
timestamp, and optional redacted error. Records are delivered through the
`RequestRecorder` trait (`MemoryRecorder` for tests/embedding; `NullRecorder`
available). Prompt content and keys are not fields of the record.

## 6. Conformance tests (`crates/pcara-ai/tests/conformance.rs`)

Eight tests use recorded fixture JSON under `fixtures/ai-v1/` served by a local
loopback mock HTTP server; no live keys and no external network calls:

1. OpenRouter privacy routing, secret redaction, header attribution absence,
   model/upstream/usage/cost capture, record shape and key/prompt non-leakage.
2. Public vs full-source routing (`data_collection`, `zdr`,
   `require_parameters`, structured output + tools, fallbacks off).
3. Default offline policy denial, full-source/sensitive/unclassified denial,
   local sensitive allowance, denial records, zero provider calls.
4. Token budget pre-call denial and cost budget overrun/denial behavior.
5. Structured output valid JSON accepted; invalid JSON and schema mismatch
   rejected and recorded as failures.
6. Gemini chat/embeddings and local chat/embeddings through policy, usage,
   record, header-key and redaction checks.
7. 429 retry then success; HTTP 500 failure recorded with redacted body/error.
8. Request record JSON shape and absence of content/error fields when allowed.

## 7. Limitations / follow-ups

- Streaming is not enabled in these adapters (`capabilities.streaming = false`);
  non-streaming Chat Completions/`generateContent` is used.
- OpenRouter's unverified embedding/credit/rate-limit items remain open (D-10);
  live provider verification is still required before using this layer with a
  real hosted key.
- This layer provides advisory explanations only; it cannot add graph facts,
  rewrite code, execute tools, mark findings validated, or block deterministic
  scans.
- P3-06 React UI parity/migration is complete; see `docs/P3-UI-PARITY-MATRIX.md`.
