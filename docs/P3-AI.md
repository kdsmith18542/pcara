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
- Constructors return `None` when not explicitly configured:
  `OpenCodeGoProvider::from_env()` (`OPENCODE_API_KEY`),
  `OpenRouterProvider::from_env()` (`OPENROUTER_API_KEY`),
  `OpenAiProvider::from_env()` (`OPENAI_API_KEY`),
  `AnthropicProvider::from_env()` (`ANTHROPIC_API_KEY`),
  `MuseProvider::from_env()` (`MODEL_API_KEY`),
  `MiMoProvider::from_env()` (`MIMO_API_KEY`),
  `GeminiProvider::from_env()` (`GEMINI_API_KEY`) and
  `LocalOpenAiProvider::from_env()` (`PCARA_LOCAL_AI_URL`).
  `EgressPolicy::default()` has no configured providers and denies every
  request. The `pcara` CLI also loads optional saved provider keys from
  `%APPDATA%\pcara\credentials.json` / `~/.config/pcara/credentials.json` (or
  `PCARA_CONFIG_DIR`) before dispatch; existing environment variables take
  precedence, and `pcara ui` Settings can save or clear these keys without
  displaying them.
- `pcara ai status --json` reports environment configuration state, the
  default AI-review provider (`opencodego`) and its default model
  (`deepseek-v4.1-flash`), without contacting any provider or printing any key.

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
  keys, OpenCode `oc_sk_*` keys, Google `AIza*` keys and URL userinfo. Only a
  SHA-256 content hash is recorded; prompt content is never stored in request
  records.
- **Routing is only enforceable where the provider exposes routing controls.**
  OpenRouter receives the `data_collection`, `zdr`, `allow_fallbacks` and
  `require_parameters` directives per request. The OpenCode Go, OpenAI,
  Anthropic, Meta Muse, Xiaomi MiMo and Gemini adapters record the same
  directives in request records, but their APIs have no per-request
  zero-retention flag; the operator must choose a zero-retention model and
  account configuration. On OpenCode Go the default `deepseek-v4.1-flash` was
  listed with 0-day retention on 2026-12-24 under DeepSeek's ZDR agreement,
  which is renewed monthly and was valid through 2026-12-31 at that time;
  other Go models can retain data for 30 days or more. Recheck the current ZDR
  terms before a live run. Full-source still requires
  `allow_full_source(provider)` for every hosted adapter.

## 3. Adapters

Every hosted adapter holds keys in a masked wrapper (`SecretString`), masks
them from `Debug`, never serializes them, redacts transport/HTTP error bodies,
retries 429/5xx with bounded exponential backoff, and parses the actual model
and token usage.

- **`OpenCodeGoProvider`** (`opencodego`, the starting AI-review provider):
  `POST {base}/chat/completions` at
  `https://opencode.ai/inference/go/openai/v1` with
  `Authorization: Bearer <OPENCODE_API_KEY>`, a non-generic
  `User-Agent: pcara-ai/<version>` and a stable per-provider
  `x-opencode-session: ses_...` header. Sends `max_tokens`, temperature,
  JSON-schema `response_format` and tools; parses `prompt_tokens`,
  `completion_tokens`, `cost` (zero within Go plan limits) and keeps
  `usage.opencode` billing metadata (`billing_source`, `list_cost`,
  `allowance`, `tokens`) in `provider_metadata.usage_opencode`. Go is a
  gateway with no per-request retention flag; model retention differs by model.
- **`OpenAiProvider`**: `POST {base}/chat/completions` with
  `Authorization: Bearer <OPENAI_API_KEY>`; sends `max_completion_tokens` for
  every model and `response_format` JSON schema with `strict: true`; passes
  tools through. `temperature` is omitted for reasoning families
  (`o1`/`o3`/`o4`, `gpt-5*`, `gpt-6*`) because they reject sampling fields.
- **`AnthropicProvider`**: `POST {base}/messages` with
  `x-api-key: <ANTHROPIC_API_KEY>` and `anthropic-version: 2026-10-21`; lifts
  system messages to the top-level `system` string, always sends `max_tokens`
  (4096 when the request has no limit), maps `response_schema` to
  `output_config.format = {"type": "json_schema", "schema": ...}`, and adds
  cache-creation/cache-read input tokens to `input_tokens`. Tool calls return
  `Unsupported` rather than guessing an Anthropic tool mapping.
- **`MuseProvider`**: Meta Model API `POST {base}/chat/completions` at
  `https://api.meta.ai/v1` with `Authorization: Bearer <MODEL_API_KEY>`;
  `max_completion_tokens`; `response_format` JSON schema without the `strict`
  flag (Meta still constrains decoding); temperature and tools pass through.
- **`MiMoProvider`**: Xiaomi MiMo `POST {base}/chat/completions` at
  `https://api.xiaomimimo.com/v1` with `Authorization: Bearer <MIMO_API_KEY>`;
  `max_completion_tokens`; temperature and tools pass through. MiMo documents
  JSON-object mode only, so `response_schema` becomes
  `response_format: {"type": "json_object"}`; the gateway still validates the
  reply against the requested schema and records mismatches as failures, and
  `capabilities().structured_output` is `false`.
- **`OpenRouterProvider`**: `POST {base}/chat/completions` with
  `Authorization: Bearer <key>`; per-request `provider.data_collection`,
  `provider.zdr`, `provider.allow_fallbacks`, `provider.require_parameters`;
  `response_format` JSON schema when structured output is requested; optional
  tools; no `HTTP-Referer`/`X-Title` identifying the user/project; parses
  actual `model`, `provider`, usage (`prompt_tokens`, `completion_tokens`,
  `cost`).
- **`GeminiProvider`**: `POST {base}/models/{model}:generateContent` with
  `x-goog-api-key` header (never query-string key); system instructions,
  generation config, structured output hint, usage metadata and actual model;
  `batchEmbedContents` embedding adapter. Tool-call mapping is explicitly
  reported as `Unsupported` rather than guessed.
- **`LocalOpenAiProvider`** (`is_local = true`): OpenAI-compatible
  `/chat/completions` and `/embeddings` for local runtimes (Ollama,
  llama.cpp server, vLLM); allows all data classes because traffic stays local.
- **OpenRouter embeddings are intentionally not implemented** because the
  endpoint/existence remains an unverified OpenRouter item (`02` §8.2, D-10).
- **Default AI-review provider/model.** `pcara cryptosec ai-review` (ADR-0028,
  Accepted 2026-12-24) defaults to `--provider opencodego` and, for that
  provider only, `--model deepseek-v4.1-flash` (DeepSeek V4.1 Flash 1214;
  listed by OpenCode Go with structured output and 0-day retention on
  2026-12-24 under DeepSeek's ZDR agreement, renewed monthly and valid through
  2026-12-31 at that time). Every other provider requires `--model`. Hosted
  egress still needs `--allow-source-egress <provider>` and `--max-tokens` or
  `--max-cost`. Pricing is deferred until longer testing.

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

Thirteen conformance tests use recorded fixture JSON under `fixtures/ai-v1/`
served by a local loopback mock HTTP server; no live keys and no external
network calls. One unit test covers the OpenAI reasoning-model classifier.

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
9. OpenCode Go session header stability, User-Agent, `oc_sk_*` redaction,
   usage/cost and `usage.opencode` billing metadata retention.
10. OpenAI `max_completion_tokens`, reasoning-model temperature omission,
    strict JSON-schema structured output and usage capture.
11. Anthropic `x-api-key`/`anthropic-version`, top-level system, required
    `max_tokens`, `output_config` schema, cache-inclusive input usage and
    refusal of unsupported tool mapping without an HTTP call.
12. Meta Muse `max_completion_tokens`, JSON-schema `response_format` without
    strict validation, usage and key non-leakage.
13. Xiaomi MiMo `max_completion_tokens`, JSON-object mode, gateway schema
    validation, and honest `structured_output = false` capability.

## 7. Limitations / follow-ups

- Streaming is not enabled in these adapters (`capabilities.streaming = false`);
  non-streaming Chat Completions/Messages/`generateContent` is used.
- Only OpenRouter accepts per-request privacy routing directives. For the other
  hosted providers, `zdr` is recorded but cannot be enforced by a request
  header; the operator must choose a zero-retention model/account.
- OpenAI reasoning models omit `temperature`; Anthropic tool-call mapping is not
  implemented; MiMo supports JSON-object mode only, with schema validation
  enforced by the gateway.
- Live provider verification and the measured live AI-review benchmark
  (ADR-0028 §7) have not been run; pricing (ADR-0010) is deferred until longer
  testing and a measured benchmark. The `opencodego`/`deepseek-v4.1-flash`
  default is a starting choice, not a measured quality claim.
- This layer provides advisory explanations only; it cannot add graph facts,
  rewrite code, execute tools, mark findings validated, or block deterministic
  scans.
- P3-06 React UI parity/migration is complete; see `docs/P3-UI-PARITY-MATRIX.md`.
