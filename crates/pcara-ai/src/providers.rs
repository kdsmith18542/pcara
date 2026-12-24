//! HTTP adapters for OpenRouter, OpenCode Go, OpenAI, Anthropic, Meta Muse,
//! Xiaomi MiMo, Google Gemini and local OpenAI-compatible runtimes.
//!
//! Secrets are kept in memory only, masked from `Debug`, never serialized into
//! request records, and redacted from transport error messages.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};

use crate::{
    redact_secrets, EmbeddingProvider, EmbeddingResponse, ModelCapabilities, ModelProvider,
    ModelRequest, ModelResponse, ProviderError, RoutingDirectives, TokenUsage,
};

const DEFAULT_OPENROUTER_URL: &str = "https://openrouter.ai/api/v1";
const DEFAULT_OPENCODE_GO_URL: &str = "https://opencode.ai/inference/go/openai/v1";
const DEFAULT_OPENAI_URL: &str = "https://api.openai.com/v1";
const DEFAULT_ANTHROPIC_URL: &str = "https://api.anthropic.com/v1";
const DEFAULT_MUSE_URL: &str = "https://api.meta.ai/v1";
const DEFAULT_MIMO_URL: &str = "https://api.xiaomimimo.com/v1";
const DEFAULT_GEMINI_URL: &str = "https://generativelanguage.googleapis.com/v1beta";
const DEFAULT_LOCAL_URL: &str = "http://127.0.0.1:11434/v1";
const ANTHROPIC_VERSION: &str = "2026-10-21";
const ANTHROPIC_DEFAULT_MAX_TOKENS: u32 = 4096;
const PCARA_USER_AGENT: &str = concat!("pcara-ai/", env!("CARGO_PKG_VERSION"));

struct SecretString(String);

impl SecretString {
    fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretString([REDACTED])")
    }
}

fn configured_secret(value: Option<String>) -> Option<SecretString> {
    let value = value?.trim().to_string();
    if value.is_empty()
        || value.starts_with("your_")
        || matches!(value.as_str(), "changeme" | "change-me" | "placeholder")
    {
        return None;
    }
    Some(SecretString::new(value))
}

fn build_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
        .build()
}

fn truncate(text: &str, max_chars: usize) -> String {
    let redacted = redact_secrets(text);
    if redacted.chars().count() <= max_chars {
        redacted
    } else {
        redacted.chars().take(max_chars).collect::<String>() + "...[truncated]"
    }
}

fn post_json(
    agent: &ureq::Agent,
    url: &str,
    headers: &[(&str, &str)],
    body: &Value,
    max_retries: u32,
    retry_delay_ms: u64,
) -> Result<Value, ProviderError> {
    let mut attempt = 0u32;
    loop {
        let mut request = agent.post(url).set("Content-Type", "application/json");
        for (name, value) in headers {
            request = request.set(name, value);
        }
        match request.send_json(body.clone()) {
            Ok(response) => {
                let text = response.into_string().map_err(|error| {
                    ProviderError::Transport(redact_secrets(&error.to_string()))
                })?;
                return serde_json::from_str::<Value>(&text).map_err(|error| {
                    ProviderError::InvalidResponse(format!("response is not JSON: {error}"))
                });
            }
            Err(ureq::Error::Status(status, response)) => {
                let text = response.into_string().unwrap_or_default();
                if (status == 429 || status >= 500) && attempt < max_retries {
                    let delay = retry_delay_ms.saturating_mul(1u64 << attempt.min(10));
                    attempt += 1;
                    if delay > 0 {
                        std::thread::sleep(Duration::from_millis(delay));
                    }
                    continue;
                }
                return Err(ProviderError::HttpStatus {
                    status,
                    body: truncate(&text, 512),
                });
            }
            Err(ureq::Error::Transport(error)) => {
                if attempt < max_retries {
                    let delay = retry_delay_ms.saturating_mul(1u64 << attempt.min(10));
                    attempt += 1;
                    if delay > 0 {
                        std::thread::sleep(Duration::from_millis(delay));
                    }
                    continue;
                }
                return Err(ProviderError::Transport(redact_secrets(&error.to_string())));
            }
        }
    }
}

fn openai_messages(request: &ModelRequest) -> Vec<Value> {
    request
        .messages
        .iter()
        .map(|message| json!({"role": message.role, "content": message.content}))
        .collect()
}

#[derive(Clone, Copy)]
enum StructuredMode {
    JsonSchema,
    JsonObject,
}

fn apply_openai_chat_options(
    body: &mut Map<String, Value>,
    request: &ModelRequest,
    token_field: &str,
    include_temperature: bool,
    structured: StructuredMode,
    strict: bool,
) {
    if let Some(max_tokens) = request.max_output_tokens {
        body.insert(token_field.to_string(), json!(max_tokens));
    }
    if include_temperature {
        if let Some(temperature) = request.temperature {
            body.insert("temperature".to_string(), json!(temperature));
        }
    }
    if let Some(schema) = &request.response_schema {
        match structured {
            StructuredMode::JsonSchema => {
                let mut json_schema = Map::new();
                json_schema.insert("name".to_string(), json!("pcara_response"));
                if strict {
                    json_schema.insert("strict".to_string(), json!(true));
                }
                json_schema.insert("schema".to_string(), schema.clone());
                body.insert(
                    "response_format".to_string(),
                    json!({
                        "type": "json_schema",
                        "json_schema": Value::Object(json_schema),
                    }),
                );
            }
            StructuredMode::JsonObject => {
                body.insert(
                    "response_format".to_string(),
                    json!({"type": "json_object"}),
                );
            }
        }
    }
    if let Some(tools) = &request.tools {
        body.insert("tools".to_string(), tools.clone());
    }
}

fn apply_openai_options(body: &mut Map<String, Value>, request: &ModelRequest) {
    apply_openai_chat_options(
        body,
        request,
        "max_tokens",
        true,
        StructuredMode::JsonSchema,
        true,
    );
}

fn openai_reasoning_model(model: &str) -> bool {
    let model = model.trim().to_ascii_lowercase();
    ["o1", "o3", "o4", "gpt-5", "gpt-6"].iter().any(|prefix| {
        model == *prefix
            || model
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('-') || rest.starts_with('.'))
    })
}

fn generate_session_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    format!("ses_{:x}{:x}{:x}", std::process::id(), nanos, counter)
}

fn parse_anthropic_message(
    body: &Value,
    requested_model: &str,
) -> Result<ModelResponse, ProviderError> {
    let content = body
        .get("content")
        .and_then(Value::as_array)
        .map(|blocks| {
            blocks
                .iter()
                .filter(|block| block.get("type").and_then(Value::as_str) == Some("text"))
                .filter_map(|block| block.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("")
        })
        .filter(|text| !text.is_empty())
        .ok_or_else(|| ProviderError::InvalidResponse("missing text content block".to_string()))?;
    let usage = body.get("usage");
    let cache_creation = usage
        .and_then(|value| value.get("cache_creation_input_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cache_read = usage
        .and_then(|value| value.get("cache_read_input_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let input_tokens = usage
        .and_then(|value| value.get("input_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .saturating_add(cache_creation)
        .saturating_add(cache_read);
    let output_tokens = usage
        .and_then(|value| value.get("output_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let model_used = body
        .get("model")
        .and_then(Value::as_str)
        .filter(|model| !model.trim().is_empty())
        .unwrap_or(requested_model)
        .to_string();
    Ok(ModelResponse {
        content,
        model_used,
        upstream_provider: Some("anthropic".to_string()),
        finish_reason: body
            .get("stop_reason")
            .and_then(Value::as_str)
            .map(str::to_string),
        usage: TokenUsage {
            input_tokens,
            output_tokens,
            cost: None,
        },
        provider_metadata: json!({
            "id": body.get("id"),
            "type": body.get("type"),
            "stop_sequence": body.get("stop_sequence"),
            "usage": usage,
        }),
        structured_output: None,
    })
}

fn parse_openai_chat(
    body: &Value,
    requested_model: &str,
    upstream_provider: Option<String>,
) -> Result<ModelResponse, ProviderError> {
    let choice = body
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|choices| choices.first())
        .ok_or_else(|| ProviderError::InvalidResponse("missing choices[0]".to_string()))?;
    let content = choice
        .get("message")
        .and_then(|message| message.get("content"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            ProviderError::InvalidResponse("missing choices[0].message.content".to_string())
        })?;
    let usage = body.get("usage");
    let input_tokens = usage
        .and_then(|value| value.get("prompt_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let output_tokens = usage
        .and_then(|value| value.get("completion_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cost = usage.and_then(|value| value.get("cost")).and_then(|value| {
        value
            .as_f64()
            .or_else(|| value.as_str().and_then(|text| text.parse::<f64>().ok()))
    });
    let model_used = body
        .get("model")
        .and_then(Value::as_str)
        .filter(|model| !model.trim().is_empty())
        .unwrap_or(requested_model)
        .to_string();
    let metadata = json!({
        "id": body.get("id"),
        "model": body.get("model"),
        "provider": body.get("provider"),
        "system_fingerprint": body.get("system_fingerprint"),
        "usage_opencode": usage.and_then(|value| value.get("opencode")),
    });
    Ok(ModelResponse {
        content: content.to_string(),
        model_used,
        upstream_provider,
        finish_reason: choice
            .get("finish_reason")
            .and_then(Value::as_str)
            .map(str::to_string),
        usage: TokenUsage {
            input_tokens,
            output_tokens,
            cost,
        },
        provider_metadata: metadata,
        structured_output: None,
    })
}

/// OpenRouter Chat Completions adapter (hosted, privacy-routed per request).
pub struct OpenRouterProvider {
    api_key: SecretString,
    base_url: String,
    agent: ureq::Agent,
    max_retries: u32,
    retry_delay_ms: u64,
}

impl fmt::Debug for OpenRouterProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenRouterProvider")
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key)
            .finish()
    }
}

impl OpenRouterProvider {
    pub fn id(&self) -> &'static str {
        "openrouter"
    }

    pub fn is_local(&self) -> bool {
        false
    }

    pub fn from_env() -> Option<Self> {
        configured_secret(std::env::var("OPENROUTER_API_KEY").ok())
            .map(|secret| Self::new(secret.expose()))
    }

    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            api_key: SecretString::new(api_key),
            base_url: DEFAULT_OPENROUTER_URL.to_string(),
            agent: build_agent(),
            max_retries: 2,
            retry_delay_ms: 200,
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    pub fn with_retries(mut self, max_retries: u32, retry_delay_ms: u64) -> Self {
        self.max_retries = max_retries;
        self.retry_delay_ms = retry_delay_ms;
        self
    }
}

impl ModelProvider for OpenRouterProvider {
    fn id(&self) -> &str {
        "openrouter"
    }

    fn capabilities(&self) -> ModelCapabilities {
        ModelCapabilities {
            streaming: false,
            structured_output: true,
            tool_calls: true,
            max_context: 128_000,
        }
    }

    fn complete(
        &self,
        request: &ModelRequest,
        routing: &RoutingDirectives,
    ) -> Result<ModelResponse, ProviderError> {
        let mut body = Map::new();
        body.insert("model".to_string(), json!(request.model));
        body.insert("messages".to_string(), json!(openai_messages(request)));
        body.insert("stream".to_string(), json!(false));
        body.insert(
            "provider".to_string(),
            json!({
                "data_collection": routing.data_collection,
                "zdr": routing.zdr,
                "allow_fallbacks": routing.fallbacks_allowed,
                "require_parameters": routing.require_parameters,
            }),
        );
        apply_openai_options(&mut body, request);
        let url = format!("{}/chat/completions", self.base_url);
        let authorization = format!("Bearer {}", self.api_key.expose());
        let response = post_json(
            &self.agent,
            &url,
            &[("Authorization", authorization.as_str())],
            &Value::Object(body),
            self.max_retries,
            self.retry_delay_ms,
        )?;
        let upstream = response
            .get("provider")
            .and_then(Value::as_str)
            .map(str::to_string);
        parse_openai_chat(&response, &request.model, upstream)
    }
}

/// OpenCode Go Chat Completions adapter (`opencodego`).
///
/// Go is a gateway: every text model works through `/chat/completions`, and
/// usage includes `usage.cost` (zero within plan limits) and `usage.opencode`
/// billing metadata. Requests identify the client with a non-generic
/// `User-Agent` and a stable per-provider `x-opencode-session` header.
pub struct OpenCodeGoProvider {
    api_key: SecretString,
    base_url: String,
    session_id: String,
    agent: ureq::Agent,
    max_retries: u32,
    retry_delay_ms: u64,
}

impl fmt::Debug for OpenCodeGoProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenCodeGoProvider")
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key)
            .finish()
    }
}

impl OpenCodeGoProvider {
    pub fn id(&self) -> &'static str {
        "opencodego"
    }

    pub fn is_local(&self) -> bool {
        false
    }

    pub fn from_env() -> Option<Self> {
        configured_secret(std::env::var("OPENCODE_API_KEY").ok())
            .map(|secret| Self::new(secret.expose()))
    }

    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            api_key: SecretString::new(api_key),
            base_url: DEFAULT_OPENCODE_GO_URL.to_string(),
            session_id: generate_session_id(),
            agent: build_agent(),
            max_retries: 2,
            retry_delay_ms: 200,
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    pub fn with_retries(mut self, max_retries: u32, retry_delay_ms: u64) -> Self {
        self.max_retries = max_retries;
        self.retry_delay_ms = retry_delay_ms;
        self
    }
}

impl ModelProvider for OpenCodeGoProvider {
    fn id(&self) -> &str {
        "opencodego"
    }

    fn capabilities(&self) -> ModelCapabilities {
        ModelCapabilities {
            streaming: false,
            structured_output: true,
            tool_calls: true,
            max_context: 1_000_000,
        }
    }

    fn complete(
        &self,
        request: &ModelRequest,
        _routing: &RoutingDirectives,
    ) -> Result<ModelResponse, ProviderError> {
        let mut body = Map::new();
        body.insert("model".to_string(), json!(request.model));
        body.insert("messages".to_string(), json!(openai_messages(request)));
        body.insert("stream".to_string(), json!(false));
        apply_openai_chat_options(
            &mut body,
            request,
            "max_tokens",
            true,
            StructuredMode::JsonSchema,
            true,
        );
        let url = format!("{}/chat/completions", self.base_url);
        let authorization = format!("Bearer {}", self.api_key.expose());
        let response = post_json(
            &self.agent,
            &url,
            &[
                ("Authorization", authorization.as_str()),
                ("User-Agent", PCARA_USER_AGENT),
                ("x-opencode-session", self.session_id.as_str()),
            ],
            &Value::Object(body),
            self.max_retries,
            self.retry_delay_ms,
        )?;
        parse_openai_chat(&response, &request.model, None)
    }
}

/// OpenAI Chat Completions adapter (`openai`).
///
/// Uses `max_completion_tokens` (accepted by current models; `max_tokens` is
/// rejected by reasoning models) and JSON-schema structured output. Reasoning
/// model families (`o1`/`o3`/`o4`, `gpt-5*`, `gpt-6*`) reject sampling fields,
/// so `temperature` is omitted for them.
pub struct OpenAiProvider {
    api_key: SecretString,
    base_url: String,
    agent: ureq::Agent,
    max_retries: u32,
    retry_delay_ms: u64,
}

impl fmt::Debug for OpenAiProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenAiProvider")
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key)
            .finish()
    }
}

impl OpenAiProvider {
    pub fn id(&self) -> &'static str {
        "openai"
    }

    pub fn is_local(&self) -> bool {
        false
    }

    pub fn from_env() -> Option<Self> {
        configured_secret(std::env::var("OPENAI_API_KEY").ok())
            .map(|secret| Self::new(secret.expose()))
    }

    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            api_key: SecretString::new(api_key),
            base_url: DEFAULT_OPENAI_URL.to_string(),
            agent: build_agent(),
            max_retries: 2,
            retry_delay_ms: 200,
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    pub fn with_retries(mut self, max_retries: u32, retry_delay_ms: u64) -> Self {
        self.max_retries = max_retries;
        self.retry_delay_ms = retry_delay_ms;
        self
    }
}

impl ModelProvider for OpenAiProvider {
    fn id(&self) -> &str {
        "openai"
    }

    fn capabilities(&self) -> ModelCapabilities {
        ModelCapabilities {
            streaming: false,
            structured_output: true,
            tool_calls: true,
            max_context: 128_000,
        }
    }

    fn complete(
        &self,
        request: &ModelRequest,
        _routing: &RoutingDirectives,
    ) -> Result<ModelResponse, ProviderError> {
        let mut body = Map::new();
        body.insert("model".to_string(), json!(request.model));
        body.insert("messages".to_string(), json!(openai_messages(request)));
        body.insert("stream".to_string(), json!(false));
        let include_temperature = !openai_reasoning_model(&request.model);
        apply_openai_chat_options(
            &mut body,
            request,
            "max_completion_tokens",
            include_temperature,
            StructuredMode::JsonSchema,
            true,
        );
        let url = format!("{}/chat/completions", self.base_url);
        let authorization = format!("Bearer {}", self.api_key.expose());
        let response = post_json(
            &self.agent,
            &url,
            &[("Authorization", authorization.as_str())],
            &Value::Object(body),
            self.max_retries,
            self.retry_delay_ms,
        )?;
        parse_openai_chat(&response, &request.model, Some("openai".to_string()))
    }
}

/// Anthropic Messages adapter (`anthropic`).
///
/// Sends `x-api-key` and `anthropic-version`, lifts system messages to the
/// top-level `system` field, always sends `max_tokens` (default 4096 when the
/// request has no limit), maps `response_schema` to
/// `output_config.format = {"type": "json_schema", "schema": ...}`, and counts
/// cache-creation/cache-read input tokens in usage. Tool-call mapping is not
/// implemented and is reported as `Unsupported`.
pub struct AnthropicProvider {
    api_key: SecretString,
    base_url: String,
    agent: ureq::Agent,
    max_retries: u32,
    retry_delay_ms: u64,
}

impl fmt::Debug for AnthropicProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AnthropicProvider")
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key)
            .finish()
    }
}

impl AnthropicProvider {
    pub fn id(&self) -> &'static str {
        "anthropic"
    }

    pub fn is_local(&self) -> bool {
        false
    }

    pub fn from_env() -> Option<Self> {
        configured_secret(std::env::var("ANTHROPIC_API_KEY").ok())
            .map(|secret| Self::new(secret.expose()))
    }

    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            api_key: SecretString::new(api_key),
            base_url: DEFAULT_ANTHROPIC_URL.to_string(),
            agent: build_agent(),
            max_retries: 2,
            retry_delay_ms: 200,
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    pub fn with_retries(mut self, max_retries: u32, retry_delay_ms: u64) -> Self {
        self.max_retries = max_retries;
        self.retry_delay_ms = retry_delay_ms;
        self
    }
}

impl ModelProvider for AnthropicProvider {
    fn id(&self) -> &str {
        "anthropic"
    }

    fn capabilities(&self) -> ModelCapabilities {
        ModelCapabilities {
            streaming: false,
            structured_output: true,
            tool_calls: false,
            max_context: 200_000,
        }
    }

    fn complete(
        &self,
        request: &ModelRequest,
        _routing: &RoutingDirectives,
    ) -> Result<ModelResponse, ProviderError> {
        if request.tools.is_some() {
            return Err(ProviderError::Unsupported(
                "Anthropic tool-call mapping is not implemented in this adapter".to_string(),
            ));
        }
        let mut system_parts = Vec::new();
        let mut messages = Vec::new();
        for message in &request.messages {
            if message.role == "system" {
                system_parts.push(message.content.as_str());
            } else {
                messages.push(json!({"role": message.role, "content": message.content}));
            }
        }
        let mut body = Map::new();
        body.insert("model".to_string(), json!(request.model));
        body.insert(
            "max_tokens".to_string(),
            json!(request
                .max_output_tokens
                .unwrap_or(ANTHROPIC_DEFAULT_MAX_TOKENS)),
        );
        if !system_parts.is_empty() {
            body.insert("system".to_string(), json!(system_parts.join("\n\n")));
        }
        body.insert("messages".to_string(), Value::Array(messages));
        if let Some(temperature) = request.temperature {
            body.insert("temperature".to_string(), json!(temperature));
        }
        if let Some(schema) = &request.response_schema {
            body.insert(
                "output_config".to_string(),
                json!({"format": {"type": "json_schema", "schema": schema}}),
            );
        }
        let url = format!("{}/messages", self.base_url);
        let response = post_json(
            &self.agent,
            &url,
            &[
                ("x-api-key", self.api_key.expose()),
                ("anthropic-version", ANTHROPIC_VERSION),
            ],
            &Value::Object(body),
            self.max_retries,
            self.retry_delay_ms,
        )?;
        parse_anthropic_message(&response, &request.model)
    }
}

/// Meta Muse Model API Chat Completions adapter (`muse`).
///
/// Uses `max_completion_tokens`, `response_format` JSON schema without strict
/// validation (Meta still constrains decoding to the schema), and `MODEL_API_KEY`.
pub struct MuseProvider {
    api_key: SecretString,
    base_url: String,
    agent: ureq::Agent,
    max_retries: u32,
    retry_delay_ms: u64,
}

impl fmt::Debug for MuseProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MuseProvider")
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key)
            .finish()
    }
}

impl MuseProvider {
    pub fn id(&self) -> &'static str {
        "muse"
    }

    pub fn is_local(&self) -> bool {
        false
    }

    pub fn from_env() -> Option<Self> {
        configured_secret(std::env::var("MODEL_API_KEY").ok())
            .map(|secret| Self::new(secret.expose()))
    }

    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            api_key: SecretString::new(api_key),
            base_url: DEFAULT_MUSE_URL.to_string(),
            agent: build_agent(),
            max_retries: 2,
            retry_delay_ms: 200,
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    pub fn with_retries(mut self, max_retries: u32, retry_delay_ms: u64) -> Self {
        self.max_retries = max_retries;
        self.retry_delay_ms = retry_delay_ms;
        self
    }
}

impl ModelProvider for MuseProvider {
    fn id(&self) -> &str {
        "muse"
    }

    fn capabilities(&self) -> ModelCapabilities {
        ModelCapabilities {
            streaming: false,
            structured_output: true,
            tool_calls: true,
            max_context: 128_000,
        }
    }

    fn complete(
        &self,
        request: &ModelRequest,
        _routing: &RoutingDirectives,
    ) -> Result<ModelResponse, ProviderError> {
        let mut body = Map::new();
        body.insert("model".to_string(), json!(request.model));
        body.insert("messages".to_string(), json!(openai_messages(request)));
        body.insert("stream".to_string(), json!(false));
        apply_openai_chat_options(
            &mut body,
            request,
            "max_completion_tokens",
            true,
            StructuredMode::JsonSchema,
            false,
        );
        let url = format!("{}/chat/completions", self.base_url);
        let authorization = format!("Bearer {}", self.api_key.expose());
        let response = post_json(
            &self.agent,
            &url,
            &[("Authorization", authorization.as_str())],
            &Value::Object(body),
            self.max_retries,
            self.retry_delay_ms,
        )?;
        parse_openai_chat(&response, &request.model, Some("meta".to_string()))
    }
}

/// Xiaomi MiMo OpenAI-compatible Chat Completions adapter (`mimo`).
///
/// Uses `max_completion_tokens` and Bearer authentication. MiMo documents JSON
/// object mode only (`response_format: {"type": "json_object"}`), not JSON
/// schema, so a requested schema is not sent; the `pcara-ai` gateway still
/// validates the response against the schema and rejects mismatches.
pub struct MiMoProvider {
    api_key: SecretString,
    base_url: String,
    agent: ureq::Agent,
    max_retries: u32,
    retry_delay_ms: u64,
}

impl fmt::Debug for MiMoProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MiMoProvider")
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key)
            .finish()
    }
}

impl MiMoProvider {
    pub fn id(&self) -> &'static str {
        "mimo"
    }

    pub fn is_local(&self) -> bool {
        false
    }

    pub fn from_env() -> Option<Self> {
        configured_secret(std::env::var("MIMO_API_KEY").ok())
            .map(|secret| Self::new(secret.expose()))
    }

    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            api_key: SecretString::new(api_key),
            base_url: DEFAULT_MIMO_URL.to_string(),
            agent: build_agent(),
            max_retries: 2,
            retry_delay_ms: 200,
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    pub fn with_retries(mut self, max_retries: u32, retry_delay_ms: u64) -> Self {
        self.max_retries = max_retries;
        self.retry_delay_ms = retry_delay_ms;
        self
    }
}

impl ModelProvider for MiMoProvider {
    fn id(&self) -> &str {
        "mimo"
    }

    fn capabilities(&self) -> ModelCapabilities {
        ModelCapabilities {
            streaming: false,
            structured_output: false,
            tool_calls: true,
            max_context: 131_072,
        }
    }

    fn complete(
        &self,
        request: &ModelRequest,
        _routing: &RoutingDirectives,
    ) -> Result<ModelResponse, ProviderError> {
        let mut body = Map::new();
        body.insert("model".to_string(), json!(request.model));
        body.insert("messages".to_string(), json!(openai_messages(request)));
        body.insert("stream".to_string(), json!(false));
        apply_openai_chat_options(
            &mut body,
            request,
            "max_completion_tokens",
            true,
            StructuredMode::JsonObject,
            false,
        );
        let url = format!("{}/chat/completions", self.base_url);
        let authorization = format!("Bearer {}", self.api_key.expose());
        let response = post_json(
            &self.agent,
            &url,
            &[("Authorization", authorization.as_str())],
            &Value::Object(body),
            self.max_retries,
            self.retry_delay_ms,
        )?;
        parse_openai_chat(&response, &request.model, Some("xiaomi".to_string()))
    }
}

/// Google Gemini `generateContent` / `batchEmbedContents` adapter.
pub struct GeminiProvider {
    api_key: SecretString,
    base_url: String,
    agent: ureq::Agent,
    max_retries: u32,
    retry_delay_ms: u64,
}

impl fmt::Debug for GeminiProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GeminiProvider")
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key)
            .finish()
    }
}

impl GeminiProvider {
    pub fn id(&self) -> &'static str {
        "gemini"
    }

    pub fn is_local(&self) -> bool {
        false
    }

    pub fn from_env() -> Option<Self> {
        configured_secret(std::env::var("GEMINI_API_KEY").ok())
            .map(|secret| Self::new(secret.expose()))
    }

    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            api_key: SecretString::new(api_key),
            base_url: DEFAULT_GEMINI_URL.to_string(),
            agent: build_agent(),
            max_retries: 2,
            retry_delay_ms: 200,
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    pub fn with_retries(mut self, max_retries: u32, retry_delay_ms: u64) -> Self {
        self.max_retries = max_retries;
        self.retry_delay_ms = retry_delay_ms;
        self
    }
}

impl ModelProvider for GeminiProvider {
    fn id(&self) -> &str {
        "gemini"
    }

    fn capabilities(&self) -> ModelCapabilities {
        ModelCapabilities {
            streaming: false,
            structured_output: true,
            tool_calls: false,
            max_context: 1_000_000,
        }
    }

    fn complete(
        &self,
        request: &ModelRequest,
        _routing: &RoutingDirectives,
    ) -> Result<ModelResponse, ProviderError> {
        if request.tools.is_some() {
            return Err(ProviderError::Unsupported(
                "Gemini tool-call mapping is not implemented in this adapter".to_string(),
            ));
        }
        let mut system_parts = Vec::new();
        let mut contents = Vec::new();
        for message in &request.messages {
            if message.role == "system" {
                system_parts.push(json!({"text": message.content}));
                continue;
            }
            let role = if message.role == "assistant" {
                "model"
            } else {
                "user"
            };
            contents.push(json!({
                "role": role,
                "parts": [{"text": message.content}],
            }));
        }
        let mut generation_config = Map::new();
        if let Some(max_tokens) = request.max_output_tokens {
            generation_config.insert("maxOutputTokens".to_string(), json!(max_tokens));
        }
        if let Some(temperature) = request.temperature {
            generation_config.insert("temperature".to_string(), json!(temperature));
        }
        if let Some(schema) = &request.response_schema {
            generation_config.insert("responseMimeType".to_string(), json!("application/json"));
            generation_config.insert("responseJsonSchema".to_string(), schema.clone());
        }
        let mut body = Map::new();
        body.insert("contents".to_string(), Value::Array(contents));
        if !system_parts.is_empty() {
            body.insert(
                "systemInstruction".to_string(),
                json!({"parts": system_parts}),
            );
        }
        if !generation_config.is_empty() {
            body.insert(
                "generationConfig".to_string(),
                Value::Object(generation_config),
            );
        }
        let model = request.model.trim_start_matches("models/");
        let url = format!("{}/models/{model}:generateContent", self.base_url);
        let response = post_json(
            &self.agent,
            &url,
            &[("x-goog-api-key", self.api_key.expose())],
            &Value::Object(body),
            self.max_retries,
            self.retry_delay_ms,
        )?;
        let candidate = response
            .get("candidates")
            .and_then(Value::as_array)
            .and_then(|candidates| candidates.first())
            .ok_or_else(|| ProviderError::InvalidResponse("missing candidates[0]".to_string()))?;
        let content = candidate
            .get("content")
            .and_then(|content| content.get("parts"))
            .and_then(Value::as_array)
            .map(|parts| {
                parts
                    .iter()
                    .filter_map(|part| part.get("text").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("")
            })
            .filter(|text| !text.is_empty())
            .ok_or_else(|| ProviderError::InvalidResponse("missing candidate text".to_string()))?;
        let usage = response.get("usageMetadata");
        let input_tokens = usage
            .and_then(|value| value.get("promptTokenCount"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let output_tokens = usage
            .and_then(|value| value.get("candidatesTokenCount"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let model_used = response
            .get("modelVersion")
            .and_then(Value::as_str)
            .filter(|model| !model.trim().is_empty())
            .unwrap_or(model)
            .to_string();
        Ok(ModelResponse {
            content,
            model_used,
            upstream_provider: Some("google".to_string()),
            finish_reason: candidate
                .get("finishReason")
                .and_then(Value::as_str)
                .map(str::to_string),
            usage: TokenUsage {
                input_tokens,
                output_tokens,
                cost: None,
            },
            provider_metadata: json!({
                "modelVersion": response.get("modelVersion"),
                "responseId": response.get("responseId"),
            }),
            structured_output: None,
        })
    }
}

impl EmbeddingProvider for GeminiProvider {
    fn id(&self) -> &str {
        "gemini"
    }

    fn embed(
        &self,
        texts: &[String],
        model: &str,
        _routing: &RoutingDirectives,
    ) -> Result<EmbeddingResponse, ProviderError> {
        let model = model.trim_start_matches("models/");
        let requests: Vec<Value> = texts
            .iter()
            .map(|text| {
                json!({
                    "model": format!("models/{model}"),
                    "content": {"parts": [{"text": text}]},
                })
            })
            .collect();
        let url = format!("{}/models/{model}:batchEmbedContents", self.base_url);
        let response = post_json(
            &self.agent,
            &url,
            &[("x-goog-api-key", self.api_key.expose())],
            &json!({"requests": requests}),
            self.max_retries,
            self.retry_delay_ms,
        )?;
        let embeddings = response
            .get("embeddings")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                ProviderError::InvalidResponse("missing embeddings array".to_string())
            })?;
        let mut vectors = Vec::new();
        for embedding in embeddings {
            let values = embedding
                .get("values")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    ProviderError::InvalidResponse("missing embedding values".to_string())
                })?;
            let mut vector = Vec::with_capacity(values.len());
            for value in values {
                let number = value.as_f64().ok_or_else(|| {
                    ProviderError::InvalidResponse("embedding value is not numeric".to_string())
                })?;
                vector.push(number as f32);
            }
            vectors.push(vector);
        }
        if vectors.len() != texts.len() {
            return Err(ProviderError::InvalidResponse(format!(
                "expected {} embeddings, received {}",
                texts.len(),
                vectors.len()
            )));
        }
        Ok(EmbeddingResponse {
            vectors,
            model_used: model.to_string(),
            upstream_provider: Some("google".to_string()),
            usage: TokenUsage::default(),
            provider_metadata: json!({"modelVersion": response.get("modelVersion")}),
        })
    }
}

/// Local OpenAI-compatible runtime adapter (Ollama, llama.cpp server, vLLM).
pub struct LocalOpenAiProvider {
    base_url: String,
    api_key: Option<SecretString>,
    agent: ureq::Agent,
    max_retries: u32,
    retry_delay_ms: u64,
}

impl fmt::Debug for LocalOpenAiProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LocalOpenAiProvider")
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key)
            .finish()
    }
}

impl LocalOpenAiProvider {
    pub fn id(&self) -> &'static str {
        "local-openai"
    }

    pub fn is_local(&self) -> bool {
        true
    }

    /// Local runtimes are opt-in: no provider is returned unless
    /// `PCARA_LOCAL_AI_URL` is explicitly set.
    pub fn from_env() -> Option<Self> {
        std::env::var("PCARA_LOCAL_AI_URL")
            .ok()
            .filter(|url| !url.trim().is_empty())
            .map(Self::new)
    }

    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            api_key: None,
            agent: build_agent(),
            max_retries: 2,
            retry_delay_ms: 200,
        }
    }

    pub fn default_local() -> Self {
        Self::new(DEFAULT_LOCAL_URL)
    }

    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(SecretString::new(api_key));
        self
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    pub fn with_retries(mut self, max_retries: u32, retry_delay_ms: u64) -> Self {
        self.max_retries = max_retries;
        self.retry_delay_ms = retry_delay_ms;
        self
    }

    fn headers(&self) -> Vec<(&str, String)> {
        let mut headers = Vec::new();
        if let Some(api_key) = &self.api_key {
            headers.push(("Authorization", format!("Bearer {}", api_key.expose())));
        }
        headers
    }
}

impl ModelProvider for LocalOpenAiProvider {
    fn id(&self) -> &str {
        "local-openai"
    }

    fn is_local(&self) -> bool {
        true
    }

    fn capabilities(&self) -> ModelCapabilities {
        ModelCapabilities {
            streaming: false,
            structured_output: true,
            tool_calls: true,
            max_context: 32_768,
        }
    }

    fn complete(
        &self,
        request: &ModelRequest,
        _routing: &RoutingDirectives,
    ) -> Result<ModelResponse, ProviderError> {
        let mut body = Map::new();
        body.insert("model".to_string(), json!(request.model));
        body.insert("messages".to_string(), json!(openai_messages(request)));
        body.insert("stream".to_string(), json!(false));
        apply_openai_options(&mut body, request);
        let url = format!("{}/chat/completions", self.base_url);
        let header_values = self.headers();
        let headers: Vec<(&str, &str)> = header_values
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        let response = post_json(
            &self.agent,
            &url,
            &headers,
            &Value::Object(body),
            self.max_retries,
            self.retry_delay_ms,
        )?;
        parse_openai_chat(&response, &request.model, Some("local".to_string()))
    }
}

impl EmbeddingProvider for LocalOpenAiProvider {
    fn id(&self) -> &str {
        "local-openai"
    }

    fn is_local(&self) -> bool {
        true
    }

    fn embed(
        &self,
        texts: &[String],
        model: &str,
        _routing: &RoutingDirectives,
    ) -> Result<EmbeddingResponse, ProviderError> {
        let url = format!("{}/embeddings", self.base_url);
        let header_values = self.headers();
        let headers: Vec<(&str, &str)> = header_values
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        let response = post_json(
            &self.agent,
            &url,
            &headers,
            &json!({"model": model, "input": texts}),
            self.max_retries,
            self.retry_delay_ms,
        )?;
        let data = response
            .get("data")
            .and_then(Value::as_array)
            .ok_or_else(|| ProviderError::InvalidResponse("missing data array".to_string()))?;
        let mut vectors = Vec::new();
        for item in data {
            let values = item
                .get("embedding")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    ProviderError::InvalidResponse("missing embedding array".to_string())
                })?;
            let mut vector = Vec::with_capacity(values.len());
            for value in values {
                let number = value.as_f64().ok_or_else(|| {
                    ProviderError::InvalidResponse("embedding value is not numeric".to_string())
                })?;
                vector.push(number as f32);
            }
            vectors.push(vector);
        }
        if vectors.len() != texts.len() {
            return Err(ProviderError::InvalidResponse(format!(
                "expected {} embeddings, received {}",
                texts.len(),
                vectors.len()
            )));
        }
        let input_tokens = response
            .get("usage")
            .and_then(|usage| usage.get("prompt_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        Ok(EmbeddingResponse {
            vectors,
            model_used: response
                .get("model")
                .and_then(Value::as_str)
                .filter(|model| !model.trim().is_empty())
                .unwrap_or(model)
                .to_string(),
            upstream_provider: Some("local".to_string()),
            usage: TokenUsage {
                input_tokens,
                output_tokens: 0,
                cost: None,
            },
            provider_metadata: json!({"model": response.get("model")}),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::openai_reasoning_model;

    #[test]
    fn openai_reasoning_model_families_omit_sampling_parameters() {
        for model in [
            "o1",
            "o1-mini",
            "o3",
            "o3-pro",
            "o4-mini",
            "gpt-5",
            "gpt-5.4-mini",
            "gpt-6-luna",
            "gpt-6.1-sol",
        ] {
            assert!(openai_reasoning_model(model), "{model}");
        }
        for model in [
            "gpt-4.1",
            "gpt-4o-mini",
            "gpt-4o",
            "gpt-3.5-turbo",
            "openai/gpt-5.4",
        ] {
            assert!(!openai_reasoning_model(model), "{model}");
        }
    }
}
