//! HTTP adapters for OpenRouter, Google Gemini and local OpenAI-compatible runtimes.
//!
//! Secrets are kept in memory only, masked from `Debug`, never serialized into
//! request records, and redacted from transport error messages.

use std::fmt;
use std::time::Duration;

use serde_json::{json, Map, Value};

use crate::{
    redact_secrets, EmbeddingProvider, EmbeddingResponse, ModelCapabilities, ModelProvider,
    ModelRequest, ModelResponse, ProviderError, RoutingDirectives, TokenUsage,
};

const DEFAULT_OPENROUTER_URL: &str = "https://openrouter.ai/api/v1";
const DEFAULT_GEMINI_URL: &str = "https://generativelanguage.googleapis.com/v1beta";
const DEFAULT_LOCAL_URL: &str = "http://127.0.0.1:11434/v1";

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

fn apply_openai_options(body: &mut Map<String, Value>, request: &ModelRequest) {
    if let Some(max_tokens) = request.max_output_tokens {
        body.insert("max_tokens".to_string(), json!(max_tokens));
    }
    if let Some(temperature) = request.temperature {
        body.insert("temperature".to_string(), json!(temperature));
    }
    if let Some(schema) = &request.response_schema {
        body.insert(
            "response_format".to_string(),
            json!({
                "type": "json_schema",
                "json_schema": {
                    "name": "pcara_response",
                    "strict": true,
                    "schema": schema,
                }
            }),
        );
    }
    if let Some(tools) = &request.tools {
        body.insert("tools".to_string(), tools.clone());
    }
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
