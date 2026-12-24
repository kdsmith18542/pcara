//! Optional, offline-by-default AI provider layer for PCARA (Phase 3, P3-05).
//!
//! Nothing in this crate performs network I/O unless a caller explicitly
//! constructs a provider adapter and passes it to [`AiGateway`]. Deterministic
//! scans do not depend on this crate. Every call is classified by data class,
//! checked against the egress policy, redacted, budget-checked and recorded —
//! including denied and failed calls — without storing prompt content or keys.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

mod providers;
pub use providers::{
    AnthropicProvider, GeminiProvider, LocalOpenAiProvider, MiMoProvider, MuseProvider,
    OpenAiProvider, OpenCodeGoProvider, OpenRouterProvider,
};

pub const RECORD_SCHEMA_VERSION: &str = "1.0";
pub const DEFAULT_POLICY_ID: &str = "default";

#[derive(Debug, Error)]
pub enum ProviderError {
    #[error("provider is not configured: {0}")]
    NotConfigured(String),
    #[error("provider transport error: {0}")]
    Transport(String),
    #[error("provider returned HTTP status {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("provider returned an invalid response: {0}")]
    InvalidResponse(String),
    #[error("provider does not support this request: {0}")]
    Unsupported(String),
}

#[derive(Debug, Error)]
pub enum AiError {
    #[error("egress policy denied {data_class} for provider {provider}: {reason}")]
    PolicyDenied {
        provider: String,
        data_class: String,
        reason: String,
    },
    #[error("AI budget exceeded: {0}")]
    BudgetExceeded(String),
    #[error("AI provider error: {0}")]
    Provider(#[from] ProviderError),
    #[error("invalid AI request: {0}")]
    InvalidRequest(String),
    #[error("structured output rejected: {0}")]
    StructuredOutputInvalid(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DataClass {
    Public,
    Metadata,
    Excerpt,
    FullSource,
    Sensitive,
}

impl DataClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Metadata => "metadata",
            Self::Excerpt => "excerpt",
            Self::FullSource => "full-source",
            Self::Sensitive => "sensitive",
        }
    }

    /// Unclassified data is always treated as the most restrictive class.
    pub fn from_unclassified(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some("public") => Self::Public,
            Some("metadata") => Self::Metadata,
            Some("excerpt") => Self::Excerpt,
            Some("full-source") => Self::FullSource,
            _ => Self::Sensitive,
        }
    }
}

impl std::fmt::Display for DataClass {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingDirectives {
    pub data_collection: String,
    pub zdr: bool,
    pub fallbacks_allowed: bool,
    pub require_parameters: bool,
}

impl Default for RoutingDirectives {
    fn default() -> Self {
        Self {
            data_collection: "deny".to_string(),
            zdr: false,
            fallbacks_allowed: false,
            require_parameters: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PolicyDecision {
    pub policy_id: String,
    pub allowed: bool,
    pub reason: String,
    pub routing: RoutingDirectives,
}

/// Project egress policy (06 §11.1). The default has no configured providers
/// and therefore denies every request.
#[derive(Debug, Clone)]
pub struct EgressPolicy {
    policy_id: String,
    configured_providers: BTreeSet<String>,
    local_providers: BTreeSet<String>,
    full_source_opt_in: BTreeSet<String>,
    sensitive_authorizations: BTreeMap<String, String>,
    fallbacks_allowed: bool,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            policy_id: DEFAULT_POLICY_ID.to_string(),
            configured_providers: BTreeSet::new(),
            local_providers: BTreeSet::new(),
            full_source_opt_in: BTreeSet::new(),
            sensitive_authorizations: BTreeMap::new(),
            fallbacks_allowed: false,
        }
    }
}

impl EgressPolicy {
    pub fn new(policy_id: impl Into<String>) -> Self {
        Self {
            policy_id: policy_id.into(),
            ..Self::default()
        }
    }

    pub fn policy_id(&self) -> &str {
        &self.policy_id
    }

    pub fn configure_provider(mut self, provider: impl Into<String>) -> Self {
        self.configured_providers.insert(provider.into());
        self
    }

    pub fn configure_local_provider(mut self, provider: impl Into<String>) -> Self {
        let provider = provider.into();
        self.configured_providers.insert(provider.clone());
        self.local_providers.insert(provider);
        self
    }

    pub fn allow_full_source(mut self, provider: impl Into<String>) -> Self {
        self.full_source_opt_in.insert(provider.into());
        self
    }

    pub fn authorize_sensitive(
        mut self,
        provider: impl Into<String>,
        engagement_authorization: impl Into<String>,
    ) -> Self {
        let provider = provider.into();
        self.sensitive_authorizations
            .insert(provider.clone(), engagement_authorization.into());
        self.configured_providers.insert(provider);
        self
    }

    pub fn with_fallbacks_allowed(mut self, allowed: bool) -> Self {
        self.fallbacks_allowed = allowed;
        self
    }

    pub fn evaluate(
        &self,
        provider_id: &str,
        is_local: bool,
        data_class: DataClass,
    ) -> PolicyDecision {
        let local = is_local || self.local_providers.contains(provider_id);
        let base_routing = if local {
            RoutingDirectives {
                data_collection: "deny".to_string(),
                zdr: false,
                fallbacks_allowed: false,
                require_parameters: false,
            }
        } else {
            RoutingDirectives {
                data_collection: if data_class == DataClass::Public {
                    "allow".to_string()
                } else {
                    "deny".to_string()
                },
                zdr: data_class >= DataClass::FullSource,
                fallbacks_allowed: self.fallbacks_allowed,
                require_parameters: false,
            }
        };
        let deny = |reason: String, routing: RoutingDirectives| PolicyDecision {
            policy_id: self.policy_id.clone(),
            allowed: false,
            reason,
            routing,
        };
        if !self.configured_providers.contains(provider_id) {
            return deny(
                "provider is not configured in the project policy".to_string(),
                base_routing,
            );
        }
        if local {
            return PolicyDecision {
                policy_id: self.policy_id.clone(),
                allowed: true,
                reason: "local runtime receives all data classes".to_string(),
                routing: base_routing,
            };
        }
        match data_class {
            DataClass::Public => PolicyDecision {
                policy_id: self.policy_id.clone(),
                allowed: true,
                reason: "public data allowed for configured provider".to_string(),
                routing: base_routing,
            },
            DataClass::Metadata => PolicyDecision {
                policy_id: self.policy_id.clone(),
                allowed: true,
                reason: "metadata allowed with disclosure and data_collection=deny".to_string(),
                routing: base_routing,
            },
            DataClass::Excerpt => PolicyDecision {
                policy_id: self.policy_id.clone(),
                allowed: true,
                reason: "excerpts allowed with data_collection=deny".to_string(),
                routing: base_routing,
            },
            DataClass::FullSource => {
                if self.full_source_opt_in.contains(provider_id) {
                    PolicyDecision {
                        policy_id: self.policy_id.clone(),
                        allowed: true,
                        reason:
                            "full-source explicitly opted in with data_collection=deny and zdr=true"
                                .to_string(),
                        routing: base_routing,
                    }
                } else {
                    deny(
                        "full-source requires explicit project opt-in for this provider"
                            .to_string(),
                        base_routing,
                    )
                }
            }
            DataClass::Sensitive => {
                if self
                    .sensitive_authorizations
                    .get(provider_id)
                    .is_some_and(|authorization| !authorization.trim().is_empty())
                {
                    PolicyDecision {
                        policy_id: self.policy_id.clone(),
                        allowed: true,
                        reason: "sensitive data authorized by written per-engagement authorization"
                            .to_string(),
                        routing: base_routing,
                    }
                } else {
                    deny(
                        "sensitive data requires a written per-engagement authorization naming this provider".to_string(),
                        base_routing,
                    )
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone)]
pub struct ModelRequest {
    pub messages: Vec<ChatMessage>,
    pub model: String,
    pub max_output_tokens: Option<u32>,
    pub temperature: Option<f32>,
    pub response_schema: Option<Value>,
    pub tools: Option<Value>,
    pub data_class: Option<DataClass>,
    pub snapshot_id: Option<String>,
}

impl ModelRequest {
    pub fn new(model: impl Into<String>, messages: Vec<ChatMessage>) -> Self {
        Self {
            messages,
            model: model.into(),
            max_output_tokens: None,
            temperature: None,
            response_schema: None,
            tools: None,
            data_class: None,
            snapshot_id: None,
        }
    }

    pub fn with_data_class(mut self, data_class: DataClass) -> Self {
        self.data_class = Some(data_class);
        self
    }

    pub fn with_max_output_tokens(mut self, max_output_tokens: u32) -> Self {
        self.max_output_tokens = Some(max_output_tokens);
        self
    }

    pub fn with_temperature(mut self, temperature: f32) -> Self {
        self.temperature = Some(temperature);
        self
    }

    pub fn with_response_schema(mut self, schema: Value) -> Self {
        self.response_schema = Some(schema);
        self
    }

    pub fn with_tools(mut self, tools: Value) -> Self {
        self.tools = Some(tools);
        self
    }

    pub fn with_snapshot_id(mut self, snapshot_id: impl Into<String>) -> Self {
        self.snapshot_id = Some(snapshot_id.into());
        self
    }

    pub fn effective_data_class(&self) -> DataClass {
        self.data_class.unwrap_or(DataClass::Sensitive)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelCapabilities {
    pub streaming: bool,
    pub structured_output: bool,
    pub tool_calls: bool,
    pub max_context: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost: Option<f64>,
}

impl TokenUsage {
    pub fn total_tokens(&self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelResponse {
    pub content: String,
    pub model_used: String,
    pub upstream_provider: Option<String>,
    pub finish_reason: Option<String>,
    pub usage: TokenUsage,
    pub provider_metadata: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_output: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbeddingResponse {
    pub vectors: Vec<Vec<f32>>,
    pub model_used: String,
    pub upstream_provider: Option<String>,
    pub usage: TokenUsage,
    pub provider_metadata: Value,
}

pub trait ModelProvider: Send + Sync {
    fn id(&self) -> &str;
    fn is_local(&self) -> bool {
        false
    }
    fn capabilities(&self) -> ModelCapabilities;
    fn complete(
        &self,
        request: &ModelRequest,
        routing: &RoutingDirectives,
    ) -> Result<ModelResponse, ProviderError>;
}

pub trait EmbeddingProvider: Send + Sync {
    fn id(&self) -> &str;
    fn is_local(&self) -> bool {
        false
    }
    fn embed(
        &self,
        texts: &[String],
        model: &str,
        routing: &RoutingDirectives,
    ) -> Result<EmbeddingResponse, ProviderError>;
}

#[derive(Debug, Clone, Default)]
pub struct RunBudget {
    pub max_tokens: Option<u64>,
    pub max_cost: Option<f64>,
}

impl RunBudget {
    pub fn unlimited() -> Self {
        Self::default()
    }

    pub fn tokens(max_tokens: u64) -> Self {
        Self {
            max_tokens: Some(max_tokens),
            max_cost: None,
        }
    }

    pub fn cost(max_cost: f64) -> Self {
        Self {
            max_tokens: None,
            max_cost: Some(max_cost),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BudgetUsage {
    pub tokens: u64,
    pub cost: f64,
}

#[derive(Debug)]
pub struct BudgetTracker {
    max_tokens: Option<u64>,
    max_cost: Option<f64>,
    usage: Mutex<BudgetUsage>,
}

impl BudgetTracker {
    pub fn new(budget: RunBudget) -> Self {
        Self {
            max_tokens: budget.max_tokens,
            max_cost: budget.max_cost,
            usage: Mutex::new(BudgetUsage::default()),
        }
    }

    pub fn unlimited() -> Self {
        Self::new(RunBudget::unlimited())
    }

    pub fn used(&self) -> BudgetUsage {
        self.usage
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub fn check_before(&self, request: &ModelRequest) -> Result<(), String> {
        let usage = self
            .usage
            .lock()
            .map_err(|_| "budget lock poisoned".to_string())?;
        if let Some(max_tokens) = self.max_tokens {
            if usage.tokens >= max_tokens {
                return Err(format!(
                    "token budget exhausted ({}/{max_tokens})",
                    usage.tokens
                ));
            }
            if let Some(max_output) = request.max_output_tokens {
                if usage.tokens.saturating_add(u64::from(max_output)) > max_tokens {
                    return Err(format!(
                        "request max_output_tokens {max_output} exceeds remaining token budget {}",
                        max_tokens.saturating_sub(usage.tokens)
                    ));
                }
            }
        }
        if let Some(max_cost) = self.max_cost {
            if usage.cost >= max_cost {
                return Err(format!(
                    "cost budget exhausted ({:.6}/{max_cost:.6})",
                    usage.cost
                ));
            }
        }
        Ok(())
    }

    pub fn check_embedding(&self) -> Result<(), String> {
        let usage = self
            .usage
            .lock()
            .map_err(|_| "budget lock poisoned".to_string())?;
        if let Some(max_tokens) = self.max_tokens {
            if usage.tokens >= max_tokens {
                return Err(format!(
                    "token budget exhausted ({}/{max_tokens})",
                    usage.tokens
                ));
            }
        }
        if let Some(max_cost) = self.max_cost {
            if usage.cost >= max_cost {
                return Err(format!(
                    "cost budget exhausted ({:.6}/{max_cost:.6})",
                    usage.cost
                ));
            }
        }
        Ok(())
    }

    pub fn charge(&self, usage: &TokenUsage) -> Result<(), String> {
        let mut state = self
            .usage
            .lock()
            .map_err(|_| "budget lock poisoned".to_string())?;
        state.tokens = state.tokens.saturating_add(usage.total_tokens());
        state.cost += usage.cost.unwrap_or(0.0);
        if let Some(max_tokens) = self.max_tokens {
            if state.tokens > max_tokens {
                return Err(format!(
                    "token usage {} exceeds run cap {max_tokens}",
                    state.tokens
                ));
            }
        }
        if let Some(max_cost) = self.max_cost {
            if state.cost > max_cost {
                return Err(format!(
                    "cost usage {:.6} exceeds run cap {max_cost:.6}",
                    state.cost
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestRecordProvider {
    pub adapter: String,
    pub model_requested: String,
    pub model_used: Option<String>,
    pub upstream_provider: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestRecordPolicy {
    pub policy_id: String,
    pub decision: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestRecord {
    pub schema_version: String,
    pub request_id: String,
    pub correlation_id: String,
    pub snapshot_id: Option<String>,
    pub provider: RequestRecordProvider,
    pub data_class: DataClass,
    pub policy: RequestRecordPolicy,
    pub routing: RoutingDirectives,
    pub usage: TokenUsage,
    pub content_hash: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub trait RequestRecorder: Send + Sync {
    fn record(&self, record: RequestRecord);
}

#[derive(Debug, Default)]
pub struct MemoryRecorder {
    records: Mutex<Vec<RequestRecord>>,
}

impl MemoryRecorder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn records(&self) -> Vec<RequestRecord> {
        self.records
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl RequestRecorder for MemoryRecorder {
    fn record(&self, record: RequestRecord) {
        if let Ok(mut guard) = self.records.lock() {
            guard.push(record);
        }
    }
}

#[derive(Debug, Default)]
pub struct NullRecorder;

impl RequestRecorder for NullRecorder {
    fn record(&self, _record: RequestRecord) {}
}

fn redaction_patterns() -> &'static [(Regex, &'static str)] {
    static PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            (
                Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
                    .unwrap_or_else(|_| Regex::new("$^").expect("valid empty regex")),
                "[REDACTED PRIVATE KEY]",
            ),
            (
                Regex::new(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
                    .unwrap_or_else(|_| Regex::new("$^").expect("valid empty regex")),
                "$1[REDACTED]",
            ),
            (
                Regex::new(r#"(?i)((?:api[_-]?key|access[_-]?token|refresh[_-]?token|secret|password|token)\s*[:=]\s*["']?)[^\s"',;}]+"#)
                    .unwrap_or_else(|_| Regex::new("$^").expect("valid empty regex")),
                "$1[REDACTED]",
            ),
            (
                Regex::new(r"sk-[A-Za-z0-9_-]{8,}")
                    .unwrap_or_else(|_| Regex::new("$^").expect("valid empty regex")),
                "[REDACTED]",
            ),
            (
                Regex::new(r"oc_sk_[A-Za-z0-9_]{8,}")
                    .unwrap_or_else(|_| Regex::new("$^").expect("valid empty regex")),
                "[REDACTED]",
            ),
            (
                Regex::new(r"AIza[0-9A-Za-z_-]{20,}")
                    .unwrap_or_else(|_| Regex::new("$^").expect("valid empty regex")),
                "[REDACTED]",
            ),
            (
                Regex::new(r"(?i)(https?://)[^/@\s]+@")
                    .unwrap_or_else(|_| Regex::new("$^").expect("valid empty regex")),
                "$1[REDACTED]@",
            ),
        ]
    })
}

pub fn redact_secrets(text: &str) -> String {
    let mut result = text.to_string();
    for (pattern, replacement) in redaction_patterns() {
        result = pattern.replace_all(&result, *replacement).to_string();
    }
    result
}

fn redact_json_strings(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(redact_secrets(text)),
        Value::Array(items) => Value::Array(items.iter().map(redact_json_strings).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, value)| (key.clone(), redact_json_strings(value)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn redact_request(request: &ModelRequest) -> ModelRequest {
    ModelRequest {
        messages: request
            .messages
            .iter()
            .map(|message| ChatMessage {
                role: message.role.clone(),
                content: redact_secrets(&message.content),
            })
            .collect(),
        model: request.model.clone(),
        max_output_tokens: request.max_output_tokens,
        temperature: request.temperature,
        response_schema: request.response_schema.clone(),
        tools: request.tools.as_ref().map(redact_json_strings),
        data_class: request.data_class,
        snapshot_id: request.snapshot_id.clone(),
    }
}

fn request_content_hash(request: &ModelRequest) -> String {
    let payload = json!({
        "model": request.model,
        "messages": request.messages,
        "max_output_tokens": request.max_output_tokens,
        "temperature": request.temperature,
        "response_schema": request.response_schema,
        "tools": request.tools,
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

fn embedding_content_hash(texts: &[String], model: &str) -> String {
    let payload = json!({"model": model, "texts": texts});
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

fn generate_request_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(nanos.to_le_bytes());
    hasher.update(counter.to_le_bytes());
    let hex = hex::encode(hasher.finalize());
    format!(
        "{}-{}-4{}-a{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[13..16],
        &hex[17..20],
        &hex[20..32]
    )
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

fn validate_structured_output(schema: &Value, content: &str) -> Result<Value, AiError> {
    let parsed: Value = serde_json::from_str(content).map_err(|error| {
        AiError::StructuredOutputInvalid(format!("response is not valid JSON: {error}"))
    })?;
    let validator = jsonschema::validator_for(schema).map_err(|error| {
        AiError::StructuredOutputInvalid(format!("response schema is invalid: {error}"))
    })?;
    let errors: Vec<String> = validator
        .iter_errors(&parsed)
        .map(|error| error.to_string())
        .collect();
    if !errors.is_empty() {
        return Err(AiError::StructuredOutputInvalid(errors.join("; ")));
    }
    Ok(parsed)
}

/// Gateway enforcing egress policy, redaction, budgets, structured output and
/// per-call request records around provider adapters.
pub struct AiGateway {
    policy: EgressPolicy,
    recorder: Arc<dyn RequestRecorder>,
    budget: Arc<BudgetTracker>,
}

impl AiGateway {
    pub fn new(
        policy: EgressPolicy,
        recorder: Arc<dyn RequestRecorder>,
        budget: Arc<BudgetTracker>,
    ) -> Self {
        Self {
            policy,
            recorder,
            budget,
        }
    }

    pub fn default_offline() -> Self {
        Self::new(
            EgressPolicy::default(),
            Arc::new(MemoryRecorder::new()),
            Arc::new(BudgetTracker::unlimited()),
        )
    }

    pub fn policy(&self) -> &EgressPolicy {
        &self.policy
    }

    pub fn budget(&self) -> &BudgetTracker {
        &self.budget
    }

    #[allow(clippy::too_many_arguments)]
    fn record_call(
        &self,
        request_id: &str,
        correlation_id: &str,
        snapshot_id: Option<&str>,
        adapter: &str,
        model_requested: &str,
        model_used: Option<&str>,
        upstream_provider: Option<&str>,
        data_class: DataClass,
        decision: &str,
        reason: &str,
        routing: &RoutingDirectives,
        usage: &TokenUsage,
        content_hash: &str,
        error: Option<String>,
    ) {
        self.recorder.record(RequestRecord {
            schema_version: RECORD_SCHEMA_VERSION.to_string(),
            request_id: request_id.to_string(),
            correlation_id: correlation_id.to_string(),
            snapshot_id: snapshot_id.map(str::to_string),
            provider: RequestRecordProvider {
                adapter: adapter.to_string(),
                model_requested: model_requested.to_string(),
                model_used: model_used.map(str::to_string),
                upstream_provider: upstream_provider.map(str::to_string),
            },
            data_class,
            policy: RequestRecordPolicy {
                policy_id: self.policy.policy_id().to_string(),
                decision: decision.to_string(),
                reason: reason.to_string(),
            },
            routing: routing.clone(),
            usage: usage.clone(),
            content_hash: content_hash.to_string(),
            created_at: now_rfc3339(),
            error,
        });
    }

    pub fn complete(
        &self,
        provider: &dyn ModelProvider,
        request: &ModelRequest,
        correlation_id: &str,
    ) -> Result<ModelResponse, AiError> {
        if request.model.trim().is_empty() {
            return Err(AiError::InvalidRequest(
                "model must not be empty".to_string(),
            ));
        }
        let request_id = generate_request_id();
        let adapter = provider.id();
        let data_class = request.effective_data_class();
        let mut routing = self
            .policy
            .evaluate(adapter, provider.is_local(), data_class)
            .routing;
        routing.require_parameters = request.response_schema.is_some()
            || request.tools.as_ref().is_some_and(|tools| {
                tools
                    .as_array()
                    .map_or(!tools.is_null(), |items| !items.is_empty())
            });
        let redacted = redact_request(request);
        let content_hash = request_content_hash(&redacted);
        let empty_usage = TokenUsage::default();
        let decision = self
            .policy
            .evaluate(adapter, provider.is_local(), data_class);
        if !decision.allowed {
            let reason = redact_secrets(&decision.reason);
            self.record_call(
                &request_id,
                correlation_id,
                request.snapshot_id.as_deref(),
                adapter,
                &request.model,
                None,
                None,
                data_class,
                "denied",
                &reason,
                &routing,
                &empty_usage,
                &content_hash,
                Some(reason.clone()),
            );
            return Err(AiError::PolicyDenied {
                provider: adapter.to_string(),
                data_class: data_class.as_str().to_string(),
                reason,
            });
        }
        if let Err(reason) = self.budget.check_before(&redacted) {
            let reason = format!("budget: {reason}");
            self.record_call(
                &request_id,
                correlation_id,
                request.snapshot_id.as_deref(),
                adapter,
                &request.model,
                None,
                None,
                data_class,
                "denied",
                &reason,
                &routing,
                &empty_usage,
                &content_hash,
                Some(reason.clone()),
            );
            return Err(AiError::BudgetExceeded(reason));
        }
        let mut response = match provider.complete(&redacted, &routing) {
            Ok(response) => response,
            Err(error) => {
                let reason = redact_secrets(&error.to_string());
                self.record_call(
                    &request_id,
                    correlation_id,
                    request.snapshot_id.as_deref(),
                    adapter,
                    &request.model,
                    None,
                    None,
                    data_class,
                    "failed",
                    &reason,
                    &routing,
                    &empty_usage,
                    &content_hash,
                    Some(reason.clone()),
                );
                return Err(AiError::Provider(error));
            }
        };
        if let Some(schema) = &request.response_schema {
            match validate_structured_output(schema, &response.content) {
                Ok(structured) => response.structured_output = Some(structured),
                Err(error) => {
                    let reason = redact_secrets(&error.to_string());
                    self.record_call(
                        &request_id,
                        correlation_id,
                        request.snapshot_id.as_deref(),
                        adapter,
                        &request.model,
                        Some(&response.model_used),
                        response.upstream_provider.as_deref(),
                        data_class,
                        "failed",
                        &reason,
                        &routing,
                        &response.usage,
                        &content_hash,
                        Some(reason.clone()),
                    );
                    return Err(error);
                }
            }
        }
        if let Err(reason) = self.budget.charge(&response.usage) {
            let reason = format!("budget: {reason}");
            self.record_call(
                &request_id,
                correlation_id,
                request.snapshot_id.as_deref(),
                adapter,
                &request.model,
                Some(&response.model_used),
                response.upstream_provider.as_deref(),
                data_class,
                "failed",
                &reason,
                &routing,
                &response.usage,
                &content_hash,
                Some(reason.clone()),
            );
            return Err(AiError::BudgetExceeded(reason));
        }
        self.record_call(
            &request_id,
            correlation_id,
            request.snapshot_id.as_deref(),
            adapter,
            &request.model,
            Some(&response.model_used),
            response.upstream_provider.as_deref(),
            data_class,
            "allowed",
            &decision.reason,
            &routing,
            &response.usage,
            &content_hash,
            None,
        );
        Ok(response)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn embed(
        &self,
        provider: &dyn EmbeddingProvider,
        texts: &[String],
        model: &str,
        data_class: Option<DataClass>,
        snapshot_id: Option<&str>,
        correlation_id: &str,
    ) -> Result<EmbeddingResponse, AiError> {
        if texts.is_empty() {
            return Err(AiError::InvalidRequest(
                "embedding request requires at least one text".to_string(),
            ));
        }
        if model.trim().is_empty() {
            return Err(AiError::InvalidRequest(
                "model must not be empty".to_string(),
            ));
        }
        let request_id = generate_request_id();
        let adapter = provider.id();
        let data_class = data_class.unwrap_or(DataClass::Sensitive);
        let redacted_texts: Vec<String> = texts.iter().map(|text| redact_secrets(text)).collect();
        let content_hash = embedding_content_hash(&redacted_texts, model);
        let decision = self
            .policy
            .evaluate(adapter, provider.is_local(), data_class);
        let routing = decision.routing.clone();
        let empty_usage = TokenUsage::default();
        if !decision.allowed {
            let reason = redact_secrets(&decision.reason);
            self.record_call(
                &request_id,
                correlation_id,
                snapshot_id,
                adapter,
                model,
                None,
                None,
                data_class,
                "denied",
                &reason,
                &routing,
                &empty_usage,
                &content_hash,
                Some(reason.clone()),
            );
            return Err(AiError::PolicyDenied {
                provider: adapter.to_string(),
                data_class: data_class.as_str().to_string(),
                reason,
            });
        }
        if let Err(reason) = self.budget.check_embedding() {
            let reason = format!("budget: {reason}");
            self.record_call(
                &request_id,
                correlation_id,
                snapshot_id,
                adapter,
                model,
                None,
                None,
                data_class,
                "denied",
                &reason,
                &routing,
                &empty_usage,
                &content_hash,
                Some(reason.clone()),
            );
            return Err(AiError::BudgetExceeded(reason));
        }
        let response = match provider.embed(&redacted_texts, model, &routing) {
            Ok(response) => response,
            Err(error) => {
                let reason = redact_secrets(&error.to_string());
                self.record_call(
                    &request_id,
                    correlation_id,
                    snapshot_id,
                    adapter,
                    model,
                    None,
                    None,
                    data_class,
                    "failed",
                    &reason,
                    &routing,
                    &empty_usage,
                    &content_hash,
                    Some(reason.clone()),
                );
                return Err(AiError::Provider(error));
            }
        };
        if let Err(reason) = self.budget.charge(&response.usage) {
            let reason = format!("budget: {reason}");
            self.record_call(
                &request_id,
                correlation_id,
                snapshot_id,
                adapter,
                model,
                Some(&response.model_used),
                response.upstream_provider.as_deref(),
                data_class,
                "failed",
                &reason,
                &routing,
                &response.usage,
                &content_hash,
                Some(reason.clone()),
            );
            return Err(AiError::BudgetExceeded(reason));
        }
        self.record_call(
            &request_id,
            correlation_id,
            snapshot_id,
            adapter,
            model,
            Some(&response.model_used),
            response.upstream_provider.as_deref(),
            data_class,
            "allowed",
            &decision.reason,
            &routing,
            &response.usage,
            &content_hash,
            None,
        );
        Ok(response)
    }
}
