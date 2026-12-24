use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use pcara_ai::{
    AiError, AiGateway, AnthropicProvider, BudgetTracker, ChatMessage, DataClass, EgressPolicy,
    GeminiProvider, LocalOpenAiProvider, MemoryRecorder, MiMoProvider, ModelCapabilities,
    ModelProvider, ModelRequest, ModelResponse, MuseProvider, OpenAiProvider, OpenCodeGoProvider,
    OpenRouterProvider, ProviderError, RequestRecord, RoutingDirectives, RunBudget, TokenUsage,
};
use serde_json::{json, Value};

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/ai-v1")
        .join(name)
}

fn fixture(name: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(fixture_path(name)).expect("fixture readable"))
        .expect("fixture JSON")
}

struct MockResponse {
    status: u16,
    body: Value,
}

impl MockResponse {
    fn ok(body: Value) -> Self {
        Self { status: 200, body }
    }
}

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Value,
}

struct MockServer {
    base_url: String,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    handle: Option<JoinHandle<()>>,
}

impl MockServer {
    fn start(responses: Vec<MockResponse>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let address = listener.local_addr().expect("local addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let handle = thread::spawn(move || {
            for response in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let clone = stream.try_clone().expect("clone stream");
                let mut reader = BufReader::new(clone);
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let mut headers = BTreeMap::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((name, value)) = trimmed.split_once(':') {
                        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
                    }
                }
                let length = headers
                    .get("content-length")
                    .and_then(|value| value.parse::<usize>().ok())
                    .unwrap_or(0);
                let mut body_bytes = vec![0u8; length];
                if length > 0 {
                    reader.read_exact(&mut body_bytes).expect("read body");
                }
                let body = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
                if let Ok(mut guard) = recorded.lock() {
                    guard.push(RecordedRequest {
                        method,
                        path,
                        headers,
                        body,
                    });
                }
                let body_text = serde_json::to_string(&response.body).expect("response JSON");
                let reason = if response.status == 200 {
                    "OK"
                } else if response.status == 429 {
                    "Too Many Requests"
                } else {
                    "Error"
                };
                let head = format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    response.status,
                    reason,
                    body_text.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body_text.as_bytes());
                let _ = stream.flush();
            }
        });
        Self {
            base_url: format!("http://{address}"),
            requests,
            handle: Some(handle),
        }
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.requests
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    fn join(mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct NeverCalledProvider {
    id: &'static str,
    local: bool,
    calls: AtomicUsize,
}

impl NeverCalledProvider {
    fn new(id: &'static str, local: bool) -> Self {
        Self {
            id,
            local,
            calls: AtomicUsize::new(0),
        }
    }
}

impl ModelProvider for NeverCalledProvider {
    fn id(&self) -> &str {
        self.id
    }

    fn is_local(&self) -> bool {
        self.local
    }

    fn capabilities(&self) -> ModelCapabilities {
        ModelCapabilities {
            streaming: false,
            structured_output: true,
            tool_calls: false,
            max_context: 4096,
        }
    }

    fn complete(
        &self,
        _request: &ModelRequest,
        _routing: &RoutingDirectives,
    ) -> Result<ModelResponse, ProviderError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(ProviderError::Transport("must not be called".to_string()))
    }
}

fn user_message(content: &str) -> Vec<ChatMessage> {
    vec![ChatMessage {
        role: "user".to_string(),
        content: content.to_string(),
    }]
}

fn classification_schema() -> Value {
    json!({
        "type": "object",
        "properties": {"summary": {"type": "string"}, "confidence": {"enum": ["high", "medium", "low"]}},
        "required": ["summary", "confidence"],
        "additionalProperties": false
    })
}

fn no_secret(record_json: &str, secret: &str) {
    assert!(!record_json.contains(secret), "secret leaked into record");
    assert!(!record_json.contains("sk-live-"), "API key leaked");
}

#[test]
fn openrouter_routes_privacy_redacts_and_records_usage_and_cost() {
    let server = MockServer::start(vec![MockResponse::ok(fixture(
        "openrouter-chat.recorded.json",
    ))]);
    let provider = OpenRouterProvider::new("sk-live-supersecret-key-1234567890")
        .with_base_url(format!("{}/v1", server.base_url))
        .with_retries(0, 0);
    let recorder = Arc::new(MemoryRecorder::new());
    let gateway = AiGateway::new(
        EgressPolicy::default().configure_provider("openrouter"),
        recorder.clone(),
        Arc::new(BudgetTracker::unlimited()),
    );
    let snapshot = format!("pcara:sha256:{}", "a".repeat(64));
    let request = ModelRequest::new(
        "vendor/model-a",
        user_message(
            "Explain sym. Secret sk-secret-abcdef123456 and Authorization: Bearer supersecrettoken123",
        ),
    )
    .with_data_class(DataClass::Excerpt)
    .with_max_output_tokens(64)
    .with_temperature(0.2)
    .with_snapshot_id(snapshot.clone());

    let response = gateway
        .complete(&provider, &request, "corr-openrouter-1")
        .expect("OpenRouter response");
    assert_eq!(response.content, "Grounded explanation.");
    assert_eq!(response.model_used, "vendor/model-a-2026-12");
    assert_eq!(
        response.upstream_provider.as_deref(),
        Some("UpstreamProvider")
    );
    assert_eq!(response.finish_reason.as_deref(), Some("stop"));
    assert_eq!(response.usage.input_tokens, 12);
    assert_eq!(response.usage.output_tokens, 8);
    assert_eq!(response.usage.cost, Some(0.0042));

    let requests = server.requests();
    server.join();
    assert_eq!(requests.len(), 1);
    let sent = &requests[0];
    assert_eq!(sent.method, "POST");
    assert_eq!(sent.path, "/v1/chat/completions");
    assert_eq!(
        sent.headers.get("authorization").map(String::as_str),
        Some("Bearer sk-live-supersecret-key-1234567890")
    );
    assert!(!sent.headers.contains_key("http-referer"));
    assert!(!sent.headers.contains_key("x-title"));
    assert_eq!(sent.body["model"], "vendor/model-a");
    assert_eq!(sent.body["max_tokens"], 64);
    assert_eq!(sent.body["stream"], false);
    assert_eq!(sent.body["provider"]["data_collection"], "deny");
    assert_eq!(sent.body["provider"]["zdr"], false);
    assert_eq!(sent.body["provider"]["allow_fallbacks"], false);
    assert_eq!(sent.body["provider"]["require_parameters"], false);
    let outbound = sent.body.to_string();
    assert!(!outbound.contains("sk-secret-abcdef123456"));
    assert!(!outbound.contains("supersecrettoken123"));
    assert!(outbound.contains("[REDACTED]"));
    assert!(!sent.body.to_string().contains("sk-live-"));

    let records = recorder.records();
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record.schema_version, "1.0");
    assert_eq!(record.correlation_id, "corr-openrouter-1");
    assert_eq!(record.snapshot_id.as_deref(), Some(snapshot.as_str()));
    assert_eq!(record.provider.adapter, "openrouter");
    assert_eq!(record.provider.model_requested, "vendor/model-a");
    assert_eq!(
        record.provider.model_used.as_deref(),
        Some("vendor/model-a-2026-12")
    );
    assert_eq!(
        record.provider.upstream_provider.as_deref(),
        Some("UpstreamProvider")
    );
    assert_eq!(record.data_class, DataClass::Excerpt);
    assert_eq!(record.policy.policy_id, "default");
    assert_eq!(record.policy.decision, "allowed");
    assert_eq!(record.routing.data_collection, "deny");
    assert!(!record.routing.zdr);
    assert_eq!(record.usage, response.usage);
    assert!(record.content_hash.starts_with("sha256:"));
    assert!(!record.created_at.is_empty());
    let record_json = serde_json::to_string(record).expect("record JSON");
    no_secret(&record_json, "sk-live-supersecret-key-1234567890");
    assert!(!record_json.contains("Explain sym"));
    assert!(!record_json.contains("Grounded explanation"));
    let debug = format!("{provider:?}");
    assert!(!debug.contains("sk-live-supersecret-key-1234567890"));
    assert!(debug.contains("[REDACTED]"));
}

#[test]
fn openrouter_public_full_source_tools_and_structured_routing_policy() {
    let public_server = MockServer::start(vec![MockResponse::ok(fixture(
        "openrouter-chat.recorded.json",
    ))]);
    let provider = OpenRouterProvider::new("sk-live-public-test-1234567890")
        .with_base_url(format!("{}/v1", public_server.base_url))
        .with_retries(0, 0);
    let recorder = Arc::new(MemoryRecorder::new());
    let gateway = AiGateway::new(
        EgressPolicy::default().configure_provider("openrouter"),
        recorder.clone(),
        Arc::new(BudgetTracker::unlimited()),
    );
    gateway
        .complete(
            &provider,
            &ModelRequest::new("vendor/model-a", user_message("public docs"))
                .with_data_class(DataClass::Public),
            "corr-public",
        )
        .expect("public request");
    let public_requests = public_server.requests();
    public_server.join();
    assert_eq!(
        public_requests[0].body["provider"]["data_collection"],
        "allow"
    );
    assert_eq!(public_requests[0].body["provider"]["zdr"], false);
    assert_eq!(
        public_requests[0].body["provider"]["require_parameters"],
        false
    );

    let full_server = MockServer::start(vec![MockResponse::ok(fixture(
        "openrouter-structured.recorded.json",
    ))]);
    let provider = OpenRouterProvider::new("sk-live-full-test-1234567890")
        .with_base_url(format!("{}/v1", full_server.base_url))
        .with_retries(0, 0);
    let recorder = Arc::new(MemoryRecorder::new());
    let gateway = AiGateway::new(
        EgressPolicy::default()
            .configure_provider("openrouter")
            .allow_full_source("openrouter")
            .with_fallbacks_allowed(false),
        recorder.clone(),
        Arc::new(BudgetTracker::unlimited()),
    );
    let schema = json!({
        "type": "object",
        "properties": {"summary": {"type": "string"}, "confidence": {"enum": ["high", "medium", "low"]}},
        "required": ["summary", "confidence"],
        "additionalProperties": false
    });
    let response = gateway
        .complete(
            &provider,
            &ModelRequest::new("vendor/model-a", user_message("whole file"))
                .with_data_class(DataClass::FullSource)
                .with_response_schema(schema)
                .with_tools(json!([{"type": "function", "function": {"name": "lookup"}}])),
            "corr-full",
        )
        .expect("authorized full-source request");
    assert_eq!(
        response.structured_output,
        Some(json!({"summary": "Evidence-bound explanation.", "confidence": "medium"}))
    );
    let full_requests = full_server.requests();
    full_server.join();
    assert_eq!(full_requests[0].body["provider"]["data_collection"], "deny");
    assert_eq!(full_requests[0].body["provider"]["zdr"], true);
    assert_eq!(
        full_requests[0].body["provider"]["require_parameters"],
        true
    );
    assert_eq!(full_requests[0].body["provider"]["allow_fallbacks"], false);
    assert_eq!(
        full_requests[0].body["response_format"]["type"],
        "json_schema"
    );
    assert_eq!(
        full_requests[0].body["tools"][0]["function"]["name"],
        "lookup"
    );
    let records = recorder.records();
    assert_eq!(records[0].routing.data_collection, "deny");
    assert!(records[0].routing.zdr);
    assert!(records[0].routing.require_parameters);
}

#[test]
fn default_offline_policy_denies_and_records_without_calling_provider() {
    let provider = NeverCalledProvider::new("openrouter", false);
    let recorder = Arc::new(MemoryRecorder::new());
    let gateway = AiGateway::new(
        EgressPolicy::default(),
        recorder.clone(),
        Arc::new(BudgetTracker::unlimited()),
    );
    let error = gateway
        .complete(
            &provider,
            &ModelRequest::new("vendor/model-a", user_message("public"))
                .with_data_class(DataClass::Public),
            "corr-offline",
        )
        .expect_err("no provider configured must deny");
    assert!(matches!(error, AiError::PolicyDenied { .. }), "{error}");
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    let records = recorder.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].policy.decision, "denied");
    assert!(records[0].policy.reason.contains("not configured"));
    assert!(records[0].error.is_some());
    assert_eq!(records[0].usage.total_tokens(), 0);

    let recorder = Arc::new(MemoryRecorder::new());
    let gateway = AiGateway::new(
        EgressPolicy::default().configure_provider("openrouter"),
        recorder.clone(),
        Arc::new(BudgetTracker::unlimited()),
    );
    for (data_class, label) in [
        (DataClass::FullSource, "full-source"),
        (DataClass::Sensitive, "sensitive"),
    ] {
        let error = gateway
            .complete(
                &provider,
                &ModelRequest::new("vendor/model-a", user_message("secret source"))
                    .with_data_class(data_class),
                label,
            )
            .expect_err("unconfigured class must be denied");
        assert!(matches!(error, AiError::PolicyDenied { .. }), "{error}");
    }
    let unclassified = gateway
        .complete(
            &provider,
            &ModelRequest::new("vendor/model-a", user_message("unclassified")),
            "corr-unclassified",
        )
        .expect_err("unclassified is sensitive and denied");
    assert!(matches!(unclassified, AiError::PolicyDenied { .. }));
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    let records = recorder.records();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].data_class, DataClass::FullSource);
    assert_eq!(records[1].data_class, DataClass::Sensitive);
    assert_eq!(records[2].data_class, DataClass::Sensitive);
    assert!(records
        .iter()
        .all(|record| record.policy.decision == "denied"));

    let local = NeverCalledProvider::new("local-openai", true);
    let recorder = Arc::new(MemoryRecorder::new());
    let gateway = AiGateway::new(
        EgressPolicy::default().configure_local_provider("local-openai"),
        recorder.clone(),
        Arc::new(BudgetTracker::unlimited()),
    );
    let local_result = gateway.complete(
        &local,
        &ModelRequest::new("llama", user_message("audit evidence"))
            .with_data_class(DataClass::Sensitive),
        "corr-local-policy",
    );
    assert!(matches!(local_result, Err(AiError::Provider(_))));
    assert_eq!(local.calls.load(Ordering::SeqCst), 1);
    assert_eq!(recorder.records()[0].policy.decision, "failed");
}

#[test]
fn budget_caps_block_tokens_before_call_and_cost_after_usage() {
    let token_server = MockServer::start(vec![MockResponse::ok(fixture(
        "openrouter-chat.recorded.json",
    ))]);
    let provider = OpenRouterProvider::new("sk-live-budget-test-123456")
        .with_base_url(format!("{}/v1", token_server.base_url))
        .with_retries(0, 0);
    let recorder = Arc::new(MemoryRecorder::new());
    let budget = Arc::new(BudgetTracker::new(RunBudget::tokens(100)));
    let gateway = AiGateway::new(
        EgressPolicy::default().configure_provider("openrouter"),
        recorder.clone(),
        budget.clone(),
    );
    gateway
        .complete(
            &provider,
            &ModelRequest::new("vendor/model-a", user_message("first"))
                .with_data_class(DataClass::Metadata)
                .with_max_output_tokens(50),
            "corr-token-1",
        )
        .expect("first call within budget");
    assert_eq!(budget.used().tokens, 20);
    let error = gateway
        .complete(
            &provider,
            &ModelRequest::new("vendor/model-a", user_message("second"))
                .with_data_class(DataClass::Metadata)
                .with_max_output_tokens(90),
            "corr-token-2",
        )
        .expect_err("request exceeding remaining tokens must be denied");
    assert!(matches!(error, AiError::BudgetExceeded(_)), "{error}");
    let token_requests = token_server.requests();
    token_server.join();
    assert_eq!(
        token_requests.len(),
        1,
        "budget-denied call must not reach provider"
    );
    let records = recorder.records();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].policy.decision, "allowed");
    assert_eq!(records[1].policy.decision, "denied");
    assert!(records[1].policy.reason.starts_with("budget:"));
    assert_eq!(records[1].usage.total_tokens(), 0);

    let cost_server = MockServer::start(vec![
        MockResponse::ok(fixture("openrouter-costly.recorded.json")),
        MockResponse::ok(fixture("openrouter-costly.recorded.json")),
    ]);
    let provider = OpenRouterProvider::new("sk-live-budget-cost-123456")
        .with_base_url(format!("{}/v1", cost_server.base_url))
        .with_retries(0, 0);
    let recorder = Arc::new(MemoryRecorder::new());
    let budget = Arc::new(BudgetTracker::new(RunBudget::cost(0.01)));
    let gateway = AiGateway::new(
        EgressPolicy::default().configure_provider("openrouter"),
        recorder.clone(),
        budget.clone(),
    );
    gateway
        .complete(
            &provider,
            &ModelRequest::new("vendor/model-a", user_message("cost one"))
                .with_data_class(DataClass::Excerpt)
                .with_max_output_tokens(10),
            "corr-cost-1",
        )
        .expect("first cost within budget");
    let error = gateway
        .complete(
            &provider,
            &ModelRequest::new("vendor/model-a", user_message("cost two"))
                .with_data_class(DataClass::Excerpt)
                .with_max_output_tokens(10),
            "corr-cost-2",
        )
        .expect_err("response pushing cost over cap must be rejected");
    assert!(matches!(error, AiError::BudgetExceeded(_)), "{error}");
    let error = gateway
        .complete(
            &provider,
            &ModelRequest::new("vendor/model-a", user_message("cost three"))
                .with_data_class(DataClass::Excerpt)
                .with_max_output_tokens(10),
            "corr-cost-3",
        )
        .expect_err("exhausted cost budget must block before provider call");
    assert!(matches!(error, AiError::BudgetExceeded(_)), "{error}");
    let cost_requests = cost_server.requests();
    cost_server.join();
    assert_eq!(cost_requests.len(), 2);
    assert!((budget.used().cost - 0.012).abs() < 1e-9);
    let records = recorder.records();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].policy.decision, "allowed");
    assert_eq!(records[1].policy.decision, "failed");
    assert!(records[1].policy.reason.starts_with("budget:"));
    assert_eq!(records[1].usage.cost, Some(0.006));
    assert_eq!(records[2].policy.decision, "denied");
    assert!(records[2].policy.reason.contains("exhausted"));
}

#[test]
fn structured_output_is_validated_and_invalid_output_is_an_error() {
    let server = MockServer::start(vec![
        MockResponse::ok(fixture("openrouter-structured.recorded.json")),
        MockResponse::ok(fixture("openrouter-bad-json.recorded.json")),
        MockResponse::ok(fixture("openrouter-bad-schema.recorded.json")),
    ]);
    let provider = OpenRouterProvider::new("sk-live-structured-123456")
        .with_base_url(format!("{}/v1", server.base_url))
        .with_retries(0, 0);
    let recorder = Arc::new(MemoryRecorder::new());
    let gateway = AiGateway::new(
        EgressPolicy::default().configure_provider("openrouter"),
        recorder.clone(),
        Arc::new(BudgetTracker::unlimited()),
    );
    let schema = json!({
        "type": "object",
        "properties": {"summary": {"type": "string"}, "confidence": {"enum": ["high", "medium", "low"]}},
        "required": ["summary", "confidence"],
        "additionalProperties": false
    });
    let valid_request = ModelRequest::new("vendor/model-a", user_message("structured"))
        .with_data_class(DataClass::Metadata)
        .with_response_schema(schema.clone());
    let response = gateway
        .complete(&provider, &valid_request, "corr-structured-ok")
        .expect("valid structured output");
    assert_eq!(
        response.structured_output,
        Some(json!({"summary": "Evidence-bound explanation.", "confidence": "medium"}))
    );
    let invalid_json = gateway
        .complete(&provider, &valid_request, "corr-structured-bad-json")
        .expect_err("invalid JSON must be rejected");
    assert!(matches!(invalid_json, AiError::StructuredOutputInvalid(_)));
    let bad_schema = gateway
        .complete(&provider, &valid_request, "corr-structured-bad-schema")
        .expect_err("schema mismatch must be rejected");
    assert!(matches!(bad_schema, AiError::StructuredOutputInvalid(_)));
    let requests = server.requests();
    server.join();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].body["provider"]["require_parameters"], true);
    assert_eq!(
        requests[0].body["response_format"]["json_schema"]["strict"],
        true
    );
    let records = recorder.records();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].policy.decision, "allowed");
    assert_eq!(records[1].policy.decision, "failed");
    assert!(records[1]
        .policy
        .reason
        .contains("structured output rejected"));
    assert_eq!(records[2].policy.decision, "failed");
    assert!(records[2]
        .policy
        .reason
        .contains("structured output rejected"));
}

#[test]
fn gemini_and_local_adapters_and_embeddings_use_policy_and_records() {
    let gemini_server = MockServer::start(vec![
        MockResponse::ok(fixture("gemini-chat.recorded.json")),
        MockResponse::ok(fixture("gemini-embeddings.recorded.json")),
    ]);
    let gemini = GeminiProvider::new("gm-live-supersecret-key")
        .with_base_url(format!("{}/v1beta", gemini_server.base_url))
        .with_retries(0, 0);
    let recorder = Arc::new(MemoryRecorder::new());
    let gateway = AiGateway::new(
        EgressPolicy::default().configure_provider("gemini"),
        recorder.clone(),
        Arc::new(BudgetTracker::unlimited()),
    );
    let response = gateway
        .complete(
            &gemini,
            &ModelRequest::new(
                "gemini-2.5-flash",
                user_message("Explain metadata with GEMINI key AIzaSyA123456789012345678901234567"),
            )
            .with_data_class(DataClass::Metadata)
            .with_max_output_tokens(32),
            "corr-gemini",
        )
        .expect("Gemini response");
    assert_eq!(response.content, "Gemini explanation.");
    assert_eq!(response.model_used, "gemini-2.5-flash");
    assert_eq!(response.upstream_provider.as_deref(), Some("google"));
    assert_eq!(response.usage.input_tokens, 7);
    assert_eq!(response.usage.output_tokens, 5);
    assert_eq!(response.usage.cost, None);

    let embedded = gateway
        .embed(
            &gemini,
            &["alpha text".to_string(), "beta text".to_string()],
            "text-embedding-004",
            Some(DataClass::Excerpt),
            Some("pcara:sha256:bbbb"),
            "corr-gemini-embed",
        )
        .expect("Gemini embeddings");
    assert_eq!(
        embedded.vectors,
        vec![vec![0.1, 0.2, 0.3], vec![0.4, 0.5, 0.6]]
    );
    assert_eq!(embedded.model_used, "text-embedding-004");
    let requests = gemini_server.requests();
    gemini_server.join();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0].path,
        "/v1beta/models/gemini-2.5-flash:generateContent"
    );
    assert_eq!(
        requests[0]
            .headers
            .get("x-goog-api-key")
            .map(String::as_str),
        Some("gm-live-supersecret-key")
    );
    assert!(!requests[0].body.to_string().contains("gm-live-"));
    assert!(!requests[0]
        .body
        .to_string()
        .contains("AIzaSyA123456789012345678901234567"));
    assert!(requests[0].body.to_string().contains("[REDACTED]"));
    assert_eq!(
        requests[1].path,
        "/v1beta/models/text-embedding-004:batchEmbedContents"
    );
    let records = recorder.records();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].provider.adapter, "gemini");
    assert_eq!(records[0].routing.data_collection, "deny");
    assert_eq!(records[0].policy.decision, "allowed");
    assert_eq!(records[1].provider.adapter, "gemini");
    assert_eq!(records[1].data_class, DataClass::Excerpt);
    assert_eq!(records[1].policy.decision, "allowed");
    let records_json = serde_json::to_string(&records).expect("records JSON");
    no_secret(&records_json, "gm-live-supersecret-key");
    assert!(!records_json.contains("alpha text"));
    let debug = format!("{gemini:?}");
    assert!(!debug.contains("gm-live-supersecret-key"));

    let local_server = MockServer::start(vec![
        MockResponse::ok(fixture("local-chat.recorded.json")),
        MockResponse::ok(fixture("local-embeddings.recorded.json")),
    ]);
    let local =
        LocalOpenAiProvider::new(format!("{}/v1", local_server.base_url)).with_retries(0, 0);
    let recorder = Arc::new(MemoryRecorder::new());
    let gateway = AiGateway::new(
        EgressPolicy::default().configure_local_provider("local-openai"),
        recorder.clone(),
        Arc::new(BudgetTracker::unlimited()),
    );
    let local_response = gateway
        .complete(
            &local,
            &ModelRequest::new("llama3.2", user_message("private audit evidence"))
                .with_data_class(DataClass::Sensitive),
            "corr-local",
        )
        .expect("local sensitive request is allowed");
    assert_eq!(local_response.content, "Local explanation.");
    assert_eq!(local_response.model_used, "llama3.2");
    assert_eq!(local_response.usage.input_tokens, 5);
    assert_eq!(local_response.usage.output_tokens, 3);
    let local_embedding = gateway
        .embed(
            &local,
            &["private evidence".to_string()],
            "nomic-embed-text",
            Some(DataClass::Sensitive),
            None,
            "corr-local-embed",
        )
        .expect("local embedding");
    assert_eq!(local_embedding.vectors, vec![vec![0.7, 0.8, 0.9]]);
    assert_eq!(local_embedding.usage.input_tokens, 4);
    let local_requests = local_server.requests();
    local_server.join();
    assert_eq!(local_requests.len(), 2);
    assert_eq!(local_requests[0].path, "/v1/chat/completions");
    assert_eq!(local_requests[1].path, "/v1/embeddings");
    let records = recorder.records();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].data_class, DataClass::Sensitive);
    assert_eq!(records[0].policy.decision, "allowed");
    assert_eq!(records[0].routing.data_collection, "deny");
    assert_eq!(records[1].data_class, DataClass::Sensitive);
    assert_eq!(records[1].policy.decision, "allowed");
    assert_eq!(records[1].usage.input_tokens, 4);
}

#[test]
fn provider_retries_429_and_failures_are_recorded_with_redaction() {
    let retry_server = MockServer::start(vec![
        MockResponse {
            status: 429,
            body: json!({"error": {"message": "rate limited"}}),
        },
        MockResponse::ok(fixture("openrouter-chat.recorded.json")),
    ]);
    let provider = OpenRouterProvider::new("sk-live-retry-secret-123456")
        .with_base_url(format!("{}/v1", retry_server.base_url))
        .with_retries(1, 0);
    let recorder = Arc::new(MemoryRecorder::new());
    let gateway = AiGateway::new(
        EgressPolicy::default().configure_provider("openrouter"),
        recorder.clone(),
        Arc::new(BudgetTracker::unlimited()),
    );
    let response = gateway
        .complete(
            &provider,
            &ModelRequest::new("vendor/model-a", user_message("retry me"))
                .with_data_class(DataClass::Metadata),
            "corr-retry",
        )
        .expect("429 then success");
    assert_eq!(response.content, "Grounded explanation.");
    let retry_requests = retry_server.requests();
    retry_server.join();
    assert_eq!(retry_requests.len(), 2);
    assert_eq!(recorder.records()[0].policy.decision, "allowed");

    let fail_server = MockServer::start(vec![MockResponse {
        status: 500,
        body: json!({"error": "upstream failed with api_key=sk-live-fail-secret-123456"}),
    }]);
    let provider = OpenRouterProvider::new("sk-live-fail-secret-123456")
        .with_base_url(format!("{}/v1", fail_server.base_url))
        .with_retries(0, 0);
    let recorder = Arc::new(MemoryRecorder::new());
    let gateway = AiGateway::new(
        EgressPolicy::default().configure_provider("openrouter"),
        recorder.clone(),
        Arc::new(BudgetTracker::unlimited()),
    );
    let error = gateway
        .complete(
            &provider,
            &ModelRequest::new("vendor/model-a", user_message("fail me"))
                .with_data_class(DataClass::Metadata),
            "corr-fail",
        )
        .expect_err("HTTP 500 must surface as provider failure");
    let fail_requests = fail_server.requests();
    fail_server.join();
    assert_eq!(fail_requests.len(), 1);
    let error_text = error.to_string();
    assert!(!error_text.contains("sk-live-fail-secret-123456"));
    assert!(error_text.contains("[REDACTED]"));
    let records = recorder.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].policy.decision, "failed");
    assert!(records[0]
        .error
        .as_deref()
        .is_some_and(|reason| reason.contains("[REDACTED]")));
    let record_json = serde_json::to_string(&records[0]).expect("record JSON");
    no_secret(&record_json, "sk-live-fail-secret-123456");
}

#[test]
fn opencodego_adapter_uses_session_headers_and_retains_billing_metadata() {
    let server = MockServer::start(vec![
        MockResponse::ok(fixture("opencodego-chat.recorded.json")),
        MockResponse::ok(fixture("opencodego-chat.recorded.json")),
    ]);
    let key = "oc_sk_live_supersecret_1234567890";
    let provider = OpenCodeGoProvider::new(key)
        .with_base_url(format!("{}/v1", server.base_url))
        .with_retries(0, 0);
    let recorder = Arc::new(MemoryRecorder::new());
    let gateway = AiGateway::new(
        EgressPolicy::default().configure_provider("opencodego"),
        recorder.clone(),
        Arc::new(BudgetTracker::unlimited()),
    );
    let request = ModelRequest::new(
        "deepseek-v4.1-flash",
        user_message(
            "Explain with key oc_sk_secret_in_prompt_1234567890 and Authorization: Bearer supersecrettoken123",
        ),
    )
    .with_data_class(DataClass::Excerpt)
    .with_max_output_tokens(64)
    .with_temperature(0.25);
    let response = gateway
        .complete(&provider, &request, "corr-go-1")
        .expect("OpenCode Go response");
    assert_eq!(response.content, "Grounded Go explanation.");
    assert_eq!(response.model_used, "deepseek-v4.1-flash");
    assert_eq!(response.upstream_provider, None);
    assert_eq!(response.finish_reason.as_deref(), Some("stop"));
    assert_eq!(response.usage.input_tokens, 15);
    assert_eq!(response.usage.output_tokens, 7);
    assert_eq!(response.usage.cost, Some(0.0));
    assert_eq!(
        response.provider_metadata["usage_opencode"]["billing_source"],
        "go"
    );
    assert_eq!(
        response.provider_metadata["usage_opencode"]["allowance"],
        0.000012
    );
    gateway
        .complete(
            &provider,
            &ModelRequest::new("deepseek-v4.1-flash", user_message("second"))
                .with_data_class(DataClass::Excerpt),
            "corr-go-2",
        )
        .expect("second OpenCode Go response");

    let requests = server.requests();
    server.join();
    assert_eq!(requests.len(), 2);
    let sent = &requests[0];
    assert_eq!(sent.path, "/v1/chat/completions");
    assert_eq!(
        sent.headers.get("authorization").map(String::as_str),
        Some("Bearer oc_sk_live_supersecret_1234567890")
    );
    assert!(sent
        .headers
        .get("user-agent")
        .is_some_and(|agent| agent.starts_with("pcara-ai/")));
    let session = sent
        .headers
        .get("x-opencode-session")
        .expect("session header");
    assert!(session.starts_with("ses_"));
    assert_eq!(requests[1].headers.get("x-opencode-session"), Some(session));
    assert_eq!(sent.body["model"], "deepseek-v4.1-flash");
    assert_eq!(sent.body["max_tokens"], 64);
    assert_eq!(sent.body["temperature"], 0.25);
    assert_eq!(sent.body["stream"], false);
    let outbound = sent.body.to_string();
    assert!(!outbound.contains("oc_sk_secret_in_prompt_1234567890"));
    assert!(!outbound.contains("supersecrettoken123"));
    assert!(outbound.contains("[REDACTED]"));
    let records = recorder.records();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].provider.adapter, "opencodego");
    assert_eq!(records[0].policy.decision, "allowed");
    assert_eq!(records[0].usage, response.usage);
    let record_json = serde_json::to_string(&records[0]).expect("record JSON");
    no_secret(&record_json, "oc_sk_live_supersecret_1234567890");
    assert!(!record_json.contains("Explain with key"));
    let debug = format!("{provider:?}");
    assert!(!debug.contains("oc_sk_live_supersecret_1234567890"));
    assert!(debug.contains("[REDACTED]"));
}

#[test]
fn openai_adapter_uses_max_completion_tokens_and_omits_sampling_for_reasoning_models() {
    let server = MockServer::start(vec![MockResponse::ok(fixture(
        "openai-structured.recorded.json",
    ))]);
    let key = "sk-live-openai-secret-1234567890";
    let provider = OpenAiProvider::new(key)
        .with_base_url(format!("{}/v1", server.base_url))
        .with_retries(0, 0);
    let recorder = Arc::new(MemoryRecorder::new());
    let gateway = AiGateway::new(
        EgressPolicy::default().configure_provider("openai"),
        recorder.clone(),
        Arc::new(BudgetTracker::unlimited()),
    );
    let request = ModelRequest::new("gpt-6-luna", user_message("structured openai review"))
        .with_data_class(DataClass::Metadata)
        .with_max_output_tokens(200)
        .with_temperature(0.0)
        .with_response_schema(classification_schema());
    let response = gateway
        .complete(&provider, &request, "corr-openai-1")
        .expect("OpenAI response");
    assert_eq!(
        response.structured_output,
        Some(json!({"summary": "OpenAI explanation.", "confidence": "high"}))
    );
    assert_eq!(response.model_used, "gpt-6-luna-2026-12");
    assert_eq!(response.upstream_provider.as_deref(), Some("openai"));
    assert_eq!(response.usage.input_tokens, 20);
    assert_eq!(response.usage.output_tokens, 9);
    assert_eq!(response.usage.cost, None);
    let requests = server.requests();
    server.join();
    assert_eq!(requests.len(), 1);
    let sent = &requests[0];
    assert_eq!(sent.path, "/v1/chat/completions");
    assert_eq!(
        sent.headers.get("authorization").map(String::as_str),
        Some("Bearer sk-live-openai-secret-1234567890")
    );
    assert_eq!(sent.body["model"], "gpt-6-luna");
    assert_eq!(sent.body["max_completion_tokens"], 200);
    assert!(sent.body.get("max_tokens").is_none());
    assert!(sent.body.get("temperature").is_none());
    assert_eq!(sent.body["response_format"]["type"], "json_schema");
    assert_eq!(sent.body["response_format"]["json_schema"]["strict"], true);
    assert_eq!(
        sent.body["response_format"]["json_schema"]["schema"]["required"][0],
        "summary"
    );
    let records = recorder.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].provider.adapter, "openai");
    assert_eq!(records[0].policy.decision, "allowed");
    let record_json = serde_json::to_string(&records[0]).expect("record JSON");
    no_secret(&record_json, key);
    assert!(!record_json.contains("structured openai review"));
    assert!(!format!("{provider:?}").contains(key));
}

#[test]
fn anthropic_adapter_maps_messages_schema_usage_and_refuses_tools() {
    let server = MockServer::start(vec![MockResponse::ok(fixture(
        "anthropic-structured.recorded.json",
    ))]);
    let key = "sk-ant-live-secret-1234567890";
    let provider = AnthropicProvider::new(key)
        .with_base_url(format!("{}/v1", server.base_url))
        .with_retries(0, 0);
    let recorder = Arc::new(MemoryRecorder::new());
    let gateway = AiGateway::new(
        EgressPolicy::default().configure_provider("anthropic"),
        recorder.clone(),
        Arc::new(BudgetTracker::unlimited()),
    );
    let request = ModelRequest::new(
        "claude-haiku-5-5",
        vec![
            ChatMessage {
                role: "system".to_string(),
                content: "You are a reviewer.".to_string(),
            },
            ChatMessage {
                role: "user".to_string(),
                content: "Review this snippet.".to_string(),
            },
        ],
    )
    .with_data_class(DataClass::Excerpt)
    .with_max_output_tokens(128)
    .with_temperature(0.0)
    .with_response_schema(classification_schema());
    let response = gateway
        .complete(&provider, &request, "corr-anthropic-1")
        .expect("Anthropic response");
    assert_eq!(
        response.structured_output,
        Some(json!({"summary": "Anthropic explanation.", "confidence": "medium"}))
    );
    assert_eq!(response.model_used, "claude-haiku-5-5-2026-12");
    assert_eq!(response.upstream_provider.as_deref(), Some("anthropic"));
    assert_eq!(response.finish_reason.as_deref(), Some("end_turn"));
    assert_eq!(response.usage.input_tokens, 20);
    assert_eq!(response.usage.output_tokens, 11);
    assert_eq!(response.usage.cost, None);

    let tools_request = ModelRequest::new("claude-haiku-5-5", user_message("tools"))
        .with_data_class(DataClass::Excerpt)
        .with_tools(json!([{"type": "function", "function": {"name": "lookup"}}]));
    let error = gateway
        .complete(&provider, &tools_request, "corr-anthropic-tools")
        .expect_err("Anthropic tool mapping is not implemented");
    assert!(
        matches!(error, AiError::Provider(ProviderError::Unsupported(_))),
        "{error}"
    );

    let requests = server.requests();
    server.join();
    assert_eq!(requests.len(), 1, "unsupported tools must not reach HTTP");
    let sent = &requests[0];
    assert_eq!(sent.path, "/v1/messages");
    assert_eq!(sent.headers.get("x-api-key").map(String::as_str), Some(key));
    assert_eq!(
        sent.headers.get("anthropic-version").map(String::as_str),
        Some("2026-10-21")
    );
    assert!(!sent.headers.contains_key("authorization"));
    assert_eq!(sent.body["model"], "claude-haiku-5-5");
    assert_eq!(sent.body["max_tokens"], 128);
    assert_eq!(sent.body["system"], "You are a reviewer.");
    assert_eq!(sent.body["messages"].as_array().expect("messages").len(), 1);
    assert_eq!(sent.body["messages"][0]["role"], "user");
    assert_eq!(sent.body["messages"][0]["content"], "Review this snippet.");
    assert_eq!(sent.body["temperature"], 0.0);
    assert_eq!(sent.body["output_config"]["format"]["type"], "json_schema");
    assert_eq!(
        sent.body["output_config"]["format"]["schema"]["required"][0],
        "summary"
    );
    let records = recorder.records();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].provider.adapter, "anthropic");
    assert_eq!(records[0].policy.decision, "allowed");
    assert_eq!(records[1].policy.decision, "failed");
    let record_json = serde_json::to_string(&records[0]).expect("record JSON");
    no_secret(&record_json, key);
    assert!(!record_json.contains("Review this snippet"));
    assert!(!format!("{provider:?}").contains(key));
}

#[test]
fn muse_adapter_uses_meta_chat_completions_contract() {
    let server = MockServer::start(vec![MockResponse::ok(fixture("muse-chat.recorded.json"))]);
    let key = "sk-live-muse-secret-1234567890";
    let provider = MuseProvider::new(key)
        .with_base_url(format!("{}/v1", server.base_url))
        .with_retries(0, 0);
    let recorder = Arc::new(MemoryRecorder::new());
    let gateway = AiGateway::new(
        EgressPolicy::default().configure_provider("muse"),
        recorder.clone(),
        Arc::new(BudgetTracker::unlimited()),
    );
    let request = ModelRequest::new("muse-spark-1.3", user_message("muse review"))
        .with_data_class(DataClass::Metadata)
        .with_max_output_tokens(96)
        .with_temperature(0.5)
        .with_response_schema(classification_schema());
    let response = gateway
        .complete(&provider, &request, "corr-muse-1")
        .expect("Muse response");
    assert_eq!(
        response.structured_output,
        Some(json!({"summary": "Muse explanation.", "confidence": "medium"}))
    );
    assert_eq!(response.model_used, "muse-spark-1.3");
    assert_eq!(response.upstream_provider.as_deref(), Some("meta"));
    assert_eq!(response.usage.input_tokens, 14);
    assert_eq!(response.usage.output_tokens, 6);
    assert_eq!(response.usage.cost, None);
    let requests = server.requests();
    server.join();
    assert_eq!(requests.len(), 1);
    let sent = &requests[0];
    assert_eq!(sent.path, "/v1/chat/completions");
    assert_eq!(
        sent.headers.get("authorization").map(String::as_str),
        Some("Bearer sk-live-muse-secret-1234567890")
    );
    assert_eq!(sent.body["model"], "muse-spark-1.3");
    assert_eq!(sent.body["max_completion_tokens"], 96);
    assert!(sent.body.get("max_tokens").is_none());
    assert_eq!(sent.body["temperature"], 0.5);
    assert_eq!(sent.body["response_format"]["type"], "json_schema");
    assert_eq!(
        sent.body["response_format"]["json_schema"]["name"],
        "pcara_response"
    );
    assert!(sent.body["response_format"]["json_schema"]
        .get("strict")
        .is_none());
    assert_eq!(
        sent.body["response_format"]["json_schema"]["schema"]["required"][0],
        "summary"
    );
    let records = recorder.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].provider.adapter, "muse");
    assert_eq!(records[0].policy.decision, "allowed");
    let record_json = serde_json::to_string(&records[0]).expect("record JSON");
    no_secret(&record_json, key);
    assert!(!record_json.contains("muse review"));
    assert!(!format!("{provider:?}").contains(key));
}

#[test]
fn mimo_adapter_uses_json_object_mode_and_gateway_validates_schema() {
    let server = MockServer::start(vec![MockResponse::ok(fixture(
        "mimo-structured.recorded.json",
    ))]);
    let key = "sk-live-mimo-secret-1234567890";
    let provider = MiMoProvider::new(key)
        .with_base_url(format!("{}/v1", server.base_url))
        .with_retries(0, 0);
    assert!(!provider.capabilities().structured_output);
    let recorder = Arc::new(MemoryRecorder::new());
    let gateway = AiGateway::new(
        EgressPolicy::default().configure_provider("mimo"),
        recorder.clone(),
        Arc::new(BudgetTracker::unlimited()),
    );
    let request = ModelRequest::new("mimo-v2.6-flash", user_message("mimo review"))
        .with_data_class(DataClass::Metadata)
        .with_max_output_tokens(80)
        .with_temperature(0.0)
        .with_response_schema(classification_schema());
    let response = gateway
        .complete(&provider, &request, "corr-mimo-1")
        .expect("MiMo response");
    assert_eq!(
        response.structured_output,
        Some(json!({"summary": "MiMo explanation.", "confidence": "low"}))
    );
    assert_eq!(response.model_used, "mimo-v2.6-flash");
    assert_eq!(response.upstream_provider.as_deref(), Some("xiaomi"));
    assert_eq!(response.usage.input_tokens, 13);
    assert_eq!(response.usage.output_tokens, 5);
    assert_eq!(response.usage.cost, None);
    let requests = server.requests();
    server.join();
    assert_eq!(requests.len(), 1);
    let sent = &requests[0];
    assert_eq!(sent.path, "/v1/chat/completions");
    assert_eq!(
        sent.headers.get("authorization").map(String::as_str),
        Some("Bearer sk-live-mimo-secret-1234567890")
    );
    assert_eq!(sent.body["model"], "mimo-v2.6-flash");
    assert_eq!(sent.body["max_completion_tokens"], 80);
    assert!(sent.body.get("max_tokens").is_none());
    assert_eq!(sent.body["temperature"], 0.0);
    assert_eq!(sent.body["response_format"], json!({"type": "json_object"}));
    let records = recorder.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].provider.adapter, "mimo");
    assert_eq!(records[0].policy.decision, "allowed");
    let record_json = serde_json::to_string(&records[0]).expect("record JSON");
    no_secret(&record_json, key);
    assert!(!record_json.contains("mimo review"));
    assert!(!format!("{provider:?}").contains(key));
}

#[test]
fn recording_is_json_serializable_request_record_shape() {
    let record = RequestRecord {
        schema_version: "1.0".to_string(),
        request_id: "req-1".to_string(),
        correlation_id: "corr-1".to_string(),
        snapshot_id: None,
        provider: pcara_ai::RequestRecordProvider {
            adapter: "openrouter".to_string(),
            model_requested: "vendor/model-a".to_string(),
            model_used: Some("vendor/model-a-2026-12".to_string()),
            upstream_provider: Some("UpstreamProvider".to_string()),
        },
        data_class: DataClass::Excerpt,
        policy: pcara_ai::RequestRecordPolicy {
            policy_id: "default".to_string(),
            decision: "allowed".to_string(),
            reason: "ok".to_string(),
        },
        routing: RoutingDirectives::default(),
        usage: TokenUsage {
            input_tokens: 1,
            output_tokens: 2,
            cost: Some(0.01),
        },
        content_hash: "sha256:abc".to_string(),
        created_at: "2026-12-15T00:00:00Z".to_string(),
        error: None,
    };
    let value = serde_json::to_value(&record).expect("record JSON");
    assert_eq!(value["schema_version"], "1.0");
    assert_eq!(value["provider"]["model_used"], "vendor/model-a-2026-12");
    assert_eq!(value["data_class"], "excerpt");
    assert_eq!(value["usage"]["cost"], 0.01);
    assert!(value.get("error").is_none());
    assert!(value.get("messages").is_none());
}
