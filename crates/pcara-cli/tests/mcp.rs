use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

fn pcara_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pcara")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

fn fixture(name: &str) -> String {
    repo_root()
        .join("fixtures")
        .join(name)
        .canonicalize()
        .expect("fixture path")
        .to_string_lossy()
        .into_owned()
}

fn modern_meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "pcara-test", "version": "1.0.0"},
        "io.modelcontextprotocol/clientCapabilities": {},
    })
}

fn run_mcp_raw_with_flags(input: &str, flags: &[&str]) -> (Vec<Value>, String, i32) {
    let mut child = Command::new(pcara_bin())
        .arg("mcp")
        .args(flags)
        .env(
            "PCARA_CONFIG_DIR",
            std::env::temp_dir().join(format!("pcara-test-config-empty-{}", std::process::id())),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pcara mcp");
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        stdin.write_all(input.as_bytes()).expect("write requests");
    }
    drop(child.stdin.take());
    let output = child.wait_with_output().expect("wait for mcp");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success(),
        "pcara mcp exited {:?}: {stderr}",
        output.status.code()
    );
    let stdout = String::from_utf8(output.stdout).expect("stdout UTF-8");
    let responses = stdout
        .lines()
        .map(|line| {
            serde_json::from_str::<Value>(line)
                .unwrap_or_else(|error| panic!("non-JSON stdout line {line:?}: {error}"))
        })
        .collect();
    (responses, stderr, output.status.code().unwrap_or(-1))
}

fn run_mcp_raw(input: &str) -> (Vec<Value>, String, i32) {
    run_mcp_raw_with_flags(input, &[])
}

fn run_mcp_with_flags(requests: &[Value], flags: &[&str]) -> (Vec<Value>, String, i32) {
    let mut input = String::new();
    for request in requests {
        input.push_str(&serde_json::to_string(request).expect("request JSON"));
        input.push('\n');
    }
    run_mcp_raw_with_flags(&input, flags)
}

fn run_mcp(requests: &[Value]) -> (Vec<Value>, String, i32) {
    run_mcp_with_flags(requests, &[])
}

#[test]
fn mcp_legacy_handshake_lists_tools_and_runs_check_and_doctor() {
    let temp = tempfile::tempdir().expect("temp dir");
    let output_dir = temp.path().join("check-out");
    let output = output_dir.to_string_lossy().into_owned();
    let requests = vec![
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "pcara-test", "version": "1.0.0"}
            }
        }),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "pcara_check",
                "arguments": {
                    "path": fixture("python-basic"),
                    "output": output,
                    "force": true
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "pcara_doctor", "arguments": {}}
        }),
    ];
    let (responses, stderr, code) = run_mcp(&requests);
    assert_eq!(code, 0);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert_eq!(responses.len(), 4, "notification must not get a response");

    let initialize = &responses[0];
    assert_eq!(initialize["id"], 1);
    assert_eq!(initialize["result"]["protocolVersion"], "2025-11-25");
    assert!(initialize["result"]["capabilities"]["tools"].is_object());
    assert_eq!(initialize["result"]["serverInfo"]["name"], "pcara");
    assert!(initialize["result"].get("resultType").is_none());

    let list = &responses[1];
    assert_eq!(list["id"], 2);
    let tools = list["result"]["tools"].as_array().expect("tools array");
    let names: Vec<&str> = tools
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert_eq!(
        names,
        vec![
            "pcara_doctor",
            "pcara_ai_status",
            "pcara_languages",
            "pcara_scan",
            "pcara_check",
            "pcara_validate",
            "pcara_query",
            "pcara_impact",
            "pcara_cryptosec_audit",
            "pcara_cryptosec_gate",
            "pcara_cryptosec_compare",
        ]
    );
    for tool in tools {
        assert_eq!(tool["inputSchema"]["type"], "object", "{tool}");
        assert!(tool["description"]
            .as_str()
            .is_some_and(|text| !text.is_empty()));
    }
    assert!(list["result"].get("resultType").is_none());

    let check = &responses[2];
    assert_eq!(check["id"], 3);
    assert_eq!(check["result"]["isError"], false, "{check}");
    let structured = &check["result"]["structuredContent"];
    assert!(structured.is_object(), "{check}");
    assert!(structured.get("snapshot_id").is_some(), "{check}");
    assert!(structured.get("findings").is_some(), "{check}");
    assert!(output_dir.join("check.json").is_file());
    assert!(output_dir.join("findings.json").is_file());
    assert!(output_dir.join("findings.sarif").is_file());
    let text = check["result"]["content"][0]["text"]
        .as_str()
        .expect("check text");
    let parsed_text: Value = serde_json::from_str(text).expect("check text is JSON");
    assert_eq!(&parsed_text, structured);

    let doctor = &responses[3];
    assert_eq!(doctor["id"], 4);
    assert_eq!(doctor["result"]["isError"], false, "{doctor}");
    assert_eq!(doctor["result"]["structuredContent"]["ok"], true);
}

#[test]
fn mcp_modern_discover_lists_tools_and_calls_languages() {
    let meta = modern_meta();
    let requests = vec![
        json!({
            "jsonrpc": "2.0",
            "id": "discover-1",
            "method": "server/discover",
            "params": {"_meta": meta.clone()}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {"_meta": meta.clone()}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "pcara_languages",
                "arguments": {"path": fixture("python-basic")},
                "_meta": meta.clone()
            }
        }),
    ];
    let (responses, stderr, code) = run_mcp(&requests);
    assert_eq!(code, 0);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert_eq!(responses.len(), 3);

    let discover = &responses[0];
    assert_eq!(discover["id"], "discover-1");
    assert_eq!(discover["result"]["resultType"], "complete");
    assert_eq!(discover["result"]["ttlMs"], 3_600_000);
    assert_eq!(discover["result"]["cacheScope"], "public");
    assert_eq!(
        discover["result"]["supportedVersions"],
        json!(["2026-07-28"])
    );
    assert!(discover["result"]["capabilities"]["tools"].is_object());
    assert_eq!(
        discover["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "pcara"
    );
    assert!(discover["result"]["instructions"]
        .as_str()
        .is_some_and(
            |text| text.contains("pcara_check") && text.contains("AI review is not exposed")
        ));

    let list = &responses[1];
    assert_eq!(list["id"], 2);
    assert_eq!(list["result"]["resultType"], "complete");
    assert_eq!(list["result"]["ttlMs"], 300_000);
    assert_eq!(list["result"]["cacheScope"], "public");
    assert_eq!(
        list["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "pcara"
    );
    assert_eq!(list["result"]["tools"].as_array().expect("tools").len(), 11);

    let call = &responses[2];
    assert_eq!(call["id"], 3);
    assert_eq!(call["result"]["resultType"], "complete");
    assert_eq!(call["result"]["isError"], false, "{call}");
    assert!(
        call["result"].get("structuredContent").is_none(),
        "languages returns a JSON array, kept as text"
    );
    let text = call["result"]["content"][0]["text"]
        .as_str()
        .expect("languages text");
    let parsed: Value = serde_json::from_str(text).expect("languages JSON");
    assert_eq!(parsed[0]["language_id"], "python");
}

#[test]
fn mcp_reports_protocol_and_tool_errors_without_crashing() {
    let meta = modern_meta();
    let mut bad_version = meta.clone();
    bad_version["io.modelcontextprotocol/protocolVersion"] = json!("1900-01-01");
    let mut missing_capabilities = meta.clone();
    missing_capabilities
        .as_object_mut()
        .expect("meta object")
        .remove("io.modelcontextprotocol/clientCapabilities");
    let requests = vec![
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {"_meta": bad_version}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {"_meta": missing_capabilities}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "not_a_tool", "arguments": {}}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "pcara_languages", "arguments": {}}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "pcara_languages",
                "arguments": {"path": "x", "unexpected": true}
            }
        }),
        json!({"jsonrpc": "2.0", "id": 6, "method": "unknown/method"}),
    ];
    let (responses, stderr, code) = run_mcp(&requests);
    assert_eq!(code, 0);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert_eq!(responses.len(), 6);
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[0]["error"]["code"], -32022);
    assert_eq!(
        responses[0]["error"]["data"]["supported"],
        json!(["2026-07-28"])
    );
    assert_eq!(responses[0]["error"]["data"]["requested"], "1900-01-01");
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(responses[1]["error"]["code"], -32602);
    assert_eq!(responses[2]["id"], 3);
    assert_eq!(responses[2]["error"]["code"], -32602);
    assert!(responses[2]["error"]["message"]
        .as_str()
        .is_some_and(|message| message.contains("Unknown tool")));
    assert_eq!(responses[3]["id"], 4);
    assert_eq!(responses[3]["result"]["isError"], true);
    assert!(responses[3]["result"].get("structuredContent").is_none());
    assert!(responses[3]["result"]["content"][0]["text"]
        .as_str()
        .is_some_and(|message| message.contains("missing required argument")));
    assert_eq!(responses[4]["id"], 5);
    assert_eq!(responses[4]["result"]["isError"], true);
    assert!(responses[4]["result"]["content"][0]["text"]
        .as_str()
        .is_some_and(|message| message.contains("unknown argument")));
    assert_eq!(responses[5]["id"], 6);
    assert_eq!(responses[5]["error"]["code"], -32601);

    let (responses, stderr, code) =
        run_mcp_raw("{not json}\n{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n");
    assert_eq!(code, 0);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["error"]["code"], -32700);
    assert_eq!(responses[1]["id"], 7);
    assert!(responses[1]["result"].is_object());
}

#[test]
fn mcp_cryptosec_audit_and_gate_tools_work_offline() {
    let temp = tempfile::tempdir().expect("temp dir");
    let audit_dir = temp.path().join("audit-out");
    let audit_dir_string = audit_dir.to_string_lossy().into_owned();
    let requests = vec![
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "pcara_cryptosec_audit",
                "arguments": {
                    "path": fixture("cryptosec-evm-basic"),
                    "output": audit_dir_string.clone(),
                    "force": true
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "pcara_cryptosec_gate",
                "arguments": {
                    "audit_dir": audit_dir_string,
                    "fail_on_severity": "critical"
                }
            }
        }),
    ];
    let (responses, stderr, code) = run_mcp(&requests);
    assert_eq!(code, 0);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert_eq!(responses.len(), 2);

    let audit = &responses[0];
    assert_eq!(audit["result"]["isError"], false, "{audit}");
    let manifest = &audit["result"]["structuredContent"];
    assert!(manifest.is_object(), "{audit}");
    assert_eq!(manifest["schema_version"], "1.0.0");
    assert_eq!(manifest["project"]["ecosystem"], "evm");
    for name in [
        "audit.json",
        "findings.json",
        "findings.sarif",
        "report.md",
        "cbom.json",
    ] {
        assert!(audit_dir.join(name).is_file(), "missing {name}");
    }

    let gate = &responses[1];
    assert_eq!(gate["result"]["isError"], false, "{gate}");
    let gate_json = &gate["result"]["structuredContent"];
    assert!(gate_json.is_object(), "{gate}");
    let text = gate["result"]["content"][0]["text"]
        .as_str()
        .expect("gate text");
    let parsed: Value = serde_json::from_str(text).expect("gate text is JSON");
    assert_eq!(&parsed, gate_json);
}

#[test]
fn mcp_ai_status_is_available_and_ai_review_requires_opt_in() {
    let default_requests = vec![
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "pcara_ai_status", "arguments": {}}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "pcara_cryptosec_ai_review",
                "arguments": {
                    "audit_dir": "missing",
                    "repo": "missing",
                    "output": "missing.json"
                }
            }
        }),
    ];
    let (responses, stderr, code) = run_mcp(&default_requests);
    assert_eq!(code, 0);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert_eq!(responses.len(), 3);
    let names: Vec<&str> = responses[0]["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert!(names.contains(&"pcara_ai_status"));
    assert!(!names.contains(&"pcara_cryptosec_ai_review"));

    let status = &responses[1]["result"];
    assert_eq!(status["isError"], false, "{status}");
    let config = &status["structuredContent"];
    assert_eq!(config["offline_default"], true);
    assert_eq!(config["no_network_calls_made"], true);
    assert_eq!(config["default_review_provider"], "opencodego");
    assert_eq!(config["default_review_model"], "deepseek-v4.1-flash");
    assert!(config["providers"].is_object(), "{status}");

    assert_eq!(responses[2]["id"], 3);
    assert_eq!(responses[2]["error"]["code"], -32602);
    assert!(responses[2]["error"]["message"]
        .as_str()
        .is_some_and(|message| message.contains("Unknown tool")));

    let meta = modern_meta();
    let opt_in_requests = vec![
        json!({
            "jsonrpc": "2.0",
            "id": "opt-in-discover",
            "method": "server/discover",
            "params": {"_meta": meta.clone()}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/list",
            "params": {"_meta": meta.clone()}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "pcara_cryptosec_ai_review",
                "arguments": {
                    "audit_dir": "missing",
                    "repo": "missing",
                    "output": "missing.json"
                },
                "_meta": meta.clone()
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "pcara_cryptosec_ai_review",
                "arguments": {"audit_dir": "missing"},
                "_meta": meta
            }
        }),
    ];
    let (responses, stderr, code) = run_mcp_with_flags(&opt_in_requests, &["--allow-ai-review"]);
    assert_eq!(code, 0);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert_eq!(responses.len(), 4);
    assert!(responses[0]["result"]["instructions"]
        .as_str()
        .is_some_and(|text| text.contains("pcara_cryptosec_ai_review")
            && text.contains("allow_source_egress")
            && text.contains("max_tokens")));
    let names: Vec<&str> = responses[1]["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert_eq!(names.len(), 12);
    assert_eq!(names.last(), Some(&"pcara_cryptosec_ai_review"));
    assert_eq!(responses[2]["id"], 5);
    assert_eq!(responses[2]["result"]["isError"], true, "{}", responses[2]);
    assert!(responses[2]["result"].get("structuredContent").is_none());
    assert!(responses[2]["result"]["content"][0]["text"]
        .as_str()
        .is_some_and(|message| message.contains("failed (exit code")));
    assert_eq!(responses[3]["id"], 6);
    assert_eq!(responses[3]["result"]["isError"], true);
    assert!(responses[3]["result"]["content"][0]["text"]
        .as_str()
        .is_some_and(|message| message.contains("missing required argument `repo`")));
}
