//! Local stdio Model Context Protocol (MCP) server for AI coding harnesses.
//!
//! `pcara mcp` speaks newline-delimited JSON-RPC 2.0 over stdin/stdout. It
//! supports both the modern 2026-07-28 protocol (per-request `_meta` and
//! `server/discover`) and the legacy `initialize` handshake (`2025-11-25` and
//! earlier). Tools invoke the same `pcara` binary with fixed, non-interactive
//! arguments; no shell is used and no repository code is executed. The default
//! tool set is offline. `pcara_ai_status` reports provider configuration
//! without network calls, and the opt-in `pcara_cryptosec_ai_review` tool is
//! listed only when the server is started with `--allow-ai-review`; it still
//! requires explicit source-egress and budget arguments. The worker,
//! extensions, key operations and release signing are not exposed as MCP tools.

use std::io::{self, BufRead, Write};
use std::process::{Command, Stdio};

use serde_json::{json, Map, Value};

use crate::CliError;

const SERVER_NAME: &str = "pcara";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const MODERN_PROTOCOL_VERSION: &str = "2026-07-28";
const LEGACY_LATEST_PROTOCOL_VERSION: &str = "2025-11-25";
const LEGACY_PROTOCOL_VERSIONS: [&str; 4] =
    ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_OUTPUT_BYTES: usize = 256 * 1024;
const SERVER_INSTRUCTIONS: &str = "PCARA is a deterministic, local static-analysis engine for polyglot repositories. Prefer `pcara_languages` to see supported languages, `pcara_scan` or `pcara_check` to create JSON artifacts, `pcara_query` and `pcara_impact` for graph questions, `pcara_ai_status` to inspect AI provider configuration without network calls, and `pcara_cryptosec_audit` / `pcara_cryptosec_gate` / `pcara_cryptosec_compare` for EVM and Rust static audits. Paths resolve from the `pcara mcp` working directory (usually the project root). Scan, check and audit write artifacts only under their requested `output` directory; use `force` to overwrite. These tools never execute repository code or call a network. The gVisor worker, extensions, key operations and release signing are not exposed (use the pcara CLI explicitly for those).";
const AI_REVIEW_INSTRUCTIONS: &str = " AI review: use `pcara_cryptosec_ai_review` only when the user explicitly asks for an AI security review and understands that source will leave the machine. It requires `allow_source_egress` naming the provider and `max_tokens` or `max_cost`; the pcara-ai gateway enforces source-egress opt-in, redaction, budgets and request records. Default provider/model is opencodego/deepseek-v4.1-flash; OpenCode Go lists that model with 0-day retention under DeepSeek's ZDR agreement, renewed monthly and valid through 2026-12-31 at the time of writing. Recheck current retention terms before a live run.";

pub fn run(allow_ai_review: bool) -> Result<i32, CliError> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut writer = io::BufWriter::new(stdout.lock());
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(response) = handle_message(&line, allow_ai_review) {
            serde_json::to_writer(&mut writer, &response)?;
            writer.write_all(b"\n")?;
            writer.flush()?;
        }
    }
    Ok(crate::EXIT_OK)
}

fn server_instructions(allow_ai_review: bool) -> String {
    let mut instructions = SERVER_INSTRUCTIONS.to_string();
    if allow_ai_review {
        instructions.push_str(AI_REVIEW_INSTRUCTIONS);
    } else {
        instructions
            .push_str(" AI review is not exposed on this server; use the pcara CLI explicitly.");
    }
    instructions
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Era {
    Legacy,
    Modern,
}

struct RpcError {
    code: i64,
    message: String,
    data: Option<Value>,
}

fn rpc_error(code: i64, message: impl Into<String>) -> RpcError {
    RpcError {
        code,
        message: message.into(),
        data: None,
    }
}

fn handle_message(line: &str, allow_ai_review: bool) -> Option<Value> {
    let message: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(error) => {
            return Some(error_response(
                Value::Null,
                -32700,
                format!("Parse error: {error}"),
                None,
            ))
        }
    };
    let Some(object) = message.as_object() else {
        return Some(error_response(
            Value::Null,
            -32600,
            "Invalid Request: expected an object",
            None,
        ));
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(error_response(
            object.get("id").cloned().unwrap_or(Value::Null),
            -32600,
            "Invalid Request: jsonrpc must be 2.0",
            None,
        ));
    }
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        return Some(error_response(
            object.get("id").cloned().unwrap_or(Value::Null),
            -32600,
            "Invalid Request: method is required",
            None,
        ));
    };
    let Some(id) = object.get("id") else {
        // JSON-RPC notifications (for example notifications/initialized and
        // notifications/cancelled) never receive a response.
        return None;
    };
    if id.is_null() {
        return Some(error_response(
            Value::Null,
            -32600,
            "Invalid Request: id must not be null",
            None,
        ));
    }
    let params = object.get("params").cloned().unwrap_or_else(|| json!({}));
    if !params.is_object() && !params.is_null() {
        return Some(error_response(
            id.clone(),
            -32602,
            "Invalid params: expected an object",
            None,
        ));
    }
    if method == "initialize" {
        return Some(match handle_initialize(&params, allow_ai_review) {
            Ok(result) => success_response(id.clone(), result),
            Err(error) => error_response(id.clone(), error.code, error.message, error.data),
        });
    }
    let era = match detect_era(method, &params) {
        Ok(era) => era,
        Err(error) => {
            return Some(error_response(
                id.clone(),
                error.code,
                error.message,
                error.data,
            ))
        }
    };
    match handle_request(method, &params, era, allow_ai_review) {
        Ok(result) => Some(success_response(
            id.clone(),
            finish_result(result, era == Era::Modern),
        )),
        Err(error) => Some(error_response(
            id.clone(),
            error.code,
            error.message,
            error.data,
        )),
    }
}

fn success_response(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn error_response(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Value {
    let mut error = Map::new();
    error.insert("code".to_string(), json!(code));
    error.insert("message".to_string(), json!(message.into()));
    if let Some(data) = data {
        error.insert("data".to_string(), data);
    }
    json!({"jsonrpc": "2.0", "id": id, "error": Value::Object(error)})
}

fn server_info() -> Value {
    json!({"name": SERVER_NAME, "version": SERVER_VERSION})
}

fn finish_result(mut result: Value, modern: bool) -> Value {
    if modern {
        if let Some(object) = result.as_object_mut() {
            object.insert("resultType".to_string(), json!("complete"));
            object.insert(
                "_meta".to_string(),
                json!({"io.modelcontextprotocol/serverInfo": server_info()}),
            );
        }
    }
    result
}

fn handle_initialize(params: &Value, allow_ai_review: bool) -> Result<Value, RpcError> {
    let requested = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .ok_or_else(|| rpc_error(-32602, "Invalid params: protocolVersion is required"))?;
    let version = if LEGACY_PROTOCOL_VERSIONS.contains(&requested) {
        requested
    } else {
        LEGACY_LATEST_PROTOCOL_VERSION
    };
    Ok(json!({
        "protocolVersion": version,
        "capabilities": {"tools": {}},
        "serverInfo": server_info(),
        "instructions": server_instructions(allow_ai_review),
    }))
}

fn detect_era(method: &str, params: &Value) -> Result<Era, RpcError> {
    if method == "server/discover" {
        validate_modern_meta(params)?;
        return Ok(Era::Modern);
    }
    let modern_keys = params
        .get("_meta")
        .and_then(Value::as_object)
        .is_some_and(|meta| {
            meta.keys()
                .any(|key| key.starts_with("io.modelcontextprotocol/"))
        });
    if modern_keys {
        validate_modern_meta(params)?;
        Ok(Era::Modern)
    } else {
        Ok(Era::Legacy)
    }
}

fn validate_modern_meta(params: &Value) -> Result<(), RpcError> {
    let meta = params
        .get("_meta")
        .and_then(Value::as_object)
        .ok_or_else(|| rpc_error(-32602, "Invalid params: missing _meta"))?;
    let version = meta
        .get("io.modelcontextprotocol/protocolVersion")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            rpc_error(
                -32602,
                "Invalid params: missing _meta.io.modelcontextprotocol/protocolVersion",
            )
        })?;
    if version != MODERN_PROTOCOL_VERSION {
        return Err(RpcError {
            code: -32022,
            message: "Unsupported protocol version".to_string(),
            data: Some(json!({
                "supported": [MODERN_PROTOCOL_VERSION],
                "requested": version,
            })),
        });
    }
    if !meta
        .get("io.modelcontextprotocol/clientCapabilities")
        .is_some_and(|value| value.is_object())
    {
        return Err(rpc_error(
            -32602,
            "Invalid params: missing _meta.io.modelcontextprotocol/clientCapabilities",
        ));
    }
    Ok(())
}

fn handle_request(
    method: &str,
    params: &Value,
    era: Era,
    allow_ai_review: bool,
) -> Result<Value, RpcError> {
    match method {
        "server/discover" if era == Era::Modern => Ok(json!({
            "supportedVersions": [MODERN_PROTOCOL_VERSION],
            "capabilities": {"tools": {}},
            "instructions": server_instructions(allow_ai_review),
            "ttlMs": 3_600_000,
            "cacheScope": "public",
        })),
        "tools/list" => {
            let mut result = json!({"tools": tools(allow_ai_review)});
            if era == Era::Modern {
                if let Some(object) = result.as_object_mut() {
                    object.insert("ttlMs".to_string(), json!(300_000));
                    object.insert("cacheScope".to_string(), json!("public"));
                }
            }
            Ok(result)
        }
        "tools/call" => call_tool(params, allow_ai_review),
        "ping" => Ok(json!({})),
        other => Err(rpc_error(-32601, format!("Method not found: {other}"))),
    }
}

fn call_tool(params: &Value, allow_ai_review: bool) -> Result<Value, RpcError> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| rpc_error(-32602, "Invalid params: tool name is required"))?;
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let Some(args) = arguments.as_object() else {
        return Err(rpc_error(
            -32602,
            "Invalid params: tool arguments must be an object",
        ));
    };
    if !is_known_tool(name, allow_ai_review) {
        return Err(rpc_error(-32602, format!("Unknown tool: {name}")));
    }
    Ok(match execute_tool(name, args) {
        Ok(output) => tool_result(output.text, output.structured, false),
        Err(message) => tool_result(message, None, true),
    })
}

fn tool_result(text: String, structured: Option<Value>, is_error: bool) -> Value {
    let mut result = Map::new();
    result.insert(
        "content".to_string(),
        json!([{"type": "text", "text": text}]),
    );
    result.insert("isError".to_string(), json!(is_error));
    if let Some(structured) = structured {
        result.insert("structuredContent".to_string(), structured);
    }
    Value::Object(result)
}

fn tools(allow_ai_review: bool) -> Value {
    let mut list = vec![
        tool(
            "pcara_doctor",
            "Check PCARA readiness",
            "Check local PCARA readiness: embedded schemas, grammars, workspace writability and version. Offline; no network or repository code execution.",
            json!({"type": "object", "properties": {}, "additionalProperties": false}),
            true,
        ),
        tool(
            "pcara_ai_status",
            "Inspect PCARA AI status",
            "Report which AI provider adapters are configured, the default AI-review provider (`opencodego`) and model (`deepseek-v4.1-flash`), and the restrictive default egress policy. Offline; makes no network calls and prints no keys.",
            json!({"type": "object", "properties": {}, "additionalProperties": false}),
            true,
        ),
        tool(
            "pcara_languages",
            "Detect repository languages",
            "Report detected languages and achieved capability tiers for a repository as JSON. Offline; does not execute repository code.",
            json!({
                "type": "object",
                "properties": {"path": path_schema("Repository directory to inspect.")},
                "required": ["path"],
                "additionalProperties": false,
            }),
            true,
        ),
        tool(
            "pcara_scan",
            "Scan a repository",
            "Scan a repository and write snapshot.json and graph.json under `output` (default `pcara-out`, relative to the server working directory). Returns a JSON summary. `allow_partial` defaults to true so partially parsed files do not fail the call; `force` overwrites a non-empty output directory. Offline; does not execute repository code.",
            json!({
                "type": "object",
                "properties": {
                    "path": path_schema("Repository directory to analyse."),
                    "output": output_schema("pcara-out", "Directory to write snapshot.json and graph.json into."),
                    "allow_partial": {"type": "boolean", "default": true, "description": "Return success when some files are only partially analysed."},
                    "force": {"type": "boolean", "default": false, "description": "Overwrite a non-empty output directory."},
                    "include_hidden": {"type": "boolean", "default": false, "description": "Include hidden files and directories."},
                    "follow_symlinks": {"type": "boolean", "default": false, "description": "Follow symlinks whose targets stay inside the repository root."},
                    "no_cache": {"type": "boolean", "default": false, "description": "Disable incremental parse-cache reads and writes."},
                },
                "required": ["path"],
                "additionalProperties": false,
            }),
            false,
        ),
        tool(
            "pcara_check",
            "Scan and run open rules",
            "Scan a repository and run PCARA's open rules; writes snapshot.json, graph.json, findings.json, findings.sarif and check.json under `output` (default `pcara-out`). Returns a JSON summary with findings and severity counts. `allow_partial` defaults to true. Offline; does not execute repository code.",
            json!({
                "type": "object",
                "properties": {
                    "path": path_schema("Repository directory to analyse."),
                    "output": output_schema("pcara-out", "Directory to write scan and check artifacts into."),
                    "allow_partial": {"type": "boolean", "default": true, "description": "Return success when some files are only partially analysed."},
                    "force": {"type": "boolean", "default": false, "description": "Overwrite a non-empty output directory."},
                    "include_hidden": {"type": "boolean", "default": false, "description": "Include hidden files and directories."},
                    "follow_symlinks": {"type": "boolean", "default": false, "description": "Follow symlinks whose targets stay inside the repository root."},
                    "no_cache": {"type": "boolean", "default": false, "description": "Disable incremental parse-cache reads and writes."},
                },
                "required": ["path"],
                "additionalProperties": false,
            }),
            false,
        ),
        tool(
            "pcara_validate",
            "Validate PCARA artifacts",
            "Validate a snapshot, graph or export directory against the published schemas. Pass one path (a file or an export directory containing snapshot.json/graph.json) or two files (snapshot and graph). Returns JSON.",
            json!({
                "type": "object",
                "properties": {
                    "paths": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 2,
                        "items": {"type": "string", "minLength": 1},
                        "description": "One snapshot/graph file or export directory, or two files (snapshot and graph)."
                    }
                },
                "required": ["paths"],
                "additionalProperties": false,
            }),
            true,
        ),
        tool(
            "pcara_query",
            "Query the graph",
            "Run a deterministic read-only graph query against graph.json, an export directory, or a repository to scan. Expressions: `nodes ...`, `edges ...`, `cycles`, `components`, or `path from=... to=...`. Returns JSON. Offline; does not execute repository code.",
            json!({
                "type": "object",
                "properties": {
                    "path": path_schema("graph.json, an export directory, or a repository to scan."),
                    "expression": {"type": "string", "minLength": 1, "description": "Query expression, for example `nodes kind=file` or `edges kind=calls`."},
                },
                "required": ["path", "expression"],
                "additionalProperties": false,
            }),
            true,
        ),
        tool(
            "pcara_impact",
            "Compute reverse impact",
            "Compute reverse blast-radius impact for a changed file path, symbol qualified name, node id or label. Returns JSON. Offline; does not execute repository code.",
            json!({
                "type": "object",
                "properties": {
                    "path": path_schema("graph.json, an export directory, or a repository to scan."),
                    "changed": {"type": "string", "minLength": 1, "description": "Changed file path, symbol qualified name, node id or label."},
                    "depth": {"type": "integer", "minimum": 0, "maximum": 64, "default": 2, "description": "Maximum reverse dependency depth."},
                },
                "required": ["path", "changed"],
                "additionalProperties": false,
            }),
            true,
        ),
        tool(
            "pcara_cryptosec_audit",
            "Build a CryptoSec audit",
            "Classify an EVM or mixed Solidity/Rust project and build a CryptoSec static audit without executing repository code. Writes audit.json, findings.json, findings.sarif, report.md and cbom.json under `output` (default `cryptosec-out`). Optional paths import recorded SARIF/Slither JSON or a threat model. Returns the audit manifest JSON.",
            json!({
                "type": "object",
                "properties": {
                    "path": path_schema("Repository directory to classify and audit."),
                    "output": output_schema("cryptosec-out", "Directory for audit artifacts."),
                    "sarif": {"type": "array", "items": {"type": "string", "minLength": 1}, "description": "Recorded SARIF 2.1.0 files to import (repeatable)."},
                    "slither_json": {"type": "array", "items": {"type": "string", "minLength": 1}, "description": "Recorded Slither JSON files to import (repeatable)."},
                    "slither_version": {"type": "string", "minLength": 1, "description": "Version recorded for imported Slither JSON; requires `slither_json`."},
                    "threat_model": {"type": "string", "minLength": 1, "description": "Project threat-model JSON file."},
                    "allow_partial": {"type": "boolean", "default": true, "description": "Return success when the PCARA scan is partial."},
                    "force": {"type": "boolean", "default": false, "description": "Overwrite a non-empty output directory."},
                },
                "required": ["path"],
                "additionalProperties": false,
            }),
            false,
        ),
        tool(
            "pcara_cryptosec_gate",
            "Evaluate a CryptoSec gate",
            "Evaluate CI policy criteria against an existing CryptoSec audit directory. Returns JSON. A policy failure (CLI exit 3) is returned as a normal tool result with the gate JSON, not as an MCP error.",
            json!({
                "type": "object",
                "properties": {
                    "audit_dir": path_schema("Existing CryptoSec audit directory containing audit.json and findings.json."),
                    "fail_on_severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "informational"], "description": "Fail when an open finding has this severity or higher."},
                    "fail_on_status": {"type": "array", "items": {"type": "string", "minLength": 1}, "description": "Fail when a finding has any of these statuses (repeatable)."},
                    "require_reviewed": {"type": "boolean", "default": false, "description": "Fail when any finding lacks manual-review evidence."},
                },
                "required": ["audit_dir"],
                "additionalProperties": false,
            }),
            true,
        ),
        tool(
            "pcara_cryptosec_compare",
            "Compare CryptoSec audits",
            "Compare two CryptoSec audit directories as a deterministic retest diff. Returns JSON with new, resolved, persisting and status-changed findings.",
            json!({
                "type": "object",
                "properties": {
                    "baseline": path_schema("Baseline CryptoSec audit directory."),
                    "current": path_schema("Current CryptoSec audit directory."),
                },
                "required": ["baseline", "current"],
                "additionalProperties": false,
            }),
            true,
        ),
    ];
    if allow_ai_review {
        list.push(tool(
            "pcara_cryptosec_ai_review",
            "Run an opt-in CryptoSec AI review",
            "Run the opt-in CryptoSec AI review (ADR-0028) over a finished audit after checking that the repository still matches the audit snapshot. Listed only when the operator started `pcara mcp --allow-ai-review`. Sends source through the pcara-ai gateway only when `allow_source_egress` names the provider and `max_tokens` or `max_cost` is set; uses the explicit model or the opencodego default `deepseek-v4.1-flash`. Writes the review JSON to `output` and returns it. Use only when the user explicitly asks for an AI review and accepts the provider's retention terms.",
            json!({
                "type": "object",
                "properties": {
                    "audit_dir": path_schema("Existing audit directory from `pcara cryptosec audit`."),
                    "repo": path_schema("Repository the audit was built from; rescanned and checked against the audit snapshot."),
                    "output": output_schema("ai-review.json", "Where to write the cryptosec-ai-review JSON."),
                    "provider": {"type": "string", "minLength": 1, "description": "Model provider: opencodego (default), openrouter, openai, anthropic, muse, mimo, gemini, local or replay:FILE."},
                    "model": {"type": "string", "minLength": 1, "description": "Model to request. Defaults to deepseek-v4.1-flash for the default opencodego provider; required for other providers."},
                    "allow_source_egress": {"type": "string", "minLength": 1, "description": "Allow source code to leave the machine to this hosted provider; must name the provider."},
                    "max_tokens": {"type": "integer", "minimum": 1, "description": "Stop when this many tokens are used (a hosted provider needs this or max_cost)."},
                    "max_cost": {"type": "number", "exclusiveMinimum": 0, "description": "Stop when this cost is reached, in the provider's reported units."},
                    "max_areas": {"type": "integer", "minimum": 1, "default": 25, "description": "Most risky areas to review."},
                    "force": {"type": "boolean", "default": false, "description": "Overwrite an existing output file."},
                },
                "required": ["audit_dir", "repo", "output"],
                "additionalProperties": false,
            }),
            false,
        ));
    }
    Value::Array(list)
}

fn path_schema(description: &str) -> Value {
    json!({"type": "string", "minLength": 1, "description": description})
}

fn output_schema(default: &str, description: &str) -> Value {
    json!({"type": "string", "minLength": 1, "default": default, "description": description})
}

fn tool(name: &str, title: &str, description: &str, input_schema: Value, read_only: bool) -> Value {
    json!({
        "name": name,
        "title": title,
        "description": description,
        "inputSchema": input_schema,
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": false,
            "idempotentHint": read_only,
            "openWorldHint": false,
        }
    })
}

fn is_known_tool(name: &str, allow_ai_review: bool) -> bool {
    matches!(
        name,
        "pcara_doctor"
            | "pcara_ai_status"
            | "pcara_languages"
            | "pcara_scan"
            | "pcara_check"
            | "pcara_validate"
            | "pcara_query"
            | "pcara_impact"
            | "pcara_cryptosec_audit"
            | "pcara_cryptosec_gate"
            | "pcara_cryptosec_compare"
    ) || (allow_ai_review && name == "pcara_cryptosec_ai_review")
}

struct ToolOutput {
    text: String,
    structured: Option<Value>,
}

fn execute_tool(name: &str, args: &Map<String, Value>) -> Result<ToolOutput, String> {
    match name {
        "pcara_doctor" => {
            reject_unknown(args, &[])?;
            run_json_tool(&owned(&["doctor", "--json"]), &[0])
        }
        "pcara_ai_status" => {
            reject_unknown(args, &[])?;
            run_json_tool(&owned(&["ai", "status", "--json"]), &[0])
        }
        "pcara_languages" => {
            reject_unknown(args, &["path"])?;
            let path = require_string(args, "path")?;
            run_json_tool(&owned(&["languages", &path, "--json"]), &[0])
        }
        "pcara_scan" => run_scan_like("scan", args),
        "pcara_check" => run_scan_like("check", args),
        "pcara_validate" => {
            reject_unknown(args, &["paths"])?;
            let paths = required_string_array(args, "paths")?;
            if paths.is_empty() || paths.len() > 2 {
                return Err("paths must contain one path (file or export directory) or two files (snapshot and graph)".to_string());
            }
            let mut command = vec!["validate".to_string()];
            command.extend(paths);
            command.push("--json".to_string());
            run_json_tool(&command, &[0])
        }
        "pcara_query" => {
            reject_unknown(args, &["path", "expression"])?;
            let path = require_string(args, "path")?;
            let expression = require_string(args, "expression")?;
            run_json_tool(
                &owned(&["query", &path, "--expression", &expression, "--json"]),
                &[0],
            )
        }
        "pcara_impact" => {
            reject_unknown(args, &["path", "changed", "depth"])?;
            let path = require_string(args, "path")?;
            let changed = require_string(args, "changed")?;
            let mut command = owned(&["impact", &path, "--changed", &changed, "--json"]);
            if let Some(depth) = optional_u64(args, "depth")? {
                if depth > 64 {
                    return Err("depth must be between 0 and 64".to_string());
                }
                command.push("--depth".to_string());
                command.push(depth.to_string());
            }
            run_json_tool(&command, &[0])
        }
        "pcara_cryptosec_audit" => run_cryptosec_audit(args),
        "pcara_cryptosec_gate" => run_cryptosec_gate(args),
        "pcara_cryptosec_ai_review" => run_cryptosec_ai_review(args),
        "pcara_cryptosec_compare" => {
            reject_unknown(args, &["baseline", "current"])?;
            let baseline = require_string(args, "baseline")?;
            let current = require_string(args, "current")?;
            run_json_tool(
                &owned(&[
                    "cryptosec",
                    "compare",
                    &baseline,
                    &current,
                    "--format",
                    "json",
                ]),
                &[0],
            )
        }
        other => Err(format!("unknown tool: {other}")),
    }
}

fn run_scan_like(subcommand: &str, args: &Map<String, Value>) -> Result<ToolOutput, String> {
    reject_unknown(
        args,
        &[
            "path",
            "output",
            "allow_partial",
            "force",
            "include_hidden",
            "follow_symlinks",
            "no_cache",
        ],
    )?;
    let path = require_string(args, "path")?;
    let output = optional_string(args, "output")?.unwrap_or_else(|| "pcara-out".to_string());
    let allow_partial = optional_bool(args, "allow_partial", true)?;
    let force = optional_bool(args, "force", false)?;
    let mut command = vec![
        subcommand.to_string(),
        path,
        "--output".to_string(),
        output,
        "--json".to_string(),
    ];
    if allow_partial {
        command.push("--allow-partial".to_string());
    }
    if force {
        command.push("--force".to_string());
    }
    if optional_bool(args, "include_hidden", false)? {
        command.push("--include-hidden".to_string());
    }
    if optional_bool(args, "follow_symlinks", false)? {
        command.push("--follow-symlinks".to_string());
    }
    if optional_bool(args, "no_cache", false)? {
        command.push("--no-cache".to_string());
    }
    run_json_tool(&command, &[0])
}

fn run_cryptosec_audit(args: &Map<String, Value>) -> Result<ToolOutput, String> {
    reject_unknown(
        args,
        &[
            "path",
            "output",
            "sarif",
            "slither_json",
            "slither_version",
            "threat_model",
            "allow_partial",
            "force",
        ],
    )?;
    let path = require_string(args, "path")?;
    let output = optional_string(args, "output")?.unwrap_or_else(|| "cryptosec-out".to_string());
    let mut command = vec![
        "cryptosec".to_string(),
        "audit".to_string(),
        path,
        "--output".to_string(),
        output,
        "--json".to_string(),
    ];
    for sarif in optional_string_array(args, "sarif")? {
        command.push("--sarif".to_string());
        command.push(sarif);
    }
    for slither in optional_string_array(args, "slither_json")? {
        command.push("--slither-json".to_string());
        command.push(slither);
    }
    if let Some(version) = optional_string(args, "slither_version")? {
        command.push("--slither-version".to_string());
        command.push(version);
    }
    if let Some(threat_model) = optional_string(args, "threat_model")? {
        command.push("--threat-model".to_string());
        command.push(threat_model);
    }
    if optional_bool(args, "allow_partial", true)? {
        command.push("--allow-partial".to_string());
    }
    if optional_bool(args, "force", false)? {
        command.push("--force".to_string());
    }
    run_json_tool(&command, &[0])
}

fn run_cryptosec_gate(args: &Map<String, Value>) -> Result<ToolOutput, String> {
    reject_unknown(
        args,
        &[
            "audit_dir",
            "fail_on_severity",
            "fail_on_status",
            "require_reviewed",
        ],
    )?;
    let audit_dir = require_string(args, "audit_dir")?;
    let mut command = owned(&["cryptosec", "gate", &audit_dir, "--json"]);
    if let Some(severity) = optional_string(args, "fail_on_severity")? {
        if !["critical", "high", "medium", "low", "informational"].contains(&severity.as_str()) {
            return Err(
                "fail_on_severity must be critical, high, medium, low or informational".to_string(),
            );
        }
        command.push("--fail-on-severity".to_string());
        command.push(severity);
    }
    for status in optional_string_array(args, "fail_on_status")? {
        command.push("--fail-on-status".to_string());
        command.push(status);
    }
    if optional_bool(args, "require_reviewed", false)? {
        command.push("--require-reviewed".to_string());
    }
    run_json_tool(&command, &[0, 3])
}

fn run_cryptosec_ai_review(args: &Map<String, Value>) -> Result<ToolOutput, String> {
    reject_unknown(
        args,
        &[
            "audit_dir",
            "repo",
            "output",
            "provider",
            "model",
            "allow_source_egress",
            "max_tokens",
            "max_cost",
            "max_areas",
            "force",
        ],
    )?;
    let audit_dir = require_string(args, "audit_dir")?;
    let repo = require_string(args, "repo")?;
    let output = require_string(args, "output")?;
    let mut command = vec![
        "cryptosec".to_string(),
        "ai-review".to_string(),
        audit_dir,
        "--repo".to_string(),
        repo,
        "--output".to_string(),
        output,
        "--json".to_string(),
    ];
    if let Some(provider) = optional_string(args, "provider")? {
        command.push("--provider".to_string());
        command.push(provider);
    }
    if let Some(model) = optional_string(args, "model")? {
        command.push("--model".to_string());
        command.push(model);
    }
    if let Some(egress) = optional_string(args, "allow_source_egress")? {
        command.push("--allow-source-egress".to_string());
        command.push(egress);
    }
    if let Some(max_tokens) = optional_u64(args, "max_tokens")? {
        if max_tokens == 0 {
            return Err("max_tokens must be at least 1".to_string());
        }
        command.push("--max-tokens".to_string());
        command.push(max_tokens.to_string());
    }
    if let Some(max_cost) = optional_f64(args, "max_cost")? {
        if !max_cost.is_finite() || max_cost <= 0.0 {
            return Err("max_cost must be greater than 0".to_string());
        }
        command.push("--max-cost".to_string());
        command.push(max_cost.to_string());
    }
    if let Some(max_areas) = optional_u64(args, "max_areas")? {
        if max_areas == 0 {
            return Err("max_areas must be at least 1".to_string());
        }
        command.push("--max-areas".to_string());
        command.push(max_areas.to_string());
    }
    if optional_bool(args, "force", false)? {
        command.push("--force".to_string());
    }
    run_json_tool(&command, &[0])
}

fn owned(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_string()).collect()
}

fn reject_unknown(args: &Map<String, Value>, allowed: &[&str]) -> Result<(), String> {
    for key in args.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown argument `{key}`"));
        }
    }
    Ok(())
}

fn validate_arg_string(key: &str, value: &str) -> Result<String, String> {
    if value.trim().is_empty() {
        return Err(format!("{key} must not be empty"));
    }
    if value.starts_with('-') {
        return Err(format!("{key} must not start with '-'"));
    }
    if value.contains('\0') {
        return Err(format!("{key} must not contain NUL"));
    }
    Ok(value.to_string())
}

fn require_string(args: &Map<String, Value>, key: &str) -> Result<String, String> {
    optional_string(args, key)?.ok_or_else(|| format!("missing required argument `{key}`"))
}

fn optional_string(args: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(validate_arg_string(key, value)?)),
        Some(_) => Err(format!("{key} must be a string")),
    }
}

fn optional_bool(args: &Map<String, Value>, key: &str, default: bool) -> Result<bool, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(format!("{key} must be a boolean")),
    }
}

fn optional_u64(args: &Map<String, Value>, key: &str) -> Result<Option<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("{key} must be a non-negative integer")),
        Some(_) => Err(format!("{key} must be a non-negative integer")),
    }
}

fn optional_f64(args: &Map<String, Value>, key: &str) -> Result<Option<f64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number
            .as_f64()
            .map(Some)
            .ok_or_else(|| format!("{key} must be a finite number")),
        Some(_) => Err(format!("{key} must be a number")),
    }
}

fn required_string_array(args: &Map<String, Value>, key: &str) -> Result<Vec<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Err(format!("missing required argument `{key}`")),
        Some(_) => optional_string_array(args, key),
    }
}

fn optional_string_array(args: &Map<String, Value>, key: &str) -> Result<Vec<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                Value::String(value) => validate_arg_string(key, value),
                _ => Err(format!("{key} must be an array of strings")),
            })
            .collect(),
        Some(_) => Err(format!("{key} must be an array of strings")),
    }
}

struct CliOutcome {
    stdout: String,
    stderr: String,
    exit_code: i32,
}

fn run_pcara(args: &[String]) -> Result<CliOutcome, String> {
    let executable = std::env::current_exe()
        .map_err(|error| format!("cannot locate the pcara executable: {error}"))?;
    let output = Command::new(executable)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("failed to run pcara: {error}"))?;
    Ok(CliOutcome {
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        exit_code: output.status.code().unwrap_or(1),
    })
}

fn run_json_tool(args: &[String], ok_codes: &[i32]) -> Result<ToolOutput, String> {
    let outcome = run_pcara(args)?;
    if !ok_codes.contains(&outcome.exit_code) {
        return Err(format_cli_failure(args, &outcome));
    }
    let stdout = outcome.stdout.trim();
    let stderr = outcome.stderr.trim();
    let (text, truncated) = if stdout.is_empty() {
        (truncate_text(stderr, MAX_OUTPUT_BYTES).0, false)
    } else {
        truncate_text(stdout, MAX_OUTPUT_BYTES)
    };
    let structured = if !truncated && !stdout.is_empty() {
        match serde_json::from_str::<Value>(stdout) {
            Ok(Value::Object(object)) => Some(Value::Object(object)),
            _ => None,
        }
    } else {
        None
    };
    Ok(ToolOutput { text, structured })
}

fn format_cli_failure(args: &[String], outcome: &CliOutcome) -> String {
    let command = args.first().map(String::as_str).unwrap_or("command");
    let mut message = format!("pcara {command} failed (exit code {})", outcome.exit_code);
    let stderr = outcome.stderr.trim();
    if !stderr.is_empty() {
        message.push_str("\nstderr:\n");
        message.push_str(&truncate_text(stderr, MAX_OUTPUT_BYTES / 2).0);
    }
    let stdout = outcome.stdout.trim();
    if !stdout.is_empty() {
        message.push_str("\nstdout:\n");
        message.push_str(&truncate_text(stdout, MAX_OUTPUT_BYTES / 2).0);
    }
    message
}

fn truncate_text(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (format!("{}\n[truncated]", &text[..end]), true)
}
