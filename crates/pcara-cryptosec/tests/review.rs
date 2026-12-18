use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use pcara_core::{scan, ScanConfig};
use pcara_cryptosec::{
    apply_triage, build_audit, build_audit_with_options, collect_dependency_metadata,
    load_audit_directory, normalize_forge_test_results, parse_triage_decisions, write_audit,
    AnalyzerInput, AuditOptions, InputFormat, ReviewServer,
};
use pcara_export::FINDING_SCHEMA;
use serde_json::{json, Value};

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
        .canonicalize()
        .expect("fixture exists")
}

fn fixture_bytes(name: &str) -> Vec<u8> {
    fs::read(fixture_path(name)).expect("fixture readable")
}

fn build_fixture_audit_dir(parent: &Path) -> PathBuf {
    let root = fixture_path("cryptosec-evm-basic");
    let scan_result = scan(&root, &ScanConfig::default()).expect("fixture scan");
    let input = AnalyzerInput {
        format: InputFormat::SlitherJson,
        file_name: "slither.json".to_string(),
        bytes: fixture_bytes("cryptosec-evm-basic/slither.json"),
        tool_version: Some("0.11.5".to_string()),
    };
    let product = build_audit(&root, &scan_result.snapshot, scan_result.partial, &[input])
        .expect("fixture audit builds");
    let audit_dir = parent.join("audit");
    write_audit(&audit_dir, &product, true).expect("fixture audit writes");
    audit_dir
}

struct TestResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl TestResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("JSON response")
    }
}

fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> TestResponse {
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(2)).expect("connect review server");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("write timeout");
    let has_host = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"));
    let has_length = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-length"));
    let mut request = format!("{method} {path} HTTP/1.1\r\n");
    if !has_host {
        request.push_str(&format!("Host: {addr}\r\n"));
    }
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    if !has_length && (method == "POST" || !body.is_empty()) {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("Connection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .expect("write request head");
    if !body.is_empty() {
        stream.write_all(body).expect("write request body");
    }
    stream.flush().expect("flush request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response header terminator");
    let head = std::str::from_utf8(&raw[..split]).expect("response head UTF-8");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let mut status_parts = status_line.split_whitespace();
    assert_eq!(status_parts.next(), Some("HTTP/1.1"));
    let status = status_parts
        .next()
        .expect("status code")
        .parse::<u16>()
        .expect("numeric status");
    let mut response_headers = HashMap::new();
    for line in lines {
        let (name, value) = line.split_once(':').expect("response header");
        response_headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
    }
    TestResponse {
        status,
        headers: response_headers,
        body: raw[split + 4..].to_vec(),
    }
}

#[test]
fn review_server_serves_tokenized_local_ui_and_persists_review_history() {
    let temp = tempfile::tempdir().expect("temp dir");
    let audit_dir = build_fixture_audit_dir(temp.path());
    let (initial_manifest, initial_findings) =
        load_audit_directory(&audit_dir).expect("initial audit");
    let reentrancy_id = initial_findings
        .iter()
        .find(|finding| finding["rule_id"] == "CRYPTOSEC.SLITHER.REENTRANCY-ETH")
        .expect("reentrancy finding")["finding_id"]
        .as_str()
        .expect("reentrancy id")
        .to_string();
    let other_id = initial_findings
        .iter()
        .find(|finding| finding["finding_id"] != reentrancy_id.as_str())
        .expect("other finding")["finding_id"]
        .as_str()
        .expect("other id")
        .to_string();

    let malicious_decisions = parse_triage_decisions(
        &serde_json::to_vec(&json!({
            "decisions": [{
                "finding_id": reentrancy_id,
                "status": "needs-review",
                "reviewer": "<script>alert('x')</script>",
                "rationale": "Check <b>call ordering</b> & tests.",
                "evidence_refs": ["tests/<unsafe>.t.sol"]
            }]
        }))
        .expect("decision JSON"),
    )
    .expect("decisions parse");
    let triaged = apply_triage(&initial_manifest, initial_findings, &malicious_decisions)
        .expect("initial triage");
    write_audit(&audit_dir, &triaged, true).expect("write triaged audit");

    assert!(matches!(
        ReviewServer::bind(&audit_dir, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        Err(pcara_cryptosec::CryptoSecError::Review(_))
    ));

    let server = ReviewServer::bind(&audit_dir, IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        .expect("bind review server");
    let addr = server.local_addr();
    let url = server.url();
    let url_prefix = format!("http://{addr}/review/");
    let token = url
        .strip_prefix(&url_prefix)
        .expect("url prefix")
        .trim_end_matches('/')
        .to_string();
    assert_eq!(token.len(), 64);
    assert!(token.chars().all(|character| character.is_ascii_hexdigit()));
    assert_eq!(server.audit_id(), initial_manifest.audit_id);
    let canonical_audit_dir = audit_dir.canonicalize().expect("audit dir canonical path");
    assert_eq!(server.audit_dir(), canonical_audit_dir.as_path());

    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let handle = thread::spawn(move || server.serve_with_shutdown(stop_thread));
    let base = format!("/review/{token}/");

    let redirect = http_request(addr, "GET", &format!("/review/{token}"), &[], &[]);
    assert_eq!(redirect.status, 302);
    assert_eq!(redirect.header("location"), Some(base.as_str()));

    let page = http_request(addr, "GET", &base, &[], &[]);
    assert_eq!(page.status, 200);
    let page_text = page.text();
    assert_eq!(
        page.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(page.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(page.header("cache-control"), Some("no-store"));
    assert_eq!(page.header("x-frame-options"), Some("DENY"));
    let csp = page.header("content-security-policy").expect("CSP header");
    assert!(csp.contains("default-src 'none'"));
    assert!(csp.contains("connect-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(page_text.starts_with("<!DOCTYPE html>"));
    assert!(page_text.contains("Content-Security-Policy"));
    assert!(page_text.contains("Static-analysis warning:"));
    assert!(page_text.contains("Attached sidecars: none."));
    assert!(page_text.contains("CRYPTOSEC.SLITHER.REENTRANCY-ETH"));
    assert!(page_text.contains("class=\"review-form\""));
    assert!(page_text.contains("name=\"reviewer\""));
    assert!(page_text.contains("name=\"rationale\""));
    assert!(page_text.contains("name=\"evidence_refs\""));
    assert!(page_text.contains("id=\"filter-status\""));
    assert!(page_text.contains("id=\"filter-search\""));
    assert!(page_text.contains("api/decisions"));
    assert!(page_text.contains("&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;"));
    assert!(page_text.contains("Check &lt;b&gt;call ordering&lt;/b&gt; &amp; tests."));
    assert!(page_text.contains("tests/&lt;unsafe&gt;.t.sol"));
    assert!(!page_text.contains("<script>alert"));
    assert!(!page_text.contains("<b>call ordering</b>"));
    assert!(!page_text.contains("http://localhost"));
    assert!(!page_text.contains("https://"));

    let state = http_request(addr, "GET", &format!("{base}api/state"), &[], &[]);
    assert_eq!(state.status, 200);
    let state_json = state.json();
    assert_eq!(state_json["ok"], true);
    assert_eq!(
        state_json["manifest"]["audit_id"],
        initial_manifest.audit_id
    );
    assert_eq!(
        state_json["findings"]
            .as_array()
            .expect("findings array")
            .len(),
        2
    );

    let report = http_request(addr, "GET", &format!("{base}report"), &[], &[]);
    assert_eq!(report.status, 200);
    assert_eq!(
        report.header("content-disposition"),
        Some("attachment; filename=\"cryptosec-report.html\"")
    );
    let report_text = report.text();
    assert!(report_text.starts_with("<!DOCTYPE html>"));
    assert!(report_text.contains("CRYPTOSEC.SLITHER.REENTRANCY-ETH"));

    assert_eq!(
        http_request(addr, "GET", "/review/wrong-token/", &[], &[]).status,
        404
    );
    assert_eq!(
        http_request(addr, "GET", &format!("{base}missing"), &[], &[]).status,
        404
    );
    assert_eq!(http_request(addr, "PUT", &base, &[], &[]).status, 405);
    assert_eq!(
        http_request(addr, "GET", &base, &[("Host", "evil.example")], &[]).status,
        403
    );
    assert_eq!(
        http_request(
            addr,
            "POST",
            &format!("{base}api/decisions"),
            &[
                ("Content-Type", "application/json"),
                ("Origin", "http://evil.example")
            ],
            b"{}"
        )
        .status,
        403
    );

    let decision_body = serde_json::to_vec(&json!({
        "decisions": [{
            "finding_id": other_id,
            "status": "validated",
            "reviewer": "reviewer-two",
            "rationale": "Verified with a regression test.",
            "evidence_refs": ["tests/Other.t.sol"]
        }]
    }))
    .expect("decision body");
    let missing_token = http_request(
        addr,
        "POST",
        &format!("{base}api/decisions"),
        &[("Content-Type", "application/json")],
        &decision_body,
    );
    assert_eq!(missing_token.status, 403);
    let wrong_token = http_request(
        addr,
        "POST",
        &format!("{base}api/decisions"),
        &[
            ("Content-Type", "application/json"),
            ("X-CryptoSec-Token", &"0".repeat(64)),
        ],
        &decision_body,
    );
    assert_eq!(wrong_token.status, 403);
    let wrong_type = http_request(
        addr,
        "POST",
        &format!("{base}api/decisions"),
        &[
            ("Content-Type", "text/plain"),
            ("X-CryptoSec-Token", token.as_str()),
        ],
        &decision_body,
    );
    assert_eq!(wrong_type.status, 415);
    let malformed = http_request(
        addr,
        "POST",
        &format!("{base}api/decisions"),
        &[
            ("Content-Type", "application/json"),
            ("X-CryptoSec-Token", token.as_str()),
        ],
        b"not json",
    );
    assert_eq!(malformed.status, 400);
    assert_eq!(malformed.json()["ok"], false);
    let oversized_length = (256 * 1024 + 1).to_string();
    let oversized = http_request(
        addr,
        "POST",
        &format!("{base}api/decisions"),
        &[
            ("Content-Type", "application/json"),
            ("Content-Length", oversized_length.as_str()),
        ],
        &[],
    );
    assert_eq!(oversized.status, 413);

    let origin = format!("http://{addr}");
    let posted = http_request(
        addr,
        "POST",
        &format!("{base}api/decisions"),
        &[
            ("Content-Type", "application/json"),
            ("Origin", origin.as_str()),
            ("X-CryptoSec-Token", token.as_str()),
        ],
        &decision_body,
    );
    assert_eq!(posted.status, 200, "{}", posted.text());
    let posted_json = posted.json();
    assert_eq!(posted_json["ok"], true);
    assert_eq!(posted_json["applied"], 1);
    assert_eq!(posted_json["audit_id"], initial_manifest.audit_id);
    assert_eq!(posted_json["findings_summary"]["by_status"]["validated"], 1);

    let (manifest_after, findings_after) = load_audit_directory(&audit_dir).expect("updated audit");
    assert_eq!(manifest_after.audit_id, initial_manifest.audit_id);
    let validated = findings_after
        .iter()
        .find(|finding| finding["finding_id"] == other_id.as_str())
        .expect("validated finding");
    assert_eq!(validated["status"], "validated");
    assert_eq!(
        validated["extensions"]["cryptosec"]["triage"]["reviewer"],
        "reviewer-two"
    );
    let manual = validated["evidence"]
        .as_array()
        .expect("evidence")
        .iter()
        .find(|record| record["kind"] == "manual-review")
        .expect("manual review record");
    assert_eq!(manual["facts"]["reviewer"], "reviewer-two");
    assert_eq!(manual["facts"]["status"], "validated");
    let errors = pcara_export::schema_errors(FINDING_SCHEMA, validated).expect("schema compiles");
    assert!(errors.is_empty(), "invalid updated finding: {errors:?}");

    let findings_before_repeat = fs::read(audit_dir.join("findings.json")).expect("findings");
    let repeat = http_request(
        addr,
        "POST",
        &format!("{base}api/decisions"),
        &[
            ("Content-Type", "application/json"),
            ("X-CryptoSec-Token", token.as_str()),
        ],
        &decision_body,
    );
    assert_eq!(repeat.status, 200);
    assert_eq!(
        fs::read(audit_dir.join("findings.json")).expect("findings"),
        findings_before_repeat
    );

    let second_decision = serde_json::to_vec(&json!({
        "decisions": [{
            "finding_id": other_id,
            "status": "reproduced",
            "reviewer": "reviewer-three",
            "rationale": "Reproduced in isolated test harness.",
            "reviewed_at": "2026-12-15T18:00:00Z",
            "evidence_refs": ["tests/Other.repro.t.sol", "trace-001"]
        }]
    }))
    .expect("second decision body");
    let second_post = http_request(
        addr,
        "POST",
        &format!("{base}api/decisions"),
        &[
            ("Content-Type", "application/json; charset=utf-8"),
            ("X-CryptoSec-Token", token.as_str()),
        ],
        &second_decision,
    );
    assert_eq!(second_post.status, 200, "{}", second_post.text());
    let (_, findings_history) = load_audit_directory(&audit_dir).expect("history audit");
    let reproduced = findings_history
        .iter()
        .find(|finding| finding["finding_id"] == other_id.as_str())
        .expect("reproduced finding");
    assert_eq!(reproduced["status"], "reproduced");
    let manual_reviews: Vec<&Value> = reproduced["evidence"]
        .as_array()
        .expect("evidence")
        .iter()
        .filter(|record| record["kind"] == "manual-review")
        .collect();
    assert_eq!(manual_reviews.len(), 2);
    assert_eq!(manual_reviews[0]["facts"]["reviewer"], "reviewer-two");
    assert_eq!(manual_reviews[1]["facts"]["reviewer"], "reviewer-three");
    assert_eq!(
        reproduced["extensions"]["cryptosec"]["triage"]["reviewer"],
        "reviewer-three"
    );

    let invalid_finding = serde_json::to_vec(&json!({
        "decisions": [{
            "finding_id": format!("finding:sha256:{}", "0".repeat(64)),
            "status": "validated",
            "reviewer": "reviewer",
            "rationale": "unknown finding"
        }]
    }))
    .expect("invalid finding body");
    let unknown = http_request(
        addr,
        "POST",
        &format!("{base}api/decisions"),
        &[
            ("Content-Type", "application/json"),
            ("X-CryptoSec-Token", token.as_str()),
        ],
        &invalid_finding,
    );
    assert_eq!(unknown.status, 400);
    assert!(unknown.json()["error"]
        .as_str()
        .expect("error string")
        .contains("unknown finding_id"));

    let refreshed_page = http_request(addr, "GET", &base, &[], &[]);
    let refreshed_text = refreshed_page.text();
    assert!(refreshed_text.contains("reviewer-three"));
    assert!(refreshed_text.contains("reproduced"));
    assert!(refreshed_text.contains("Reproduced in isolated test harness."));

    stop.store(true, Ordering::SeqCst);
    let server_result = handle.join().expect("server thread join");
    server_result.expect("server shutdown clean");
}

#[test]
fn review_page_lists_attached_sidecars() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = fixture_path("cryptosec-evm-basic");
    let scan_result = scan(&root, &ScanConfig::default()).expect("fixture scan");
    let metadata_root = fixture_path("cryptosec-evm-metadata");
    let dependencies = collect_dependency_metadata(&metadata_root)
        .expect("dependency metadata")
        .json
        .into_bytes();
    let forge_bytes = fixture_bytes("cryptosec-evm-metadata/forge-test.json");
    let test_results = normalize_forge_test_results("forge-test.json", &forge_bytes, Some("0.2.0"))
        .expect("test results")
        .json
        .into_bytes();
    let input = AnalyzerInput {
        format: InputFormat::SlitherJson,
        file_name: "slither.json".to_string(),
        bytes: fixture_bytes("cryptosec-evm-basic/slither.json"),
        tool_version: Some("0.11.5".to_string()),
    };
    let product = build_audit_with_options(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[input],
        &AuditOptions {
            dependencies_sidecar: Some(dependencies.clone()),
            test_results_sidecar: Some(test_results.clone()),
            ..AuditOptions::default()
        },
    )
    .expect("audit with sidecars builds");
    let audit_dir = temp.path().join("audit");
    write_audit(&audit_dir, &product, true).expect("write audit");

    let server = ReviewServer::bind(&audit_dir, IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        .expect("bind review server");
    let addr = server.local_addr();
    let url = server.url();
    let token = url
        .strip_prefix(&format!("http://{addr}/review/"))
        .expect("url prefix")
        .trim_end_matches('/')
        .to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let handle = thread::spawn(move || server.serve_with_shutdown(stop_thread));
    let base = format!("/review/{token}/");

    let page = http_request(addr, "GET", &base, &[], &[]);
    assert_eq!(page.status, 200);
    let text = page.text();
    assert!(text.contains("Attached sidecars:"));
    assert!(text.contains(
        "dependency metadata `dependencies.json` (6 declared dependencies, 3 remappings, 0 warnings)"
    ));
    assert!(text.contains(
        "recorded test results `test-results.json` (forge@0.2.0: 3 tests, 1 passed, 1 failed, 1 skipped, 0 warnings)"
    ));
    assert!(text.contains("did not execute tests or repository code"));

    let report = http_request(addr, "GET", &format!("{base}report"), &[], &[]);
    assert_eq!(report.status, 200);
    let report_text = report.text();
    assert!(report_text.contains("Dependency metadata: attached"));
    assert!(report_text.contains("Recorded test results: attached"));

    stop.store(true, Ordering::SeqCst);
    handle
        .join()
        .expect("server thread join")
        .expect("server shutdown clean");
    assert_eq!(
        fs::read(audit_dir.join("dependencies.json")).expect("dependencies sidecar"),
        dependencies
    );
    assert_eq!(
        fs::read(audit_dir.join("test-results.json")).expect("test results sidecar"),
        test_results
    );
}
