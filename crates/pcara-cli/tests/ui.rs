use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::Value;

fn pcara_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pcara")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

fn fixture(name: &str) -> PathBuf {
    repo_root()
        .join("fixtures")
        .join(name)
        .canonicalize()
        .expect("fixture path")
}

fn run_pcara(args: &[&std::ffi::OsStr]) -> std::process::Output {
    Command::new(pcara_bin())
        .args(args)
        .output()
        .expect("run pcara")
}

struct UiProcess {
    child: Child,
    url: String,
    addr: SocketAddr,
    token_prefix: String,
}

impl UiProcess {
    fn start(args: &[&std::ffi::OsStr], config_dir: &Path) -> Self {
        let mut command = Command::new(pcara_bin());
        command
            .arg("ui")
            .args(args)
            .arg("--json")
            .env("PCARA_CONFIG_DIR", config_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().expect("spawn pcara ui");
        let stdout = child.stdout.take().expect("ui stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read ui url line");
        let info: Value = serde_json::from_str(&line).expect("ui url JSON");
        assert_eq!(info["ok"], true, "{info}");
        assert_eq!(info["read_only"], true, "{info}");
        let url = info["url"].as_str().expect("ui url").to_string();
        let rest = url.strip_prefix("http://").expect("http url");
        let (authority, path) = rest.split_once('/').expect("url path");
        let addr: SocketAddr = authority.parse().expect("ui address");
        assert!(addr.ip().is_loopback(), "ui must bind loopback: {addr}");
        let token_prefix = format!("/{path}");
        Self {
            child,
            url,
            addr,
            token_prefix,
        }
    }

    fn get(&self, suffix: &str) -> HttpResponse {
        http_request(
            self.addr,
            "GET",
            &format!("{}{}", self.token_prefix, suffix),
        )
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for UiProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct HttpResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

fn http_request(addr: SocketAddr, method: &str, target: &str) -> HttpResponse {
    http_request_full(addr, method, target, &[], &[])
}

fn http_request_full(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).expect("connect ui");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let mut request =
        format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    if !body.is_empty() {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    let mut request_bytes = request.into_bytes();
    request_bytes.extend_from_slice(body);
    stream
        .write_all(&request_bytes)
        .expect("write http request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read http response");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .expect("http response has headers and body");
    let mut lines = head.lines();
    let status_line = lines.next().expect("status line");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse::<u16>()
        .expect("numeric status code");
    let headers = lines
        .filter_map(|line| {
            line.split_once(':')
                .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_string()))
        })
        .collect();
    HttpResponse {
        status,
        headers,
        body: body.to_string(),
    }
}

fn assert_common_headers(response: &HttpResponse) {
    let csp = response
        .headers
        .get("content-security-policy")
        .expect("CSP header");
    assert!(csp.contains("default-src 'none'"), "{csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert_eq!(
        response
            .headers
            .get("x-content-type-options")
            .map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(
        response.headers.get("x-frame-options").map(String::as_str),
        Some("DENY")
    );
    assert_eq!(
        response.headers.get("referrer-policy").map(String::as_str),
        Some("no-referrer")
    );
    assert_eq!(
        response.headers.get("cache-control").map(String::as_str),
        Some("no-store")
    );
}

#[test]
fn ui_serves_read_only_dashboard_pages_with_security_headers() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = fixture("rust-crypto");
    let export_dir = temp.path().join("export");
    let audit_dir = temp.path().join("audit");

    let check = run_pcara(&[
        "check".as_ref(),
        root.as_os_str(),
        "--output".as_ref(),
        export_dir.as_os_str(),
        "--allow-partial".as_ref(),
        "--force".as_ref(),
    ]);
    assert!(
        check.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&check.stderr)
    );
    let audit = run_pcara(&[
        "cryptosec".as_ref(),
        "audit".as_ref(),
        root.as_os_str(),
        "--sarif".as_ref(),
        export_dir.join("findings.sarif").as_os_str(),
        "--output".as_ref(),
        audit_dir.as_os_str(),
        "--allow-partial".as_ref(),
        "--force".as_ref(),
    ]);
    assert!(
        audit.status.success(),
        "audit failed: {}",
        String::from_utf8_lossy(&audit.stderr)
    );
    let report = run_pcara(&[
        "cryptosec".as_ref(),
        "report".as_ref(),
        audit_dir.as_os_str(),
        "--format".as_ref(),
        "html".as_ref(),
        "--output".as_ref(),
        audit_dir.join("report.html").as_os_str(),
    ]);
    assert!(
        report.status.success(),
        "report failed: {}",
        String::from_utf8_lossy(&report.stderr)
    );

    let config_dir = temp.path().join("config");
    let mut ui = UiProcess::start(
        &[
            root.as_os_str(),
            "--export".as_ref(),
            export_dir.as_os_str(),
            "--audit".as_ref(),
            audit_dir.as_os_str(),
        ],
        &config_dir,
    );
    assert!(ui.url.starts_with("http://127.0.0.1:"), "{}", ui.url);

    let overview = ui.get("");
    assert_eq!(overview.status, 200);
    assert_common_headers(&overview);
    assert!(overview.body.contains("PCARA"));
    assert!(overview.body.contains("Overview"));
    assert!(overview.body.contains("rust-crypto"));
    assert!(overview.body.contains("Findings"));
    assert!(
        !overview.body.contains("<script"),
        "no scripts in dashboard pages"
    );
    assert!(!overview.body.contains("http://") && !overview.body.contains("https://"));

    let findings = ui.get("findings");
    assert_eq!(findings.status, 200);
    assert_common_headers(&findings);
    assert!(findings.body.contains("Findings"));
    assert!(findings.body.contains("Coverage"));
    assert!(findings.body.contains("PQC-INV-001"));
    assert!(findings.body.contains("Not checked:"));

    let cryptosec = ui.get("cryptosec");
    assert_eq!(cryptosec.status, 200);
    assert_common_headers(&cryptosec);
    assert!(cryptosec.body.contains("CryptoSec"));
    assert!(cryptosec.body.contains("Audit ID"));
    assert!(cryptosec.body.contains("CBOM"));
    assert!(cryptosec.body.contains("cryptographic inventory"));
    assert!(cryptosec.body.contains("Open full HTML report"));
    assert!(cryptosec.body.contains("PQC-INV-001"));

    let report_page = ui.get("cryptosec/report");
    assert_eq!(report_page.status, 200);
    assert_common_headers(&report_page);
    assert!(
        report_page.body.contains("<!doctype html>")
            || report_page.body.contains("<!DOCTYPE html>")
    );

    let ai = ui.get("ai");
    assert_eq!(ai.status, 200);
    assert_common_headers(&ai);
    assert!(ai.body.contains("AI status"));
    assert!(ai.body.contains("opencodego"));
    assert!(ai.body.contains("deepseek-v4.1-flash"));
    assert!(ai.body.contains("no network calls were made"));

    let settings = ui.get("settings");
    assert_eq!(settings.status, 200);
    assert_common_headers(&settings);
    assert!(settings.body.contains("Settings"));
    assert!(settings.body.contains("API keys"));
    assert!(settings.body.contains("read-only"));
    assert!(settings.body.contains("Security"));
    assert!(settings.body.contains("127.0.0.1"));

    let missing = ui.get("no-such-page");
    assert_eq!(missing.status, 404);
    assert_common_headers(&missing);

    let wrong_token = http_request(ui.addr, "GET", "/ui/not-the-token/");
    assert_eq!(wrong_token.status, 404);
    let post = http_request(ui.addr, "POST", &ui.token_prefix);
    assert_eq!(post.status, 405);
    assert_eq!(post.headers.get("allow").map(String::as_str), Some("GET"));
    let redirect = http_request(ui.addr, "GET", ui.token_prefix.trim_end_matches('/'));
    assert_eq!(redirect.status, 302);
    assert_eq!(
        redirect.headers.get("location").map(String::as_str),
        Some(ui.token_prefix.as_str())
    );

    ui.stop();
}

#[test]
fn ui_shows_honest_empty_states_and_rejects_non_loopback_options() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path();
    let config_dir = temp.path().join("config");
    let mut ui = UiProcess::start(&[root.as_os_str()], &config_dir);
    let overview = ui.get("");
    assert_eq!(overview.status, 200);
    assert_common_headers(&overview);
    assert!(overview.body.contains("No PCARA export found"));
    let findings = ui.get("findings");
    assert!(findings.body.contains("No check export found"));
    let cryptosec = ui.get("cryptosec");
    assert!(cryptosec.body.contains("No CryptoSec audit configured"));
    ui.stop();

    let missing = root.join("does-not-exist");
    let bad = run_pcara(&[
        "ui".as_ref(),
        root.as_os_str(),
        "--export".as_ref(),
        missing.as_os_str(),
    ]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("cannot resolve export directory"));
}

#[test]
fn ui_settings_save_and_clear_api_keys_without_echoing_them() {
    let temp = tempfile::tempdir().expect("temp dir");
    let config_dir = temp.path().join("config");
    let mut ui = UiProcess::start(&[temp.path().as_os_str()], &config_dir);

    let settings = ui.get("settings");
    assert_eq!(settings.status, 200);
    assert_common_headers(&settings);
    assert!(settings
        .headers
        .get("content-security-policy")
        .is_some_and(|csp| csp.contains("form-action 'self'")));
    assert!(settings.body.contains("API keys"));
    assert!(settings.body.contains("OPENCODE_API_KEY"));
    assert!(settings.body.contains("Enter API key"));
    assert!(settings.body.contains("not configured"));

    let target = format!("{}settings/keys", ui.token_prefix);
    let origin = format!("http://{}", ui.addr);
    let form_headers = [
        ("Content-Type", "application/x-www-form-urlencoded"),
        ("Origin", origin.as_str()),
    ];
    let key = "oc_sk_test_ui_key_1234567890";
    let save_body = format!("action=save&key_name=OPENCODE_API_KEY&key_value={key}");
    let save = http_request_full(
        ui.addr,
        "POST",
        &target,
        &form_headers,
        save_body.as_bytes(),
    );
    assert_eq!(save.status, 303);
    let saved_location = format!("{}settings?saved=1", ui.token_prefix);
    assert_eq!(
        save.headers.get("location").map(String::as_str),
        Some(saved_location.as_str())
    );

    let saved = ui.get("settings?saved=1");
    assert_eq!(saved.status, 200);
    assert!(saved.body.contains("API key saved locally"));
    assert!(!saved.body.contains(key), "saved key must not be echoed");
    assert!(saved.body.contains("saved locally"));
    assert!(saved.body.contains("Clear saved"));

    let credentials =
        fs::read_to_string(config_dir.join("credentials.json")).expect("credentials file");
    let parsed: Value = serde_json::from_str(&credentials).expect("credentials JSON");
    assert_eq!(parsed["api_keys"]["OPENCODE_API_KEY"], key);

    let ai = ui.get("ai");
    assert_eq!(ai.status, 200);
    assert!(ai.body.contains("configured"));
    assert!(ai.body.contains("OpenCode Go") || ai.body.contains("opencodego"));
    assert!(!ai.body.contains(key), "AI page must not echo the key");

    let status_output = Command::new(pcara_bin())
        .args(["ai", "status", "--json"])
        .env("PCARA_CONFIG_DIR", &config_dir)
        .output()
        .expect("ai status");
    assert!(status_output.status.success());
    let status: Value = serde_json::from_slice(&status_output.stdout).expect("ai status JSON");
    assert_eq!(status["providers"]["opencodego"], true);
    assert_eq!(status["provider_configured"], true);
    assert!(!String::from_utf8_lossy(&status_output.stdout).contains(key));

    let evil_headers = [
        ("Content-Type", "application/x-www-form-urlencoded"),
        ("Origin", "http://evil.example"),
    ];
    let rejected = http_request_full(
        ui.addr,
        "POST",
        &target,
        &evil_headers,
        save_body.as_bytes(),
    );
    assert_eq!(rejected.status, 403);
    let null_cross_site_headers = [
        ("Content-Type", "application/x-www-form-urlencoded"),
        ("Origin", "null"),
    ];
    let rejected_null = http_request_full(
        ui.addr,
        "POST",
        &target,
        &null_cross_site_headers,
        save_body.as_bytes(),
    );
    assert_eq!(rejected_null.status, 403);
    let null_same_origin_headers = [
        ("Content-Type", "application/x-www-form-urlencoded"),
        ("Origin", "null"),
        ("Sec-Fetch-Site", "same-origin"),
    ];
    let accepted_null = http_request_full(
        ui.addr,
        "POST",
        &target,
        &null_same_origin_headers,
        save_body.as_bytes(),
    );
    assert_eq!(accepted_null.status, 303);

    let clear = http_request_full(
        ui.addr,
        "POST",
        &target,
        &form_headers,
        b"action=clear&key_name=OPENCODE_API_KEY",
    );
    assert_eq!(clear.status, 303);
    let cleared_location = format!("{}settings?cleared=1", ui.token_prefix);
    assert_eq!(
        clear.headers.get("location").map(String::as_str),
        Some(cleared_location.as_str())
    );
    let cleared = ui.get("settings?cleared=1");
    assert_eq!(cleared.status, 200);
    assert!(cleared.body.contains("Saved API key cleared"));
    assert!(!cleared.body.contains(key));
    assert!(!cleared.body.contains("Clear saved"));
    let credentials =
        fs::read_to_string(config_dir.join("credentials.json")).expect("credentials file");
    let parsed: Value = serde_json::from_str(&credentials).expect("credentials JSON");
    assert!(
        parsed["api_keys"].get("OPENCODE_API_KEY").is_none(),
        "{parsed}"
    );
    let status_output = Command::new(pcara_bin())
        .args(["ai", "status", "--json"])
        .env("PCARA_CONFIG_DIR", &config_dir)
        .output()
        .expect("ai status after clear");
    let status: Value = serde_json::from_slice(&status_output.stdout).expect("ai status JSON");
    assert_eq!(status["providers"]["opencodego"], false);
    assert_eq!(status["provider_configured"], false);

    ui.stop();
}
