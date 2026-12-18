//! Local, loopback-only interactive triage review server.
//!
//! The server is an optional CryptoSec module feature. It serves a
//! self-contained review page and JSON API bound to a loopback address,
//! protected by a random per-session URL token (and an explicit request header
//! on mutations). Mutations reuse the existing manual-review triage path:
//! decisions append `manual-review` evidence, preserve prior history and
//! rebuild deterministic audit artifacts in place. It never executes
//! repository/analyzer code and never exposes external assets or network
//! dependencies.

use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

use crate::report::{html_escape, review_progress};
use crate::types::AuditManifest;
use crate::CryptoSecError;
use crate::{apply_triage, load_audit_directory, parse_triage_decisions, render_html, write_audit};

const MAX_REQUEST_HEAD_BYTES: usize = 16 * 1024;
const MAX_REQUEST_BODY_BYTES: usize = 256 * 1024;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(5);
const REVIEW_STATUSES: [&str; 7] = [
    "candidate",
    "needs-review",
    "reproduced",
    "validated",
    "resolved",
    "false-positive",
    "accepted-risk",
];

/// A bound local review server. Call [`ReviewServer::serve`] (or
/// [`ReviewServer::serve_with_shutdown`]) to start accepting connections.
pub struct ReviewServer {
    listener: TcpListener,
    addr: SocketAddr,
    token: String,
    audit_dir: PathBuf,
    audit_id: String,
}

impl std::fmt::Debug for ReviewServer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReviewServer")
            .field("addr", &self.addr)
            .field("token", &"<redacted>")
            .field("audit_dir", &self.audit_dir)
            .field("audit_id", &self.audit_id)
            .finish()
    }
}

impl ReviewServer {
    /// Bind a local review server for a validated audit directory. Only
    /// loopback addresses (`127.0.0.0/8`, `::1`) are accepted. Port `0` asks
    /// the OS for an ephemeral port.
    pub fn bind(audit_dir: &Path, bind_addr: IpAddr, port: u16) -> Result<Self, CryptoSecError> {
        if !bind_addr.is_loopback() {
            return Err(CryptoSecError::Review(
                "review server only binds to loopback addresses (127.0.0.1 or ::1)".to_string(),
            ));
        }
        let audit_dir = audit_dir
            .canonicalize()
            .map_err(|error| crate::io_error(audit_dir, error))?;
        if !audit_dir.is_dir() {
            return Err(CryptoSecError::InvalidAudit(format!(
                "{} is not a directory",
                audit_dir.display()
            )));
        }
        let (manifest, _) = load_audit_directory(&audit_dir)?;
        let listener = TcpListener::bind(SocketAddr::new(bind_addr, port)).map_err(|error| {
            CryptoSecError::Review(format!(
                "could not bind review server on {}:{port}: {error}",
                bind_addr
            ))
        })?;
        let addr = listener.local_addr().map_err(|error| {
            CryptoSecError::Review(format!("could not read bound address: {error}"))
        })?;
        let mut random = [0u8; 32];
        getrandom::fill(&mut random).map_err(|error| {
            CryptoSecError::Review(format!("secure random generation failed: {error}"))
        })?;
        let token = hex::encode(random);
        random.fill(0);
        Ok(Self {
            listener,
            addr,
            token,
            audit_dir,
            audit_id: manifest.audit_id,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Loopback URL containing the per-session bearer token.
    pub fn url(&self) -> String {
        format!("http://{}/review/{}/", self.addr, self.token)
    }

    pub fn audit_id(&self) -> &str {
        &self.audit_id
    }

    pub fn audit_dir(&self) -> &Path {
        &self.audit_dir
    }

    /// Run until the process is interrupted.
    pub fn serve(self) -> Result<(), CryptoSecError> {
        let shutdown = Arc::new(AtomicBool::new(false));
        self.serve_with_shutdown(shutdown)
    }

    /// Run until `shutdown` is set. Useful for embedding and tests.
    pub fn serve_with_shutdown(self, shutdown: Arc<AtomicBool>) -> Result<(), CryptoSecError> {
        self.listener.set_nonblocking(true).map_err(|error| {
            CryptoSecError::Review(format!("could not configure review listener: {error}"))
        })?;
        let state = Arc::new(ReviewState {
            audit_dir: self.audit_dir,
            addr: self.addr,
            token: self.token,
            mutation_lock: Mutex::new(()),
        });
        while !shutdown.load(Ordering::SeqCst) {
            match self.listener.accept() {
                Ok((stream, _peer)) => {
                    let _ = handle_connection(stream, &state);
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(POLL_INTERVAL);
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => {
                    return Err(CryptoSecError::Review(format!(
                        "could not accept review connection: {error}"
                    )));
                }
            }
        }
        Ok(())
    }
}

struct ReviewState {
    audit_dir: PathBuf,
    addr: SocketAddr,
    token: String,
    mutation_lock: Mutex<()>,
}

struct HttpRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

struct HttpResponse {
    status: u16,
    content_type: &'static str,
    extra_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn ok(content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            content_type,
            extra_headers: Vec::new(),
            body: body.into(),
        }
    }

    fn with_header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.to_string(), value.into()));
        self
    }

    fn json(status: u16, value: &Value) -> Self {
        let mut body = serde_json::to_vec_pretty(value).unwrap_or_else(|_| {
            b"{\"ok\":false,\"error\":\"could not serialize response\"}".to_vec()
        });
        body.push(b'\n');
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            extra_headers: Vec::new(),
            body,
        }
    }

    fn error(status: u16, message: impl Into<String>) -> Self {
        Self::json(status, &json!({"ok": false, "error": message.into()}))
    }

    fn html(body: String, content_security_policy: &'static str) -> Self {
        Self::ok("text/html; charset=utf-8", body.into_bytes())
            .with_header("Content-Security-Policy", content_security_policy)
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        302 => "Found",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        417 => "Expectation Failed",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        _ => "Error",
    }
}

fn response_bytes(response: HttpResponse) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n",
        response.status,
        reason_phrase(response.status)
    );
    let _ = write!(head, "Content-Type: {}\r\n", response.content_type);
    let _ = write!(head, "Content-Length: {}\r\n", response.body.len());
    head.push_str("Connection: close\r\n");
    head.push_str("Cache-Control: no-store\r\n");
    head.push_str("X-Content-Type-Options: nosniff\r\n");
    head.push_str("Referrer-Policy: no-referrer\r\n");
    head.push_str("X-Frame-Options: DENY\r\n");
    for (name, value) in response.extra_headers {
        let _ = write!(head, "{name}: {value}\r\n");
    }
    head.push_str("\r\n");
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(&response.body);
    bytes
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, (u16, String)> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(position) = find_header_end(&buffer) {
            break position;
        }
        if buffer.len() > MAX_REQUEST_HEAD_BYTES {
            return Err((
                431,
                "request headers exceed the maximum allowed size".to_string(),
            ));
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err((400, "connection closed before request headers".to_string())),
            Ok(count) => buffer.extend_from_slice(&chunk[..count]),
            Err(error) => return Err((400, format!("could not read request: {error}"))),
        }
    };
    if head_end > MAX_REQUEST_HEAD_BYTES {
        return Err((
            431,
            "request headers exceed the maximum allowed size".to_string(),
        ));
    }
    let head = std::str::from_utf8(&buffer[..head_end])
        .map_err(|_| (400, "request headers are not valid UTF-8".to_string()))?;
    let mut lines = head.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| (400, "missing request line".to_string()))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| (400, "missing request method".to_string()))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| (400, "missing request target".to_string()))?
        .to_string();
    let version = parts
        .next()
        .ok_or_else(|| (400, "missing HTTP version".to_string()))?;
    if parts.next().is_some()
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || !target.starts_with('/')
        || method.is_empty()
        || method.len() > 16
    {
        return Err((400, "malformed request line".to_string()));
    }
    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err((400, "obsolete folded headers are not supported".to_string()));
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| (400, "malformed request header".to_string()))?;
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err((400, "invalid request header name".to_string()));
        }
        let value = value.trim().to_string();
        if headers.len() >= 64 {
            return Err((431, "too many request headers".to_string()));
        }
        match name.as_str() {
            "transfer-encoding" => {
                return Err((
                    400,
                    "Transfer-Encoding is not supported; send Content-Length".to_string(),
                ));
            }
            "content-length" => {
                let parsed = value
                    .parse::<usize>()
                    .map_err(|_| (400, "invalid Content-Length".to_string()))?;
                if parsed > MAX_REQUEST_BODY_BYTES {
                    return Err((
                        413,
                        "request body exceeds the maximum allowed size".to_string(),
                    ));
                }
                if content_length.is_some() {
                    return Err((400, "duplicate Content-Length header".to_string()));
                }
                content_length = Some(parsed);
            }
            "expect" => {
                return Err((417, "Expect request header is not supported".to_string()));
            }
            _ => {}
        }
        headers.push((name, value));
    }
    let body_start = head_end + 4;
    let length = content_length.unwrap_or(0);
    if buffer.len().saturating_sub(body_start) > length {
        return Err((400, "unexpected bytes after request body".to_string()));
    }
    let mut body = buffer[body_start..].to_vec();
    while body.len() < length {
        let remaining = length - body.len();
        let mut extra = vec![0u8; remaining.min(4096)];
        match stream.read(&mut extra) {
            Ok(0) => return Err((400, "request body ended early".to_string())),
            Ok(count) => body.extend_from_slice(&extra[..count]),
            Err(error) => return Err((400, format!("could not read request body: {error}"))),
        }
    }
    if body.len() > MAX_REQUEST_BODY_BYTES {
        return Err((
            413,
            "request body exceeds the maximum allowed size".to_string(),
        ));
    }
    Ok(HttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn write_response(stream: &mut TcpStream, response: HttpResponse) {
    let bytes = response_bytes(response);
    let _ = stream.write_all(&bytes);
    let _ = stream.flush();
}

fn accepted_hosts(addr: SocketAddr) -> Vec<String> {
    let mut hosts = vec![addr.to_string()];
    if addr.port() == 80 {
        if let Some((host, _)) = addr.to_string().rsplit_once(':') {
            hosts.push(host.to_string());
        }
    }
    hosts
}

fn handle_connection(mut stream: TcpStream, state: &ReviewState) -> Result<(), CryptoSecError> {
    let _ = stream.set_read_timeout(Some(CONNECTION_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CONNECTION_TIMEOUT));
    let request = match read_request(&mut stream) {
        Ok(request) => request,
        Err((status, message)) => {
            write_response(&mut stream, HttpResponse::error(status, message));
            return Ok(());
        }
    };
    let host_ok = request.header("host").is_some_and(|host| {
        accepted_hosts(state.addr)
            .iter()
            .any(|expected| expected == host)
    });
    if !host_ok {
        write_response(
            &mut stream,
            HttpResponse::error(403, "Host header does not match the bound review address"),
        );
        return Ok(());
    }
    if let Some(origin) = request.header("origin") {
        let accepted = accepted_hosts(state.addr)
            .into_iter()
            .map(|host| format!("http://{host}"))
            .collect::<Vec<_>>();
        if !accepted.iter().any(|expected| expected == origin) {
            write_response(
                &mut stream,
                HttpResponse::error(403, "cross-origin review requests are refused"),
            );
            return Ok(());
        }
    }
    let response = route_request(&request, state);
    write_response(&mut stream, response);
    Ok(())
}

fn route_request(request: &HttpRequest, state: &ReviewState) -> HttpResponse {
    let path = request
        .target
        .split_once('?')
        .map_or(request.target.as_str(), |(path, _)| path);
    let token_prefix = format!("/review/{}/", state.token);
    let token_redirect = format!("/review/{}", state.token);
    if request.method == "GET" && path == token_redirect {
        return HttpResponse {
            status: 302,
            content_type: "text/plain; charset=utf-8",
            extra_headers: vec![("Location".to_string(), token_prefix)],
            body: b"Redirecting to local review UI\n".to_vec(),
        };
    }
    let Some(suffix) = path.strip_prefix(&token_prefix) else {
        return HttpResponse::error(404, "not found");
    };
    match (request.method.as_str(), suffix) {
        ("GET", "") => match load_audit_directory(&state.audit_dir) {
            Ok((manifest, findings)) => HttpResponse::html(
                render_review_html(&manifest, &findings, &state.token),
                REVIEW_CSP,
            ),
            Err(error) => HttpResponse::error(500, format!("could not load audit: {error}")),
        },
        ("GET", "api/state") => match load_audit_directory(&state.audit_dir) {
            Ok((manifest, findings)) => HttpResponse::json(
                200,
                &json!({"ok": true, "manifest": manifest, "findings": findings}),
            ),
            Err(error) => HttpResponse::error(500, format!("could not load audit: {error}")),
        },
        ("GET", "report") => match load_audit_directory(&state.audit_dir) {
            Ok((manifest, findings)) => {
                HttpResponse::html(render_html(&manifest, &findings), REPORT_CSP).with_header(
                    "Content-Disposition",
                    "attachment; filename=\"cryptosec-report.html\"",
                )
            }
            Err(error) => HttpResponse::error(500, format!("could not load audit: {error}")),
        },
        ("POST", "api/decisions") => handle_post_decisions(request, state),
        (_, "") | (_, "api/state") | (_, "report") | (_, "api/decisions") => {
            HttpResponse::error(405, "method not allowed")
        }
        _ => HttpResponse::error(404, "not found"),
    }
}

fn handle_post_decisions(request: &HttpRequest, state: &ReviewState) -> HttpResponse {
    let header_token = request.header("x-cryptosec-token");
    if header_token != Some(state.token.as_str()) {
        return HttpResponse::error(403, "missing or invalid X-CryptoSec-Token header");
    }
    let content_type = request
        .header("content-type")
        .and_then(|value| value.split(';').next())
        .map(|value| value.trim().to_ascii_lowercase());
    if content_type.as_deref() != Some("application/json") {
        return HttpResponse::error(415, "Content-Type must be application/json");
    }
    let decisions = match parse_triage_decisions(&request.body) {
        Ok(decisions) => decisions,
        Err(error) => return HttpResponse::error(400, error.to_string()),
    };
    let _guard = match state.mutation_lock.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let (manifest, findings) = match load_audit_directory(&state.audit_dir) {
        Ok(loaded) => loaded,
        Err(error) => return HttpResponse::error(500, format!("could not load audit: {error}")),
    };
    let product = match apply_triage(&manifest, findings, &decisions) {
        Ok(product) => product,
        Err(CryptoSecError::InvalidTriage(message)) => return HttpResponse::error(400, message),
        Err(error) => return HttpResponse::error(500, error.to_string()),
    };
    if let Err(error) = write_audit(&state.audit_dir, &product, true) {
        return HttpResponse::error(500, format!("could not save triage decisions: {error}"));
    }
    HttpResponse::json(
        200,
        &json!({
            "ok": true,
            "applied": decisions.len(),
            "audit_id": product.manifest.audit_id,
            "findings_summary": product.manifest.findings_summary,
            "artifacts": product.manifest.artifacts,
        }),
    )
}

const REVIEW_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";
const REPORT_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";

const REVIEW_STYLE: &str = r#"
:root { color-scheme: light dark; font-family: system-ui, sans-serif; }
body { margin: 0; padding: 1.5rem; background: #f7f8fa; color: #1b1f24; }
main { max-width: 1100px; margin: 0 auto; }
h1, h2, h3 { line-height: 1.25; }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
code { background: #eef1f5; padding: 0.1rem 0.25rem; border-radius: 4px; word-break: break-word; }
pre { background: #eef1f5; padding: 0.75rem; border-radius: 6px; overflow: auto; }
.warning { border-left: 5px solid #b3261e; background: #fff1f0; padding: 0.9rem 1rem; margin: 1rem 0; }
.muted { color: #5c6670; }
.card, .finding { background: #fff; border: 1px solid #d8dee6; border-radius: 8px; padding: 1rem; margin: 1rem 0; }
.toolbar { display: flex; flex-wrap: wrap; gap: 0.75rem; align-items: end; margin: 1rem 0; }
.toolbar label { display: flex; flex-direction: column; gap: 0.25rem; font-size: 0.85rem; }
input, select, textarea, button { font: inherit; }
input, select, textarea { padding: 0.4rem 0.5rem; border: 1px solid #b7c0cc; border-radius: 5px; background: #fff; color: #1b1f24; }
textarea { width: 100%; box-sizing: border-box; }
button { padding: 0.5rem 0.8rem; border: 1px solid #1f5fa8; border-radius: 5px; background: #1f5fa8; color: #fff; cursor: pointer; }
button:disabled { opacity: 0.6; cursor: default; }
.badges { display: flex; flex-wrap: wrap; gap: 0.4rem; margin: 0.5rem 0; }
.badge { display: inline-block; font-size: 0.8rem; padding: 0.15rem 0.45rem; border-radius: 999px; border: 1px solid #b7c0cc; background: #f2f5f9; }
.finding h3 { margin-top: 0; }
.review-form { border-top: 1px dashed #c7d0dc; margin-top: 1rem; padding-top: 1rem; display: grid; gap: 0.6rem; }
.review-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 0.75rem; }
.form-status { font-size: 0.9rem; color: #5c6670; }
a { color: #1f5fa8; }
@media (prefers-color-scheme: dark) {
  body { background: #11161c; color: #e6edf3; }
  .warning { background: #3a1715; color: #ffd9d5; }
  .card, .finding { background: #161d25; border-color: #2c3845; }
  code, pre { background: #202a35; }
  input, select, textarea { background: #11161c; color: #e6edf3; border-color: #3b4a5a; }
  .badge { background: #202a35; border-color: #3b4a5a; }
  .muted, .form-status { color: #9aa7b4; }
  a { color: #7db7ff; }
}
"#;

const REVIEW_SCRIPT: &str = r#"
(function () {
  var tokenMeta = document.querySelector('meta[name="cryptosec-token"]');
  var baseMeta = document.querySelector('meta[name="cryptosec-base"]');
  if (!tokenMeta || !baseMeta) { return; }
  var token = tokenMeta.getAttribute('content');
  var base = baseMeta.getAttribute('content');
  var search = document.getElementById('filter-search');
  var statusFilter = document.getElementById('filter-status');
  var severityFilter = document.getElementById('filter-severity');
  var findings = Array.prototype.slice.call(document.querySelectorAll('.finding'));

  function applyFilters() {
    var query = (search && search.value || '').trim().toLowerCase();
    var status = statusFilter ? statusFilter.value : '';
    var severity = severityFilter ? severityFilter.value : '';
    findings.forEach(function (article) {
      var visible = true;
      if (status && article.getAttribute('data-status') !== status) { visible = false; }
      if (severity && article.getAttribute('data-severity') !== severity) { visible = false; }
      if (query && article.textContent.toLowerCase().indexOf(query) === -1) { visible = false; }
      article.style.display = visible ? '' : 'none';
    });
  }
  if (search) { search.addEventListener('input', applyFilters); }
  if (statusFilter) { statusFilter.addEventListener('change', applyFilters); }
  if (severityFilter) { severityFilter.addEventListener('change', applyFilters); }

  try {
    var lastReviewer = localStorage.getItem('cryptosec-reviewer');
    if (lastReviewer) {
      Array.prototype.forEach.call(document.querySelectorAll('input[name="reviewer"]'), function (input) {
        if (!input.value) { input.value = lastReviewer; }
      });
    }
  } catch (ignored) {}

  Array.prototype.forEach.call(document.querySelectorAll('form.review-form'), function (form) {
    form.addEventListener('submit', function (event) {
      event.preventDefault();
      var statusElement = form.querySelector('.form-status');
      var button = form.querySelector('button[type="submit"]');
      var reviewer = form.elements.reviewer.value.trim();
      var rationale = form.elements.rationale.value.trim();
      if (!reviewer || !rationale) {
        if (statusElement) { statusElement.textContent = 'Reviewer and rationale are required.'; }
        return;
      }
      var refs = form.elements.evidence_refs.value.split(/\r?\n/).map(function (value) {
        return value.trim();
      }).filter(function (value) { return value.length > 0; });
      var decision = {
        finding_id: form.getAttribute('data-finding-id'),
        status: form.elements.status.value,
        reviewer: reviewer,
        rationale: rationale,
        reviewed_at: new Date().toISOString(),
        evidence_refs: refs
      };
      if (button) { button.disabled = true; }
      if (statusElement) { statusElement.textContent = 'Saving decision...'; }
      fetch(base + 'api/decisions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CryptoSec-Token': token
        },
        body: JSON.stringify({ decisions: [decision] })
      }).then(function (response) {
        return response.json().catch(function () {
          return { ok: false, error: 'Unexpected response from review server' };
        }).then(function (payload) {
          if (!response.ok || !payload.ok) {
            throw new Error(payload.error || ('HTTP ' + response.status));
          }
          return payload;
        });
      }).then(function () {
        try { localStorage.setItem('cryptosec-reviewer', reviewer); } catch (ignored) {}
        window.location.reload();
      }).catch(function (error) {
        if (button) { button.disabled = false; }
        if (statusElement) { statusElement.textContent = 'Error: ' + error.message; }
      });
    });
  });
})();
"#;

fn render_review_location(location: &Value) -> String {
    let file_path = html_escape(location["file_path"].as_str().unwrap_or("<unknown>"));
    let range = location.get("range");
    let line = range
        .and_then(|range| range.get("start_line"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let column = range
        .and_then(|range| range.get("start_column"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut rendered = format!("<code>{file_path}:{line}:{column}</code>");
    if let Some(symbol_id) = location.get("symbol_id").and_then(Value::as_str) {
        let _ = write!(
            rendered,
            " <span class=\"muted\">symbol <code>{}</code></span>",
            html_escape(symbol_id)
        );
    }
    rendered
}

fn render_review_evidence(evidence: &Value) -> String {
    let kind = evidence
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("evidence");
    let tool = evidence
        .get("tool")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let version = evidence
        .get("tool_version")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let description = evidence
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut rendered = format!(
        "<li><span class=\"badge\">{}</span> <code>{}</code>@<code>{}</code> — {}</li>",
        html_escape(kind),
        html_escape(tool),
        html_escape(version),
        html_escape(description)
    );
    if let Some(facts) = evidence.get("facts") {
        if !facts.is_null() {
            let pretty = serde_json::to_string_pretty(facts).unwrap_or_else(|_| "{}".to_string());
            let _ = write!(
                rendered,
                "<details><summary>Evidence facts</summary><pre>{}</pre></details>",
                html_escape(&pretty)
            );
        }
    }
    rendered
}

fn render_review_html(manifest: &AuditManifest, findings: &[Value], token: &str) -> String {
    let token_escaped = html_escape(token);
    let base_escaped = html_escape(&format!("/review/{token}/"));
    let root = html_escape(&manifest.project.repository.root_name);
    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    let _ = writeln!(
        out,
        "<meta http-equiv=\"Content-Security-Policy\" content=\"{REVIEW_CSP}\">"
    );
    let _ = writeln!(
        out,
        "<meta name=\"cryptosec-token\" content=\"{token_escaped}\">"
    );
    let _ = writeln!(
        out,
        "<meta name=\"cryptosec-base\" content=\"{base_escaped}\">"
    );
    let _ = writeln!(out, "<title>CryptoSec review — {root}</title>");
    let _ = writeln!(
        out,
        "<style>{REVIEW_STYLE}</style>\n</head>\n<body>\n<main>"
    );
    let _ = writeln!(out, "<h1>CryptoSec local review — <code>{root}</code></h1>");
    out.push_str("<div class=\"warning\"><strong>Static-analysis warning:</strong> Findings are static analysis candidates until independently reviewed and validated. Review decisions are recorded as <code>manual-review</code> evidence and are <strong>not</strong> proof of exploitability or a completed professional audit.</div>\n");
    let _ = writeln!(
        out,
        "<p><strong>Audit status:</strong> <code>{}</code> · <strong>Audit ID:</strong> <code>{}</code> · <strong>Snapshot ID:</strong> <code>{}</code></p>",
        html_escape(manifest.status.as_str()),
        html_escape(&manifest.audit_id),
        html_escape(&manifest.snapshot_id)
    );
    let (reviewed_findings, unreviewed_findings) = review_progress(findings);
    let _ = writeln!(
        out,
        "<p><strong>Review progress:</strong> {reviewed_findings} of {} finding(s) have <code>manual-review</code> evidence; {unreviewed_findings} have no manual-review evidence recorded.</p>",
        findings.len()
    );
    let _ = writeln!(
        out,
        "<p class=\"muted\">Local review server: loopback-only, no external assets or network calls. Decisions update this audit directory in place and preserve review history. <a href=\"{base_escaped}report\">Download current HTML report</a></p>"
    );
    match &manifest.sidecars {
        None => {
            out.push_str("<p class=\"muted\">Attached sidecars: none.</p>\n");
        }
        Some(sidecars) => {
            let mut parts = Vec::new();
            if let Some(dependencies) = &sidecars.dependencies {
                parts.push(format!(
                    "dependency metadata `{}` ({} declared dependencies, {} remappings, {} warnings)",
                    dependencies.file,
                    dependencies.dependency_count,
                    dependencies.remapping_count,
                    dependencies.warning_count
                ));
            }
            if let Some(test_results) = &sidecars.test_results {
                parts.push(format!(
                    "recorded test results `{}` ({}@{}: {} tests, {} passed, {} failed, {} skipped, {} warnings)",
                    test_results.file,
                    test_results.tool.name,
                    test_results.tool.version,
                    test_results.summary.tests,
                    test_results.summary.passed,
                    test_results.summary.failed,
                    test_results.summary.skipped,
                    test_results.warning_count
                ));
            }
            let _ = writeln!(
                out,
                "<p><strong>Attached sidecars:</strong> {}. Sidecars are recorded context only; CryptoSec did not execute tests or repository code.</p>",
                html_escape(&parts.join("; "))
            );
        }
    }
    out.push_str("<div class=\"card\">\n<div class=\"toolbar\">\n");
    out.push_str("<label>Search <input id=\"filter-search\" type=\"search\" placeholder=\"rule, file, reviewer, evidence\"></label>\n");
    out.push_str("<label>Status <select id=\"filter-status\"><option value=\"\">All</option>");
    for status in REVIEW_STATUSES {
        let _ = write!(out, "<option value=\"{}\">{}</option>", status, status);
    }
    out.push_str("</select></label>\n<label>Severity <select id=\"filter-severity\"><option value=\"\">All</option>");
    for severity in [
        "critical",
        "high",
        "medium",
        "low",
        "informational",
        "unknown",
    ] {
        let _ = write!(out, "<option value=\"{severity}\">{severity}</option>");
    }
    out.push_str("</select></label>\n</div>\n");
    let _ = writeln!(
        out,
        "<p class=\"muted\">{} finding(s): {} candidate(s), {} validated; workspace statuses: {}</p>",
        manifest.findings_summary.total,
        manifest.findings_summary.candidate_count,
        manifest.findings_summary.validated_count,
        html_escape(
            &manifest
                .findings_summary
                .by_status
                .iter()
                .map(|(status, count)| format!("{status}={count}"))
                .collect::<Vec<_>>()
                .join(", ")
        )
    );
    out.push_str("</div>\n");

    for (index, finding) in findings.iter().enumerate() {
        let finding_id = finding["finding_id"].as_str().unwrap_or("");
        let rule_id = finding["rule_id"].as_str().unwrap_or("");
        let title = finding["title"].as_str().unwrap_or("");
        let severity = finding["severity"].as_str().unwrap_or("unknown");
        let confidence = finding["confidence"].as_str().unwrap_or("unknown");
        let status = finding["status"].as_str().unwrap_or("candidate");
        let description = finding["description"].as_str().unwrap_or("");
        let _ = writeln!(
            out,
            "<article class=\"finding\" data-status=\"{}\" data-severity=\"{}\">",
            html_escape(status),
            html_escape(severity)
        );
        let _ = writeln!(
            out,
            "<h3>{}</h3>",
            html_escape(if title.is_empty() { rule_id } else { title })
        );
        let _ = writeln!(
            out,
            "<div class=\"badges\"><span class=\"badge\">status: {}</span><span class=\"badge\">severity: {}</span><span class=\"badge\">confidence: {}</span></div>",
            html_escape(status),
            html_escape(severity),
            html_escape(confidence)
        );
        let _ = writeln!(
            out,
            "<p><strong>Rule:</strong> <code>{}</code> · <strong>Finding ID:</strong> <code>{}</code></p>",
            html_escape(rule_id),
            html_escape(finding_id)
        );
        let _ = writeln!(out, "<p>{}</p>", html_escape(description));
        out.push_str("<p><strong>Locations:</strong></p><ul>");
        if let Some(locations) = finding.get("locations").and_then(Value::as_array) {
            for location in locations {
                let _ = write!(out, "<li>{}</li>", render_review_location(location));
            }
        }
        out.push_str("</ul>");
        if let Some(triage) = finding
            .get("extensions")
            .and_then(|extensions| extensions.get("cryptosec"))
            .and_then(|cryptosec| cryptosec.get("triage"))
        {
            out.push_str("<p><strong>Latest triage:</strong> ");
            let _ = write!(
                out,
                "status <code>{}</code> by <strong>{}</strong>",
                html_escape(triage["status"].as_str().unwrap_or("")),
                html_escape(triage["reviewer"].as_str().unwrap_or(""))
            );
            if let Some(reviewed_at) = triage.get("reviewed_at").and_then(Value::as_str) {
                let _ = write!(out, " at <code>{}</code>", html_escape(reviewed_at));
            }
            if let Some(rationale) = triage.get("rationale").and_then(Value::as_str) {
                let _ = write!(out, " — {}", html_escape(rationale));
            }
            if let Some(refs) = triage.get("evidence_refs").and_then(Value::as_array) {
                let refs = refs
                    .iter()
                    .filter_map(Value::as_str)
                    .map(html_escape)
                    .collect::<Vec<_>>();
                if !refs.is_empty() {
                    let _ = write!(out, " (refs: {})", refs.join(", "));
                }
            }
            out.push_str("</p>");
        }
        if let Some(evidence) = finding.get("evidence").and_then(Value::as_array) {
            if !evidence.is_empty() {
                out.push_str("<details open><summary>Evidence and review history</summary><ul>");
                for record in evidence {
                    let _ = write!(out, "{}", render_review_evidence(record));
                }
                out.push_str("</ul></details>");
            }
        }
        if let Some(limitations) = finding.get("limitations").and_then(Value::as_array) {
            let rendered = limitations
                .iter()
                .filter_map(Value::as_str)
                .map(html_escape)
                .collect::<Vec<_>>();
            if !rendered.is_empty() {
                let _ = writeln!(
                    out,
                    "<p class=\"muted\">Limitations: {}</p>",
                    rendered.join("; ")
                );
            }
        }
        let form_id = format!("review-form-{index}");
        let _ = writeln!(
            out,
            "<form class=\"review-form\" id=\"{}\" data-finding-id=\"{}\">",
            html_escape(&form_id),
            html_escape(finding_id)
        );
        out.push_str("<div class=\"review-grid\">");
        out.push_str("<label>Status <select name=\"status\">");
        let mut status_rendered = false;
        for allowed in REVIEW_STATUSES {
            if allowed == status {
                status_rendered = true;
                let _ = write!(
                    out,
                    "<option value=\"{}\" selected>{}</option>",
                    allowed, allowed
                );
            } else {
                let _ = write!(out, "<option value=\"{}\">{}</option>", allowed, allowed);
            }
        }
        if !status_rendered && !status.is_empty() {
            let _ = write!(
                out,
                "<option value=\"{}\" selected>{}</option>",
                html_escape(status),
                html_escape(status)
            );
        }
        out.push_str("</select></label>");
        out.push_str("<label>Reviewer <input name=\"reviewer\" type=\"text\" required maxlength=\"200\" placeholder=\"Name or handle\"></label>");
        out.push_str("</div>");
        out.push_str("<label>Rationale <textarea name=\"rationale\" rows=\"3\" required placeholder=\"What did you verify or decide? Include constraints and assumptions.\"></textarea></label>");
        out.push_str("<label>Evidence references (one per line) <textarea name=\"evidence_refs\" rows=\"2\" placeholder=\"tests/Vault.reentrancy.t.sol\nreview note or ticket reference\"></textarea></label>");
        out.push_str("<div style=\"display:flex;gap:0.75rem;align-items:center;flex-wrap:wrap\"><button type=\"submit\">Record review decision</button><span class=\"form-status\" role=\"status\"></span></div>");
        out.push_str("</form>\n</article>\n");
    }
    if findings.is_empty() {
        out.push_str("<div class=\"card\"><p>No findings are present in this audit. An empty static run does not establish that the project is vulnerability-free.</p></div>\n");
    }
    out.push_str("</main>\n<script>");
    out.push_str(REVIEW_SCRIPT);
    out.push_str("</script>\n</body>\n</html>\n");
    out
}
