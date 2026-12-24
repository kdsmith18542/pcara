//! Read-only local browser dashboard (`pcara ui`).
//!
//! The server binds only to `127.0.0.1`, protects every page with a random
//! per-session URL token, serves self-contained HTML/CSS (no external assets or
//! scripts) under a strict Content-Security-Policy, and reads existing PCARA
//! exports and CryptoSec audits from disk. The analysis pages are read-only;
//! the settings page can save or clear local AI provider API keys in the user
//! credentials file. It executes no repository code and makes no network or AI
//! calls.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

use crate::{config, CliError, UiArgs};

const MAX_REQUEST_HEAD_BYTES: usize = 16 * 1024;
const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024;
const MAX_JSON_BYTES: u64 = 64 * 1024 * 1024;
const MAX_FINDING_ROWS: usize = 500;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(5);
const UI_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
const UI_META_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'self'";
const REPORT_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";

const CSS: &str = r#"
:root {
  color-scheme: dark;
  --bg: #0d1016;
  --panel: #151a22;
  --panel-2: #10141b;
  --border: #28303c;
  --text: #e6edf3;
  --muted: #8b98a9;
  --accent: #7aa2f7;
  --green: #3fb950;
  --amber: #d29922;
  --red: #f85149;
  --purple: #bc8cff;
  --orange: #db6d28;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  background: var(--bg);
  color: var(--text);
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
  font-size: 14px;
  line-height: 1.55;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.shell { max-width: 1180px; margin: 0 auto; padding: 24px 20px 48px; }
header.top {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 14px 24px;
  margin-bottom: 22px;
}
.brand { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }
.logo { font-size: 22px; font-weight: 750; letter-spacing: 0.02em; }
.sub { color: var(--muted); font-size: 12px; }
nav.tabs { display: flex; flex-wrap: wrap; gap: 6px; }
nav.tabs a {
  padding: 7px 12px;
  border-radius: 8px;
  border: 1px solid transparent;
  color: var(--muted);
  font-weight: 550;
}
nav.tabs a:hover { color: var(--text); background: var(--panel); text-decoration: none; }
nav.tabs a.active {
  color: var(--text);
  background: var(--panel);
  border-color: var(--border);
}
h1 { margin: 0 0 4px; font-size: 22px; letter-spacing: -0.01em; }
h2 { margin: 0 0 12px; font-size: 15px; }
p { margin: 0 0 10px; }
.page-head { margin-bottom: 18px; }
.muted { color: var(--muted); }
.small { font-size: 12px; }
.mono, code, pre { font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace; }
code { background: var(--panel-2); border: 1px solid var(--border); border-radius: 5px; padding: 1px 5px; font-size: 12px; word-break: break-word; }
pre { background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow: auto; font-size: 12px; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 16px; }
.card {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 16px 18px;
  margin-bottom: 14px;
  min-width: 0;
}
.metric-card { margin-bottom: 0; }
.label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; }
.metric { font-size: 27px; font-weight: 700; letter-spacing: -0.02em; margin-top: 2px; overflow-wrap: anywhere; }
.hint { color: var(--muted); font-size: 12px; margin-top: 2px; }
.warn { border-color: #5c4a1a; background: #1c1911; }
.error { border-color: #6e2a2a; background: #1d1315; }
.ok { color: var(--green); }
.bad { color: var(--red); }
.table-wrap { overflow-x: auto; padding: 0; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; font-weight: 600; white-space: nowrap; }
tr:last-child td { border-bottom: 0; }
.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid var(--border);
  font-size: 11px;
  font-weight: 600;
  white-space: nowrap;
}
.sev-critical { color: #ffb4ab; border-color: #7a2a2a; background: #2a1315; }
.sev-high { color: #ffc0b0; border-color: #7a3a2a; background: #261713; }
.sev-medium { color: #f2cc60; border-color: #5c4a1a; background: #1c1911; }
.sev-low { color: #a5d6ff; border-color: #2a4a6a; background: #111b26; }
.sev-informational, .sev-info { color: #9fb0c8; border-color: #2a3a4c; background: #121821; }
.sev-unknown { color: var(--muted); }
.status { color: var(--muted); }
ul.clean { margin: 0; padding-left: 20px; }
ul.clean li { margin: 4px 0; }
.kv { display: grid; grid-template-columns: minmax(120px, 180px) 1fr; gap: 6px 14px; font-size: 13px; }
.kv dt { color: var(--muted); }
.kv dd { margin: 0; word-break: break-word; }
.empty { border: 1px dashed var(--border); border-radius: 12px; padding: 24px; text-align: center; color: var(--muted); margin-bottom: 14px; }
.empty strong { color: var(--text); display: block; margin-bottom: 6px; }
.links { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 8px; }
.links a { padding: 6px 10px; border: 1px solid var(--border); border-radius: 8px; background: var(--panel-2); }
.notice { border-color: #2a5a3a; background: #101b15; color: #9be0b0; }
.key-row { display: grid; grid-template-columns: minmax(180px, 1fr) minmax(260px, 1.4fr); gap: 12px 18px; align-items: center; padding: 12px 0; border-bottom: 1px solid var(--border); }
.key-row:last-child { border-bottom: 0; padding-bottom: 0; }
.key-row:first-child { padding-top: 0; }
.key-form { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: flex-end; }
.key-form input[type="password"] {
  flex: 1 1 180px;
  min-width: 140px;
  background: var(--panel-2);
  border: 1px solid var(--border);
  border-radius: 8px;
  color: var(--text);
  padding: 7px 9px;
  font: inherit;
  font-size: 13px;
}
.key-form input[type="password"]:focus { outline: 2px solid var(--accent); outline-offset: 1px; }
.btn {
  background: var(--accent);
  color: #0a0f18;
  border: 1px solid transparent;
  border-radius: 8px;
  padding: 7px 11px;
  font: inherit;
  font-size: 12px;
  font-weight: 700;
  cursor: pointer;
}
.btn:hover { filter: brightness(1.08); }
.btn.secondary { background: transparent; color: var(--muted); border-color: var(--border); font-weight: 600; }
.btn.secondary:hover { color: var(--text); border-color: var(--muted); filter: none; }
.inline-list { display: inline-flex; flex-wrap: wrap; gap: 6px; margin: 0; padding: 0; list-style: none; vertical-align: middle; }
.inline-list li { margin: 0; }
.footer { margin-top: 28px; color: var(--muted); font-size: 12px; border-top: 1px solid var(--border); padding-top: 14px; }
@media (max-width: 640px) {
  .shell { padding: 16px 12px 32px; }
  th, td { padding: 8px; }
  .kv { grid-template-columns: 1fr; gap: 2px 0; }
  .kv dd { margin-bottom: 8px; }
  .key-row { grid-template-columns: 1fr; }
  .key-form { justify-content: flex-start; }
}
"#;

pub fn run(args: UiArgs) -> Result<i32, CliError> {
    let root = canonical_dir(&args.root, "repository")?;
    let export_dir = resolve_optional_dir(args.export, root.join("pcara-out"), "export")?;
    let audit_dir = resolve_optional_dir(args.audit, root.join("cryptosec-out"), "audit")?;
    let server = UiServer::bind(
        root.clone(),
        export_dir.clone(),
        audit_dir.clone(),
        args.port,
    )?;
    let url = server.url();
    if args.json {
        let info = json!({
            "ok": true,
            "url": url,
            "bind": "127.0.0.1",
            "port": server.local_addr().port(),
            "root": display_path(&root),
            "export": export_dir.as_ref().map(|path| display_path(path)),
            "audit": audit_dir.as_ref().map(|path| display_path(path)),
            "read_only": true,
            "no_network_calls_made": true,
        });
        println!("{}", serde_json::to_string(&info)?);
        io::stdout().flush()?;
    } else {
        eprintln!("pcara ui: local read-only dashboard");
        eprintln!("  root: {}", display_path(&root));
        eprintln!(
            "  export: {}",
            export_dir
                .as_ref()
                .map_or_else(|| "(none)".to_string(), |path| display_path(path))
        );
        eprintln!(
            "  audit: {}",
            audit_dir
                .as_ref()
                .map_or_else(|| "(none)".to_string(), |path| display_path(path))
        );
        eprintln!("  open: {url}");
        eprintln!("  local only: loopback binding, tokenized URL, no external assets or network calls; Ctrl-C to stop");
    }
    server.serve()?;
    Ok(crate::EXIT_OK)
}

fn canonical_dir(path: &Path, label: &str) -> Result<PathBuf, CliError> {
    let resolved = path.canonicalize().map_err(|error| {
        CliError::Usage(format!(
            "cannot resolve {label} directory {}: {error}",
            path.display()
        ))
    })?;
    if !resolved.is_dir() {
        return Err(CliError::Usage(format!(
            "{} is not a {label} directory",
            path.display()
        )));
    }
    Ok(resolved)
}

fn resolve_optional_dir(
    explicit: Option<PathBuf>,
    default_candidate: PathBuf,
    label: &str,
) -> Result<Option<PathBuf>, CliError> {
    match explicit {
        Some(path) => Ok(Some(canonical_dir(&path, label)?)),
        None if default_candidate.is_dir() => Ok(Some(
            default_candidate
                .canonicalize()
                .unwrap_or(default_candidate.clone()),
        )),
        None => Ok(None),
    }
}

struct UiServer {
    listener: TcpListener,
    addr: SocketAddr,
    token: String,
    root: PathBuf,
    export_dir: Option<PathBuf>,
    audit_dir: Option<PathBuf>,
}

impl std::fmt::Debug for UiServer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UiServer")
            .field("addr", &self.addr)
            .field("token", &"<redacted>")
            .field("root", &self.root)
            .field("export_dir", &self.export_dir)
            .field("audit_dir", &self.audit_dir)
            .finish()
    }
}

impl UiServer {
    fn bind(
        root: PathBuf,
        export_dir: Option<PathBuf>,
        audit_dir: Option<PathBuf>,
        port: u16,
    ) -> Result<Self, CliError> {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
            .map_err(|error| {
                CliError::Io(io::Error::other(format!(
                    "could not bind ui server on 127.0.0.1:{port}: {error}"
                )))
            })?;
        let addr = listener.local_addr().map_err(|error| {
            CliError::Io(io::Error::other(format!(
                "could not read bound ui address: {error}"
            )))
        })?;
        let mut random = [0u8; 32];
        getrandom::fill(&mut random).map_err(|error| {
            CliError::Io(io::Error::other(format!(
                "secure random generation failed: {error}"
            )))
        })?;
        let token = hex::encode(random);
        random.fill(0);
        Ok(Self {
            listener,
            addr,
            token,
            root,
            export_dir,
            audit_dir,
        })
    }

    fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    fn url(&self) -> String {
        format!("http://{}/ui/{}/", self.addr, self.token)
    }

    fn serve(self) -> Result<(), CliError> {
        let shutdown = Arc::new(AtomicBool::new(false));
        self.serve_with_shutdown(shutdown)
    }

    fn serve_with_shutdown(self, shutdown: Arc<AtomicBool>) -> Result<(), CliError> {
        self.listener.set_nonblocking(true).map_err(|error| {
            CliError::Io(io::Error::other(format!(
                "could not configure ui listener: {error}"
            )))
        })?;
        let state = Arc::new(UiState {
            root: self.root,
            export_dir: self.export_dir,
            audit_dir: self.audit_dir,
            addr: self.addr,
            token: self.token,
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
                    return Err(CliError::Io(io::Error::other(format!(
                        "could not accept ui connection: {error}"
                    ))));
                }
            }
        }
        Ok(())
    }
}

struct UiState {
    root: PathBuf,
    export_dir: Option<PathBuf>,
    audit_dir: Option<PathBuf>,
    addr: SocketAddr,
    token: String,
}

struct HttpRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl HttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }
}

enum ReadRequestError {
    TooLarge,
    BadRequest,
}

fn read_request(stream: &mut TcpStream) -> Result<Option<HttpRequest>, ReadRequestError> {
    stream
        .set_read_timeout(Some(CONNECTION_TIMEOUT))
        .map_err(|_| ReadRequestError::BadRequest)?;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        if buffer.len() > MAX_REQUEST_HEAD_BYTES {
            return Err(ReadRequestError::TooLarge);
        }
        match stream.read(&mut chunk) {
            Ok(0) => {
                if buffer.is_empty() {
                    return Ok(None);
                }
                return Err(ReadRequestError::BadRequest);
            }
            Ok(count) => buffer.extend_from_slice(&chunk[..count]),
            Err(error)
                if error.kind() == ErrorKind::WouldBlock
                    || error.kind() == ErrorKind::TimedOut
                    || error.kind() == ErrorKind::Interrupted =>
            {
                if buffer.is_empty() {
                    return Ok(None);
                }
                return Err(ReadRequestError::BadRequest);
            }
            Err(_) => return Err(ReadRequestError::BadRequest),
        }
    };
    if head_end - 4 > MAX_REQUEST_HEAD_BYTES {
        return Err(ReadRequestError::TooLarge);
    }
    let head = String::from_utf8_lossy(&buffer[..head_end - 4]);
    let mut lines = head.lines();
    let line = lines.next().ok_or(ReadRequestError::BadRequest)?;
    let mut parts = line.split_whitespace();
    let method = parts.next().ok_or(ReadRequestError::BadRequest)?;
    let target = parts.next().ok_or(ReadRequestError::BadRequest)?;
    let _version = parts.next().ok_or(ReadRequestError::BadRequest)?;
    let mut headers = BTreeMap::new();
    for header in lines {
        if let Some((name, value)) = header.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let content_length = match headers.get("content-length") {
        None => 0usize,
        Some(value) => value
            .trim()
            .parse::<usize>()
            .map_err(|_| ReadRequestError::BadRequest)?,
    };
    if content_length > MAX_REQUEST_BODY_BYTES {
        return Err(ReadRequestError::TooLarge);
    }
    let mut body = buffer[head_end..].to_vec();
    if body.len() > content_length {
        body.truncate(content_length);
    }
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let mut part = vec![0u8; remaining.min(2048)];
        match stream.read(&mut part) {
            Ok(0) => return Err(ReadRequestError::BadRequest),
            Ok(count) => body.extend_from_slice(&part[..count]),
            Err(error)
                if error.kind() == ErrorKind::WouldBlock
                    || error.kind() == ErrorKind::TimedOut
                    || error.kind() == ErrorKind::Interrupted =>
            {
                return Err(ReadRequestError::BadRequest);
            }
            Err(_) => return Err(ReadRequestError::BadRequest),
        }
    }
    Ok(Some(HttpRequest {
        method: method.to_string(),
        target: target.to_string(),
        headers,
        body,
    }))
}

struct UiResponse {
    status: u16,
    content_type: &'static str,
    content_security_policy: &'static str,
    extra_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl UiResponse {
    fn html(body: String) -> Self {
        Self::html_with_csp(body, UI_CSP)
    }

    fn html_with_csp(body: String, content_security_policy: &'static str) -> Self {
        Self {
            status: 200,
            content_type: "text/html; charset=utf-8",
            content_security_policy,
            extra_headers: Vec::new(),
            body: body.into_bytes(),
        }
    }

    fn error(status: u16, title: &str, message: &str) -> Self {
        Self {
            status,
            content_type: "text/html; charset=utf-8",
            content_security_policy: UI_CSP,
            extra_headers: Vec::new(),
            body: standalone_error(title, message).into_bytes(),
        }
    }

    fn redirect(location: String) -> Self {
        Self {
            status: 302,
            content_type: "text/plain; charset=utf-8",
            content_security_policy: UI_CSP,
            extra_headers: vec![("Location".to_string(), location)],
            body: b"redirecting\n".to_vec(),
        }
    }

    fn see_other(location: String) -> Self {
        Self {
            status: 303,
            content_type: "text/plain; charset=utf-8",
            content_security_policy: UI_CSP,
            extra_headers: vec![("Location".to_string(), location)],
            body: b"redirecting\n".to_vec(),
        }
    }

    fn with_header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.to_string(), value.into()));
        self
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        302 => "Found",
        303 => "See Other",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        415 => "Unsupported Media Type",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        _ => "Error",
    }
}

fn response_bytes(response: UiResponse) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n",
        response.status,
        reason_phrase(response.status)
    );
    let _ = write!(head, "Content-Type: {}\r\n", response.content_type);
    let _ = write!(head, "Content-Length: {}\r\n", response.body.len());
    let _ = write!(
        head,
        "Content-Security-Policy: {}\r\n",
        response.content_security_policy
    );
    head.push_str("Connection: close\r\n");
    head.push_str("Cache-Control: no-store\r\n");
    head.push_str("X-Content-Type-Options: nosniff\r\n");
    head.push_str("Referrer-Policy: no-referrer\r\n");
    head.push_str("X-Frame-Options: DENY\r\n");
    head.push_str("Cross-Origin-Resource-Policy: same-origin\r\n");
    for (name, value) in response.extra_headers {
        let _ = write!(head, "{name}: {value}\r\n");
    }
    head.push_str("\r\n");
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(&response.body);
    bytes
}

fn handle_connection(mut stream: TcpStream, state: &UiState) -> Result<(), io::Error> {
    stream.set_write_timeout(Some(CONNECTION_TIMEOUT))?;
    let response = match read_request(&mut stream) {
        Ok(Some(request)) => route(state, &request),
        Ok(None) => return Ok(()),
        Err(ReadRequestError::TooLarge) => UiResponse::error(
            431,
            "Request too large",
            "Request headers exceed the limit.",
        ),
        Err(ReadRequestError::BadRequest) => {
            UiResponse::error(400, "Bad request", "Could not parse the HTTP request.")
        }
    };
    stream.write_all(&response_bytes(response))?;
    stream.flush()
}

fn route(state: &UiState, request: &HttpRequest) -> UiResponse {
    let (path, query) = match request.target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (request.target.as_str(), ""),
    };
    let prefix = format!("/ui/{}/", state.token);
    let bare = format!("/ui/{}", state.token);
    if path == bare {
        if request.method == "GET" {
            return UiResponse::redirect(prefix);
        }
        return UiResponse::error(404, "Not found", "No such page.");
    }
    let Some(suffix) = path.strip_prefix(&prefix) else {
        return UiResponse::error(404, "Not found", "No such page.");
    };
    if request.method == "POST" {
        if suffix == "settings/keys" {
            return handle_settings_post(state, request, &prefix);
        }
        return UiResponse::error(405, "Method not allowed", "This page is read-only.")
            .with_header("Allow", "GET");
    }
    if request.method != "GET" {
        return UiResponse::error(
            405,
            "Method not allowed",
            "This dashboard only supports GET, plus POST for API key settings.",
        )
        .with_header(
            "Allow",
            if suffix == "settings/keys" {
                "POST"
            } else {
                "GET"
            },
        );
    }
    match suffix {
        "" => UiResponse::html(render_overview(state)),
        "findings" => UiResponse::html(render_findings(state)),
        "cryptosec" => UiResponse::html(render_cryptosec(state)),
        "cryptosec/report" => render_report(state),
        "ai" => UiResponse::html(render_ai(state)),
        "settings" => UiResponse::html(render_settings(state, query)),
        _ => UiResponse::error(404, "Not found", "No such page."),
    }
}

fn handle_settings_post(state: &UiState, request: &HttpRequest, prefix: &str) -> UiResponse {
    if let Some(origin) = request.header("origin") {
        let expected = format!("http://{}", state.addr);
        // Some embedded/sandboxed browsers send `Origin: null` on same-origin
        // form posts while still providing the Fetch Metadata header. Accept
        // that only when the request is explicitly same-origin.
        let same_origin_null =
            origin == "null" && request.header("sec-fetch-site") == Some("same-origin");
        if origin != expected && !same_origin_null {
            return UiResponse::error(
                403,
                "Forbidden",
                "Cross-origin settings requests are not allowed.",
            );
        }
    }
    let content_type = request.header("content-type").unwrap_or("");
    if !content_type
        .to_ascii_lowercase()
        .starts_with("application/x-www-form-urlencoded")
    {
        return UiResponse::error(
            415,
            "Unsupported media type",
            "Settings changes must be submitted as an HTML form.",
        );
    }
    let body = String::from_utf8_lossy(&request.body);
    let fields = parse_form_body(&body);
    let action = fields.get("action").map(String::as_str).unwrap_or("");
    let key_name = fields.get("key_name").map(String::as_str).unwrap_or("");
    match action {
        "save" => {
            let value = fields.get("key_value").map(String::as_str).unwrap_or("");
            match config::save_credential(key_name, value) {
                Ok(()) => UiResponse::see_other(format!("{prefix}settings?saved=1")),
                Err(message) => UiResponse::error(400, "Could not save API key", &message),
            }
        }
        "clear" => match config::clear_credential(key_name) {
            Ok(_) => UiResponse::see_other(format!("{prefix}settings?cleared=1")),
            Err(message) => UiResponse::error(400, "Could not clear API key", &message),
        },
        _ => UiResponse::error(400, "Bad request", "Unknown settings action."),
    }
}

fn parse_form_body(body: &str) -> BTreeMap<String, String> {
    let mut fields = BTreeMap::new();
    for pair in body.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        fields.insert(percent_decode_form(key), percent_decode_form(value));
    }
    fields
}

fn percent_decode_form(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                output.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                if let (Some(high), Some(low)) =
                    (hex_digit(bytes[index + 1]), hex_digit(bytes[index + 2]))
                {
                    output.push((high << 4) | low);
                    index += 3;
                } else {
                    output.push(b'%');
                    index += 1;
                }
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn render_report(state: &UiState) -> UiResponse {
    let Some(audit_dir) = &state.audit_dir else {
        return UiResponse::error(
            404,
            "Report not found",
            "No CryptoSec audit directory is loaded.",
        );
    };
    let path = audit_dir.join("report.html");
    match read_limited_bytes(&path) {
        Ok(Some(bytes)) => {
            let body = String::from_utf8_lossy(&bytes).into_owned();
            UiResponse::html_with_csp(body, REPORT_CSP)
        }
        Ok(None) | Err(_) => UiResponse::error(
            404,
            "Report not found",
            "report.html is not available in the audit directory.",
        ),
    }
}

// ---------------------------------------------------------------------------
// Data loading
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ExportData {
    snapshot: Option<Value>,
    graph: Option<Value>,
    check: Option<Value>,
    findings: Option<Vec<Value>>,
}

#[derive(Default)]
struct AuditData {
    manifest: Option<Value>,
    findings: Option<Vec<Value>>,
    cbom: Option<Value>,
}

fn read_limited_bytes(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !metadata.is_file() {
        return Err(io::Error::other(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if metadata.len() > MAX_JSON_BYTES {
        return Err(io::Error::other(format!(
            "{} is larger than the {} MiB limit",
            path.display(),
            MAX_JSON_BYTES / (1024 * 1024)
        )));
    }
    fs::read(path).map(Some)
}

fn read_json_file(path: &Path, errors: &mut Vec<String>) -> Option<Value> {
    match read_limited_bytes(path) {
        Ok(Some(bytes)) => match serde_json::from_slice::<Value>(&bytes) {
            Ok(value) => Some(value),
            Err(error) => {
                errors.push(format!("{}: invalid JSON: {error}", path.display()));
                None
            }
        },
        Ok(None) => None,
        Err(error) => {
            errors.push(format!("{}: {error}", path.display()));
            None
        }
    }
}

fn read_findings_file(path: &Path, errors: &mut Vec<String>) -> Option<Vec<Value>> {
    match read_json_file(path, errors) {
        Some(Value::Array(items)) => Some(items),
        Some(_) => {
            errors.push(format!(
                "{}: expected a JSON array of findings",
                path.display()
            ));
            None
        }
        None => None,
    }
}

fn load_export(state: &UiState) -> (ExportData, Vec<String>) {
    let mut data = ExportData::default();
    let mut errors = Vec::new();
    let Some(dir) = &state.export_dir else {
        return (data, errors);
    };
    data.snapshot = read_json_file(&dir.join("snapshot.json"), &mut errors);
    data.graph = read_json_file(&dir.join("graph.json"), &mut errors);
    data.check = read_json_file(&dir.join("check.json"), &mut errors);
    data.findings = read_findings_file(&dir.join("findings.json"), &mut errors);
    (data, errors)
}

fn load_audit(state: &UiState) -> (AuditData, Vec<String>) {
    let mut data = AuditData::default();
    let mut errors = Vec::new();
    let Some(dir) = &state.audit_dir else {
        return (data, errors);
    };
    data.manifest = read_json_file(&dir.join("audit.json"), &mut errors);
    data.findings = read_findings_file(&dir.join("findings.json"), &mut errors);
    data.cbom = read_json_file(&dir.join("cbom.json"), &mut errors);
    (data, errors)
}

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

fn escape_html(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&#39;"),
            other => output.push(other),
        }
    }
    output
}

fn display_path(path: &Path) -> String {
    let text = path.display().to_string();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        text
    }
}

fn truncate_text(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    let mut output: String = input.chars().take(max_chars).collect();
    output.push_str("...");
    output
}

fn string_field<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn display_value(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn count_field(value: &Value, key: &str) -> u64 {
    match value.get(key) {
        Some(Value::Array(items)) => items.len() as u64,
        Some(Value::Number(number)) => number.as_u64().unwrap_or(0),
        Some(Value::Object(map)) => map.len() as u64,
        _ => 0,
    }
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| match item {
                Value::String(text) => Some(text.clone()),
                Value::Object(_) => {
                    let text = string_field(item, "language_id");
                    if text.is_empty() {
                        let text = string_field(item, "name");
                        (!text.is_empty()).then(|| text.to_string())
                    } else {
                        Some(text.to_string())
                    }
                }
                _ => None,
            })
            .collect(),
        Some(Value::Object(map)) => map.keys().cloned().collect(),
        _ => Vec::new(),
    }
}

fn severity_class(severity: &str) -> &'static str {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" => "sev-critical",
        "high" => "sev-high",
        "medium" => "sev-medium",
        "low" => "sev-low",
        "informational" => "sev-informational",
        "info" => "sev-info",
        _ => "sev-unknown",
    }
}

fn badge(text: &str, class_name: &str) -> String {
    format!(
        "<span class=\"badge {}\">{}</span>",
        escape_html(class_name),
        escape_html(text)
    )
}

fn metrics(items: &[(&str, String, &str)]) -> String {
    let mut html = String::from("<div class=\"grid\">");
    for (label, value, hint) in items {
        let _ = write!(
            html,
            "<div class=\"card metric-card\"><div class=\"label\">{}</div><div class=\"metric\">{}</div>{}</div>",
            escape_html(label),
            escape_html(value),
            if hint.is_empty() {
                String::new()
            } else {
                format!("<div class=\"hint\">{}</div>", escape_html(hint))
            }
        );
    }
    html.push_str("</div>");
    html
}

fn error_card(errors: &[String]) -> String {
    let mut html = String::from(
        "<div class=\"card error\"><h2>Some files could not be read</h2><ul class=\"clean small\">",
    );
    for error in errors {
        let _ = write!(html, "<li>{}</li>", escape_html(error));
    }
    html.push_str("</ul></div>");
    html
}

fn empty_state(title: &str, message_html: &str) -> String {
    format!(
        "<div class=\"empty\"><strong>{}</strong><div>{}</div></div>",
        escape_html(title),
        message_html
    )
}

fn inline_list(items: &[String]) -> String {
    if items.is_empty() {
        return String::from("<span class=\"muted\">none</span>");
    }
    let mut html = String::from("<ul class=\"inline-list\">");
    for item in items {
        let _ = write!(html, "<li><code>{}</code></li>", escape_html(item));
    }
    html.push_str("</ul>");
    html
}

fn bullet_list(items: &[String]) -> String {
    if items.is_empty() {
        return String::from("<span class=\"muted\">none</span>");
    }
    let mut html = String::from("<ul class=\"clean\">");
    for item in items {
        let _ = write!(html, "<li>{}</li>", escape_html(item));
    }
    html.push_str("</ul>");
    html
}

fn layout(title: &str, active: &str, token: &str, body: &str) -> String {
    let token_escaped = escape_html(token);
    let tabs = [
        ("overview", "Overview", ""),
        ("findings", "Findings", "findings"),
        ("cryptosec", "CryptoSec", "cryptosec"),
        ("ai", "AI status", "ai"),
        ("settings", "Settings", "settings"),
    ];
    let mut nav = String::new();
    for (key, label, suffix) in tabs {
        let class = if key == active {
            " class=\"active\" aria-current=\"page\""
        } else {
            ""
        };
        let _ = write!(
            nav,
            "<a href=\"/ui/{token_escaped}/{suffix}\"{class}>{label}</a>"
        );
    }
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta http-equiv=\"Content-Security-Policy\" content=\"{UI_META_CSP}\"><title>{} · PCARA</title><style>{CSS}</style></head><body><div class=\"shell\"><header class=\"top\"><div class=\"brand\"><span class=\"logo\">PCARA</span><span class=\"sub\">Local dashboard · analysis read-only</span></div><nav class=\"tabs\" aria-label=\"Dashboard\">{nav}</nav></header>{body}<footer class=\"footer\">Local only: loopback 127.0.0.1 · tokenized URL · no external assets · no network calls &middot; analysis read-only &middot; API keys saved locally</footer></div></body></html>\n",
        escape_html(title)
    )
}

fn standalone_error(title: &str, message: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta http-equiv=\"Content-Security-Policy\" content=\"{UI_META_CSP}\"><title>{} · PCARA</title><style>{CSS}</style></head><body><div class=\"shell\"><div class=\"card\"><h1>{}</h1><p class=\"muted\">{}</p></div></div></body></html>",
        escape_html(title),
        escape_html(title),
        escape_html(message)
    )
}

fn page_head(title: &str, subtitle: &str) -> String {
    format!(
        "<div class=\"page-head\"><h1>{}</h1><p class=\"muted\">{}</p></div>",
        escape_html(title),
        escape_html(subtitle)
    )
}

fn finding_location(finding: &Value) -> String {
    let locations = finding.get("locations").and_then(Value::as_array);
    let Some(location) = locations.and_then(|items| items.first()) else {
        return String::from("—");
    };
    let path = string_field(location, "file_path");
    let start = location
        .get("range")
        .and_then(|range| range.get("start_line"))
        .and_then(Value::as_u64);
    match (path.is_empty(), start) {
        (false, Some(line)) => format!("{path}:{line}"),
        (false, None) => path.to_string(),
        (true, _) => String::from("—"),
    }
}

fn findings_table(findings: &[Value]) -> String {
    if findings.is_empty() {
        return String::from(
            "<div class=\"card\"><p class=\"muted\">No findings in this export. That is not proof of security; check the coverage list below.</p></div>",
        );
    }
    let mut html = String::from(
        "<div class=\"card table-wrap\"><table><thead><tr><th>Severity</th><th>Status</th><th>Finding</th><th>Location</th></tr></thead><tbody>",
    );
    for finding in findings.iter().take(MAX_FINDING_ROWS) {
        let severity = string_field(finding, "severity");
        let status = string_field(finding, "status");
        let rule_id = string_field(finding, "rule_id");
        let title = string_field(finding, "title");
        let description = string_field(finding, "description");
        let title = if title.is_empty() { rule_id } else { title };
        let _ = write!(
            html,
            "<tr><td>{}</td><td>{}</td><td><div><strong>{}</strong></div>{}{}</td><td class=\"mono small\">{}</td></tr>",
            badge(if severity.is_empty() { "unknown" } else { severity }, severity_class(severity)),
            if status.is_empty() {
                String::from("<span class=\"muted\">—</span>")
            } else {
                escape_html(status)
            },
            escape_html(title),
            if rule_id.is_empty() || rule_id == title {
                String::new()
            } else {
                format!("<div class=\"muted small\"><code>{}</code></div>", escape_html(rule_id))
            },
            if description.is_empty() {
                String::new()
            } else {
                format!(
                    "<div class=\"muted small\">{}</div>",
                    escape_html(&truncate_text(description, 280))
                )
            },
            escape_html(&finding_location(finding))
        );
    }
    html.push_str("</tbody></table></div>");
    if findings.len() > MAX_FINDING_ROWS {
        let _ = write!(
            html,
            "<p class=\"muted small\">Showing the first {} of {} findings.</p>",
            MAX_FINDING_ROWS,
            findings.len()
        );
    }
    html
}

fn property_value(component: &Value, name: &str) -> String {
    component
        .get("properties")
        .and_then(Value::as_array)
        .and_then(|properties| {
            properties.iter().find_map(|property| {
                (string_field(property, "name") == name)
                    .then(|| display_value(property.get("value").unwrap_or(&Value::Null)))
            })
        })
        .unwrap_or_default()
}

fn cbom_section(cbom: &Value) -> String {
    let components = cbom.get("components").and_then(Value::as_array);
    let Some(components) = components else {
        return String::from("<div class=\"card\"><h2>CBOM</h2><p class=\"muted\">No CycloneDX components found.</p></div>");
    };
    let algorithms: Vec<&Value> = components
        .iter()
        .filter(|component| string_field(component, "type") == "cryptographic-asset")
        .collect();
    let libraries = components
        .iter()
        .filter(|component| string_field(component, "type") == "library")
        .count();
    let mut html = String::from("<div class=\"card\"><h2>CBOM — cryptographic inventory</h2>");
    let _ = write!(
        html,
        "<p class=\"muted small\">{} algorithm component(s), {} library component(s)</p>",
        algorithms.len(),
        libraries
    );
    if algorithms.is_empty() {
        html.push_str(
            "<p class=\"muted\">No cryptographic algorithm components in this audit.</p></div>",
        );
        return html;
    }
    html.push_str(
        "<div class=\"table-wrap\"><table><thead><tr><th>Algorithm</th><th>Exposure</th><th>Replacement</th><th>Uses</th></tr></thead><tbody>",
    );
    for component in algorithms.iter().take(200) {
        let name = string_field(component, "name");
        let exposure = property_value(component, "pcara:exposure");
        let replacement = property_value(component, "pcara:replacement");
        let uses = property_value(component, "pcara:uses");
        let family = property_value(component, "pcara:family");
        let _ = write!(
            html,
            "<tr><td><strong>{}</strong>{}</td><td>{}</td><td class=\"small\">{}</td><td>{}</td></tr>",
            escape_html(name),
            if family.is_empty() {
                String::new()
            } else {
                format!("<div class=\"muted small\">{}</div>", escape_html(&family))
            },
            if exposure.is_empty() {
                String::from("<span class=\"muted\">—</span>")
            } else {
                badge(&exposure, severity_class(&exposure))
            },
            if replacement.is_empty() {
                String::from("<span class=\"muted\">—</span>")
            } else {
                escape_html(&replacement)
            },
            escape_html(if uses.is_empty() { "—" } else { &uses })
        );
    }
    html.push_str("</tbody></table></div></div>");
    html
}

// ---------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------

fn render_overview(state: &UiState) -> String {
    let (data, errors) = load_export(state);
    let mut body = page_head(
        "Overview",
        "A local, read-only view of PCARA analysis artifacts and CryptoSec audits.",
    );
    if !errors.is_empty() {
        body.push_str(&error_card(&errors));
    }
    if let Some(snapshot) = &data.snapshot {
        let snapshot_id = string_field(snapshot, "snapshot_id");
        let repository = snapshot.get("repository").cloned().unwrap_or(Value::Null);
        let root_name = string_field(&repository, "root_name");
        let vcs = string_field(&repository, "vcs");
        let commit = string_field(&repository, "commit_sha");
        let languages = string_list(snapshot.get("languages"));
        let files = count_field(snapshot, "files");
        let symbols = count_field(snapshot, "symbols");
        let imports = count_field(snapshot, "imports");
        let references = count_field(snapshot, "references");
        let bridges = count_field(snapshot, "bridges");
        let diagnostics = snapshot
            .get("diagnostics")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let graph_nodes = data.graph.as_ref().map_or(0, |g| count_field(g, "nodes"));
        let graph_edges = data.graph.as_ref().map_or(0, |g| count_field(g, "edges"));
        let check_findings = data.findings.as_ref().map_or_else(
            || {
                data.check
                    .as_ref()
                    .and_then(|check| check.pointer("/summary/findings"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
            },
            |items| items.len() as u64,
        );
        body.push_str("<div class=\"card\"><h2>Repository</h2><dl class=\"kv\">");
        let _ = write!(
            body,
            "<dt>Path</dt><dd><code>{}</code></dd>",
            escape_html(&display_path(&state.root))
        );
        if !root_name.is_empty() {
            let _ = write!(body, "<dt>Name</dt><dd>{}</dd>", escape_html(root_name));
        }
        if !vcs.is_empty() || !commit.is_empty() {
            let commit_text = if commit.is_empty() {
                String::new()
            } else {
                format!(
                    " · commit {}",
                    escape_html(&commit.chars().take(12).collect::<String>())
                )
            };
            let _ = write!(
                body,
                "<dt>Revision</dt><dd>{}{}</dd>",
                escape_html(vcs),
                commit_text
            );
        }
        let _ = write!(
            body,
            "<dt>Languages</dt><dd>{}</dd>",
            inline_list(&languages)
        );
        let _ = write!(
            body,
            "<dt>Snapshot</dt><dd><code>{}</code></dd>",
            escape_html(snapshot_id)
        );
        if !errors.is_empty() {
            let _ = write!(
                body,
                "<dt>Load status</dt><dd class=\"bad\">some files could not be read</dd>"
            );
        }
        body.push_str("</dl></div>");
        body.push_str(&metrics(&[
            ("Files", files.to_string(), "discovered"),
            ("Symbols", symbols.to_string(), "declarations"),
            ("Imports", imports.to_string(), "dependency edges"),
            ("References", references.to_string(), "heuristic + resolved"),
            ("Bridges", bridges.to_string(), "cross-language"),
            (
                "Graph",
                format!("{graph_nodes} / {graph_edges}"),
                "nodes / edges",
            ),
            ("Findings", check_findings.to_string(), "from check export"),
        ]));
        if diagnostics > 0 {
            let _ = write!(
                body,
                "<div class=\"card warn\"><h2>Partial analysis</h2><p>{} diagnostic(s) were recorded in the snapshot. Treat results as partial and inspect the snapshot diagnostics.</p></div>",
                diagnostics
            );
        }
        let limitations = string_list(snapshot.get("limitations"));
        if !limitations.is_empty() {
            body.push_str("<div class=\"card\"><h2>Limitations</h2>");
            body.push_str(&bullet_list(&limitations));
            body.push_str("</div>");
        }
        body.push_str("<div class=\"card\"><h2>Explore</h2><div class=\"links\">");
        let token = escape_html(&state.token);
        let _ = write!(
            body,
            "<a href=\"/ui/{token}/findings\">Findings &amp; coverage</a><a href=\"/ui/{token}/cryptosec\">CryptoSec audit</a><a href=\"/ui/{token}/ai\">AI status</a><a href=\"/ui/{token}/settings\">Settings</a>"
        );
        body.push_str("</div></div>");
    } else {
        let root = escape_html(&display_path(&state.root));
        let command = format!(
            "<pre>pcara check {root} --allow-partial --output pcara-out</pre><p class=\"small\">Then reload this page or start <code>pcara ui {root} --export pcara-out</code>.</p>"
        );
        body.push_str(&empty_state("No PCARA export found", &command));
        if let Some(export_dir) = &state.export_dir {
            let _ = write!(
                body,
                "<div class=\"card\"><h2>Configured export</h2><p><code>{}</code> does not contain snapshot.json yet.</p></div>",
                escape_html(&display_path(export_dir))
            );
        }
    }
    if let Some(audit_dir) = &state.audit_dir {
        let _ = write!(
            body,
            "<div class=\"card\"><h2>CryptoSec audit</h2><p class=\"muted small\">Audit directory: <code>{}</code></p><p><a href=\"/ui/{}/cryptosec\">Open CryptoSec view</a></p></div>",
            escape_html(&display_path(audit_dir)),
            escape_html(&state.token)
        );
    }
    layout("Overview", "overview", &state.token, &body)
}

fn render_findings(state: &UiState) -> String {
    let (data, errors) = load_export(state);
    let mut body = page_head(
        "Findings",
        "Open-rule check results and coverage from the PCARA export.",
    );
    if !errors.is_empty() {
        body.push_str(&error_card(&errors));
    }
    if data.check.is_none() && data.findings.is_none() {
        let root = escape_html(&display_path(&state.root));
        let command = format!(
            "<pre>pcara check {root} --allow-partial --output pcara-out</pre><p class=\"small\">Then start <code>pcara ui {root} --export pcara-out</code> to inspect findings and coverage.</p>"
        );
        body.push_str(&empty_state("No check export found", &command));
    }
    if let Some(check) = &data.check {
        let summary = check.get("summary").cloned().unwrap_or(Value::Null);
        let total = data.findings.as_ref().map_or_else(
            || summary.get("findings").and_then(Value::as_u64).unwrap_or(0),
            |items| items.len() as u64,
        );
        let by_severity = summary
            .get("by_severity")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let mut metrics_items: Vec<(&str, String, &str)> =
            vec![("Findings", total.to_string(), "in this export")];
        for severity in ["critical", "high", "medium", "low", "informational", "info"] {
            if let Some(count) = by_severity.get(severity).and_then(Value::as_u64) {
                metrics_items.push((severity, count.to_string(), ""));
            }
        }
        body.push_str(&metrics(&metrics_items));
        let coverage = check.get("coverage").cloned().unwrap_or(Value::Null);
        let rules_run = string_list(coverage.get("rules_run"));
        let not_checked = string_list(coverage.get("not_checked"));
        let files_checked = coverage
            .get("files_checked")
            .and_then(Value::as_object)
            .map(|map| {
                map.iter()
                    .map(|(language, count)| format!("{language}: {}", display_value(count)))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        body.push_str("<div class=\"card\"><h2>Coverage</h2>");
        if !files_checked.is_empty() {
            let _ = write!(
                body,
                "<p><span class=\"muted\">Files checked:</span> {}</p>",
                inline_list(&files_checked)
            );
        }
        let _ = write!(
            body,
            "<p><span class=\"muted\">Rules run:</span> {}</p>",
            inline_list(&rules_run)
        );
        if !not_checked.is_empty() {
            body.push_str("<p class=\"muted small\">Not checked:</p>");
            body.push_str(&bullet_list(&not_checked));
        }
        body.push_str("</div>");
    }
    if let Some(findings) = &data.findings {
        body.push_str("<h2>Findings</h2>");
        body.push_str(&findings_table(findings));
    } else if data.check.is_some() {
        body.push_str(
            "<div class=\"card\"><p class=\"muted\">findings.json is missing from this export; the summary above comes from check.json.</p></div>",
        );
    }
    layout("Findings", "findings", &state.token, &body)
}

fn render_cryptosec(state: &UiState) -> String {
    let mut body = page_head(
        "CryptoSec",
        "EVM and Rust static-audit manifest, findings and CycloneDX 1.7 crypto inventory.",
    );
    if state.audit_dir.is_none() {
        let root = escape_html(&display_path(&state.root));
        let command = format!(
            "<pre>pcara cryptosec audit {root} --output cryptosec-out\npcara ui {root} --audit cryptosec-out</pre><p class=\"small\">Static candidates only; an audit is not a completed professional audit or proof of absence of vulnerabilities.</p>"
        );
        body.push_str(&empty_state("No CryptoSec audit configured", &command));
        return layout("CryptoSec", "cryptosec", &state.token, &body);
    }
    let (data, errors) = load_audit(state);
    if !errors.is_empty() {
        body.push_str(&error_card(&errors));
    }
    let Some(manifest) = &data.manifest else {
        let audit_dir = state
            .audit_dir
            .as_ref()
            .map(|dir| escape_html(&display_path(dir)))
            .unwrap_or_default();
        body.push_str(&empty_state(
            "No CryptoSec audit manifest found",
            &format!(
                "<p><code>{audit_dir}</code> does not contain a readable audit.json.</p><pre>pcara cryptosec audit <repo> --output cryptosec-out</pre>"
            ),
        ));
        return layout("CryptoSec", "cryptosec", &state.token, &body);
    };
    let status = string_field(manifest, "status");
    let audit_id = string_field(manifest, "audit_id");
    let snapshot_id = string_field(manifest, "snapshot_id");
    let project = manifest.get("project").cloned().unwrap_or(Value::Null);
    let repository = project.get("repository").cloned().unwrap_or(Value::Null);
    let ecosystem = string_field(&project, "ecosystem");
    let frameworks = string_list(project.get("frameworks"));
    let summary = manifest
        .get("findings_summary")
        .cloned()
        .unwrap_or(Value::Null);
    let total = summary.get("total").and_then(Value::as_u64).unwrap_or(0);
    let candidates = summary
        .get("candidate_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let validated = summary
        .get("validated_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    body.push_str("<div class=\"card\"><h2>Audit</h2><dl class=\"kv\">");
    let _ = write!(
        body,
        "<dt>Status</dt><dd>{}</dd>",
        badge(
            if status.is_empty() { "unknown" } else { status },
            "sev-info"
        )
    );
    let _ = write!(
        body,
        "<dt>Audit ID</dt><dd><code>{}</code></dd>",
        escape_html(audit_id)
    );
    let _ = write!(
        body,
        "<dt>Snapshot</dt><dd><code>{}</code></dd>",
        escape_html(snapshot_id)
    );
    if !ecosystem.is_empty() {
        let _ = write!(
            body,
            "<dt>Project</dt><dd>{} · {}{}</dd>",
            escape_html(ecosystem),
            inline_list(&frameworks),
            {
                let root_name = string_field(&repository, "root_name");
                if root_name.is_empty() {
                    String::new()
                } else {
                    format!(" · {}", escape_html(root_name))
                }
            }
        );
    }
    if let Some(audit_dir) = &state.audit_dir {
        let _ = write!(
            body,
            "<dt>Directory</dt><dd><code>{}</code></dd>",
            escape_html(&display_path(audit_dir))
        );
        if audit_dir.join("report.html").is_file() {
            let _ = write!(
                body,
                "<dt>Report</dt><dd><a href=\"/ui/{}/cryptosec/report\">Open full HTML report</a></dd>",
                escape_html(&state.token)
            );
        }
    }
    body.push_str("</dl></div>");
    let mut metrics_items: Vec<(&str, String, &str)> = vec![
        ("Findings", total.to_string(), "in audit summary"),
        ("Candidates", candidates.to_string(), "not promoted"),
        ("Validated", validated.to_string(), "human/imported status"),
    ];
    if let Some(by_severity) = summary.get("by_severity").and_then(Value::as_object) {
        for severity in ["critical", "high", "medium", "low", "informational", "info"] {
            if let Some(count) = by_severity.get(severity).and_then(Value::as_u64) {
                metrics_items.push((severity, count.to_string(), ""));
            }
        }
    }
    body.push_str(&metrics(&metrics_items));
    let limitations = string_list(manifest.get("limitations"));
    if !limitations.is_empty() {
        body.push_str("<div class=\"card\"><h2>Limitations</h2>");
        body.push_str(&bullet_list(&limitations));
        body.push_str("</div>");
    }
    let unknowns = string_list(manifest.get("unknowns"));
    if !unknowns.is_empty() {
        body.push_str("<div class=\"card\"><h2>Unknowns</h2>");
        body.push_str(&bullet_list(&unknowns));
        body.push_str("</div>");
    }
    if let Some(sidecars) = manifest.get("sidecars").and_then(Value::as_object) {
        if !sidecars.is_empty() {
            let names: Vec<String> = sidecars.keys().cloned().collect();
            let _ = write!(
                body,
                "<div class=\"card\"><h2>Sidecars</h2><p>{}</p></div>",
                inline_list(&names)
            );
        }
    }
    body.push_str("<h2>Findings</h2>");
    if let Some(findings) = &data.findings {
        body.push_str(&findings_table(findings));
    } else {
        body.push_str(
            "<div class=\"card\"><p class=\"muted\">findings.json is not available in this audit directory.</p></div>",
        );
    }
    if let Some(cbom) = &data.cbom {
        body.push_str(&cbom_section(cbom));
    } else {
        body.push_str("<div class=\"card\"><h2>CBOM</h2><p class=\"muted\">cbom.json is not available in this audit directory.</p></div>");
    }
    layout("CryptoSec", "cryptosec", &state.token, &body)
}

fn render_ai(state: &UiState) -> String {
    let status = crate::ai_status_value();
    let mut body = page_head(
        "AI status",
        "Offline configuration view from pcara-ai; no network calls were made.",
    );
    let configured = status
        .get("provider_configured")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    body.push_str(&metrics(&[
        (
            "Provider configured",
            if configured { "yes" } else { "no" }.to_string(),
            "environment or saved locally",
        ),
        (
            "Default provider",
            string_field(&status, "default_review_provider").to_string(),
            "pcara cryptosec ai-review",
        ),
        (
            "Default model",
            string_field(&status, "default_review_model").to_string(),
            "for opencodego",
        ),
        (
            "Policy",
            string_field(&status, "policy_id").to_string(),
            "restrictive default",
        ),
    ]));
    body.push_str("<div class=\"card\"><h2>Providers</h2><div class=\"table-wrap\"><table><thead><tr><th>Adapter</th><th>State</th></tr></thead><tbody>");
    if let Some(providers) = status.get("providers").and_then(Value::as_object) {
        for (name, configured) in providers {
            let on = configured.as_bool().unwrap_or(false);
            let _ = write!(
                body,
                "<tr><td><code>{}</code></td><td>{}</td></tr>",
                escape_html(name),
                if on {
                    badge("configured", "sev-low")
                } else {
                    badge("not configured", "sev-unknown")
                }
            );
        }
    }
    body.push_str("</tbody></table></div></div>");
    let data_classes = string_list(status.get("data_classes"));
    body.push_str("<div class=\"card\"><h2>Egress policy</h2>");
    let _ = write!(
        body,
        "<p class=\"muted\">Data classes:</p><p>{}</p><p class=\"small muted\">Hosted AI review requires explicit <code>--allow-source-egress PROVIDER</code> and <code>--max-tokens</code> or <code>--max-cost</code>. The default provider/model is <code>opencodego</code>/<code>deepseek-v4.1-flash</code>; OpenCode Go lists 0-day retention under DeepSeek's ZDR agreement, renewed monthly and valid through 2026-12-31 at the time of writing. Recheck current retention terms before a live run. Pricing is deferred until longer testing.</p></div>",
        inline_list(&data_classes)
    );
    body.push_str("<div class=\"card\"><h2>Use from a harness</h2><p class=\"small muted\">MCP tools are available with <code>pcara mcp</code> (offline tools plus <code>pcara_ai_status</code>); add <code>--allow-ai-review</code> to expose <code>pcara_cryptosec_ai_review</code>, which still requires explicit source-egress and budget arguments.</p>");
    let _ = write!(
        body,
        "<p><a href=\"/ui/{}/settings\">Manage API keys in Settings</a></p></div>",
        escape_html(&state.token)
    );
    layout("AI status", "ai", &state.token, &body)
}

fn render_settings(state: &UiState, query: &str) -> String {
    let mut body = page_head(
        "Settings",
        "Dashboard configuration, security details and local AI provider API keys.",
    );
    let notice = if query.split('&').any(|part| part == "saved=1") {
        Some("API key saved locally. New pcara commands, including the next AI review call, will use it.")
    } else if query.split('&').any(|part| part == "cleared=1") {
        Some("Saved API key cleared.")
    } else {
        None
    };
    if let Some(notice) = notice {
        let _ = write!(
            body,
            "<div class=\"card notice\">{}</div>",
            escape_html(notice)
        );
    }
    body.push_str("<div class=\"card\"><h2>API keys</h2>");
    body.push_str(
        "<p class=\"small muted\">Optional API keys for PCARA's own AI review providers. Saved keys live in a local credentials file; environment variables take precedence. Keys are never displayed after saving. On Unix the file is written with mode 0600; on Windows the file ACL is inherited from your user profile, so protect your account.</p>",
    );
    let stored_credentials = config::load_credentials();
    let stored_map = match &stored_credentials {
        Ok(map) => map.clone(),
        Err(error) => {
            body.push_str(&error_card(std::slice::from_ref(error)));
            BTreeMap::new()
        }
    };
    let credentials_display = escape_html(&display_path(&config::credentials_path()));
    let _ = write!(
        body,
        "<p class=\"small muted\">Credentials file: <code>{credentials_display}</code></p>"
    );
    let token = escape_html(&state.token);
    for (env_name, label, _provider_id) in config::PROVIDER_KEYS {
        let status = config::key_status(env_name);
        let has_saved = stored_map.contains_key(env_name) || status.saved_locally;
        let state_badge = if status.configured {
            badge(&format!("configured · {}", status.source), "sev-low")
        } else {
            badge("not configured", "sev-unknown")
        };
        let source_note = if status.environment && status.saved_locally {
            "Environment variable is set and takes precedence over the saved key."
        } else if status.environment {
            "Set by the environment; a saved key would not override it while the environment variable is set."
        } else if status.saved_locally {
            "Saved locally and used by new pcara commands."
        } else {
            "Not configured. Set an environment variable or save a key here."
        };
        let placeholder = if has_saved {
            "Replace saved key"
        } else {
            "Enter API key"
        };
        let clear_button = if has_saved {
            "<button type=\"submit\" name=\"action\" value=\"clear\" class=\"btn secondary\">Clear saved</button>"
        } else {
            ""
        };
        let _ = write!(
            body,
            "<div class=\"key-row\"><div><strong>{}</strong><div class=\"muted small\"><code>{}</code></div><div class=\"small\">{}</div><div class=\"small muted\">{}</div></div><form method=\"post\" action=\"/ui/{}/settings/keys\" class=\"key-form\"><input type=\"hidden\" name=\"key_name\" value=\"{}\"><input type=\"password\" name=\"key_value\" placeholder=\"{}\" autocomplete=\"new-password\" spellcheck=\"false\" aria-label=\"{} API key\"><button type=\"submit\" name=\"action\" value=\"save\" class=\"btn\">Save</button>{}</form></div>",
            escape_html(label),
            escape_html(env_name),
            state_badge,
            escape_html(source_note),
            token,
            escape_html(env_name),
            placeholder,
            escape_html(label),
            clear_button
        );
    }
    body.push_str("</div>");
    body.push_str("<div class=\"card\"><h2>Dashboard configuration</h2><dl class=\"kv\">");
    let _ = write!(
        body,
        "<dt>PCARA version</dt><dd><code>{}</code></dd>",
        escape_html(env!("CARGO_PKG_VERSION"))
    );
    let _ = write!(
        body,
        "<dt>Repository root</dt><dd><code>{}</code></dd>",
        escape_html(&display_path(&state.root))
    );
    let _ = write!(
        body,
        "<dt>Export directory</dt><dd>{}</dd>",
        state
            .export_dir
            .as_ref()
            .map(|path| format!("<code>{}</code>", escape_html(&display_path(path))))
            .unwrap_or_else(|| String::from("<span class=\"muted\">none detected</span>"))
    );
    let _ = write!(
        body,
        "<dt>Audit directory</dt><dd>{}</dd>",
        state
            .audit_dir
            .as_ref()
            .map(|path| format!("<code>{}</code>", escape_html(&display_path(path))))
            .unwrap_or_else(|| String::from("<span class=\"muted\">none detected</span>"))
    );
    let _ = write!(
        body,
        "<dt>Bound address</dt><dd><code>{}</code> (loopback only)</dd>",
        escape_html(&state.addr.to_string())
    );
    body.push_str("<dt>Mode</dt><dd>Analysis pages read-only; API key settings write only the local credentials file</dd>");
    body.push_str("</dl></div>");
    body.push_str("<div class=\"card\"><h2>Security</h2><ul class=\"clean\">");
    body.push_str("<li>Binds only to <code>127.0.0.1</code>; the URL carries a random per-session token.</li>");
    body.push_str("<li>Strict Content-Security-Policy; no external assets, fonts, scripts or network calls.</li>");
    body.push_str("<li>API key changes require the tokenized URL plus a same-origin form POST; keys are never echoed back.</li>");
    body.push_str("<li>No repository code execution or AI provider calls from this dashboard; analysis pages read existing JSON artifacts (snapshot, graph, check, findings, audit, CBOM) from disk on each request.</li>");
    body.push_str("</ul></div>");
    body.push_str("<div class=\"card\"><h2>Commands</h2><pre>pcara check &lt;repo&gt; --allow-partial --output pcara-out\npcara cryptosec audit &lt;repo&gt; --output cryptosec-out\npcara ui &lt;repo&gt; --export pcara-out --audit cryptosec-out</pre><p class=\"small muted\">Default discovery looks for <code>&lt;repo&gt;/pcara-out</code> and <code>&lt;repo&gt;/cryptosec-out</code> when they exist. Saved API keys are read at startup by new <code>pcara</code> commands, including MCP-spawned review calls.</p></div>");
    body.push_str("<div class=\"card\"><h2>About</h2><p class=\"small muted\">PCARA is a deterministic, local code-analysis engine. The HTML report link in the CryptoSec view renders the generated <code>report.html</code> from the audit directory; all other pages are rendered by this dashboard.</p></div>");
    layout("Settings", "settings", &state.token, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::test_support::TestEnv;

    const TOKEN: &str = "test-token-123";

    fn state_for(root: &Path, export: Option<&Path>, audit: Option<&Path>) -> UiState {
        UiState {
            root: root.to_path_buf(),
            export_dir: export.map(Path::to_path_buf),
            audit_dir: audit.map(Path::to_path_buf),
            addr: "127.0.0.1:9".parse().expect("addr"),
            token: TOKEN.to_string(),
        }
    }

    fn prefixed(suffix: &str) -> String {
        format!("/ui/{TOKEN}/{suffix}")
    }

    fn get(state: &UiState, suffix: &str) -> UiResponse {
        route(
            state,
            &HttpRequest {
                method: "GET".to_string(),
                target: prefixed(suffix),
                headers: BTreeMap::new(),
                body: Vec::new(),
            },
        )
    }

    fn post_settings(state: &UiState, headers: &[(&str, &str)], body: &str) -> UiResponse {
        let headers = headers
            .iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), (*value).to_string()))
            .collect();
        route(
            state,
            &HttpRequest {
                method: "POST".to_string(),
                target: prefixed("settings/keys"),
                headers,
                body: body.as_bytes().to_vec(),
            },
        )
    }

    fn body_text(response: &UiResponse) -> String {
        String::from_utf8_lossy(&response.body).into_owned()
    }

    fn extra_header<'a>(response: &'a UiResponse, name: &str) -> Option<&'a str> {
        response
            .extra_headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn write_json(path: &Path, value: &Value) {
        fs::write(path, serde_json::to_vec(value).expect("serialize")).expect("write JSON");
    }

    fn write_rich_export(dir: &Path) {
        fs::create_dir_all(dir).expect("export dir");
        write_json(
            &dir.join("snapshot.json"),
            &json!({
                "snapshot_id": "snap-001",
                "repository": {
                    "root_name": "demo-repo",
                    "vcs": "git",
                    "commit_sha": "abcdef1234567890"
                },
                "languages": [
                    "Rust",
                    {"language_id": "python"},
                    {"name": "Go"},
                    {"other": true},
                    7
                ],
                "files": [{"path": "src/lib.rs"}],
                "symbols": 12,
                "imports": 3,
                "references": 4,
                "bridges": 1,
                "diagnostics": [{"message": "partial"}],
                "limitations": ["Only Rust was fully analyzed"]
            }),
        );
        write_json(
            &dir.join("graph.json"),
            &json!({"nodes": [{"id": 1}, {"id": 2}], "edges": [{"from": 1, "to": 2}]}),
        );
        write_json(
            &dir.join("check.json"),
            &json!({
                "summary": {
                    "findings": 3,
                    "by_severity": {
                        "critical": 1,
                        "high": 2,
                        "medium": 0,
                        "low": 0,
                        "informational": 1,
                        "info": 1,
                        "other": 9
                    }
                },
                "coverage": {
                    "rules_run": ["PQC-INV-001", {"name": "RULE-2"}],
                    "not_checked": ["Rust unsafe review"],
                    "files_checked": {"rust": 4, "python": 2}
                }
            }),
        );
        write_json(
            &dir.join("findings.json"),
            &json!([
                {
                    "severity": "High",
                    "status": "open",
                    "rule_id": "PQC-INV-001",
                    "title": "Invented <finding>",
                    "description": "long description ".repeat(40),
                    "locations": [{
                        "file_path": "src/lib.rs",
                        "range": {"start_line": 42}
                    }]
                },
                {
                    "severity": "",
                    "status": "",
                    "rule_id": "RULE-2",
                    "title": "",
                    "description": "",
                    "locations": []
                },
                {
                    "severity": "unexpected",
                    "title": "Path only",
                    "locations": [{"file_path": "plain.rs"}, {"file_path": "second.rs"}]
                }
            ]),
        );
    }

    fn write_rich_audit(dir: &Path) {
        fs::create_dir_all(dir).expect("audit dir");
        write_json(
            &dir.join("audit.json"),
            &json!({
                "status": "partial",
                "audit_id": "audit-001",
                "snapshot_id": "snap-001",
                "project": {
                    "ecosystem": "rust",
                    "frameworks": ["anchor", {"name": "soroban"}],
                    "repository": {"root_name": "demo-repo"}
                },
                "findings_summary": {
                    "total": 2,
                    "candidate_count": 3,
                    "validated_count": 1,
                    "by_severity": {"critical": 1, "high": 1, "other": 4}
                },
                "limitations": ["static candidates only"],
                "unknowns": ["runtime behavior"],
                "sidecars": {"slither": {"status": "ran"}}
            }),
        );
        write_json(
            &dir.join("findings.json"),
            &json!([{
                "severity": "critical",
                "status": "candidate",
                "rule_id": "CS-001",
                "title": "Reentrancy",
                "locations": [{
                    "file_path": "src/Vault.sol",
                    "range": {"start_line": 10}
                }]
            }]),
        );
        write_json(
            &dir.join("cbom.json"),
            &json!({
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "name": "RSA-2048",
                        "properties": [
                            {"name": "pcara:exposure", "value": "high"},
                            {"name": "pcara:replacement", "value": "ML-KEM-768"},
                            {"name": "pcara:uses", "value": 3},
                            {"name": "pcara:family", "value": "RSA"}
                        ]
                    },
                    {
                        "type": "cryptographic-asset",
                        "name": "SHA-1",
                        "properties": [{"name": "pcara:exposure"}]
                    },
                    {"type": "library", "name": "openssl"}
                ]
            }),
        );
        fs::write(
            dir.join("report.html"),
            "<!doctype html><html><body>audit report</body></html>",
        )
        .expect("report");
    }

    fn raw_exchange(addr: SocketAddr, request: &[u8]) -> String {
        let mut stream = TcpStream::connect(addr).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        if !request.is_empty() {
            stream.write_all(request).expect("write request");
        }
        stream
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown write");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).expect("read response");
        String::from_utf8_lossy(&raw).into_owned()
    }

    #[test]
    fn html_escaping_covers_markup_and_quotes() {
        assert_eq!(
            escape_html("<a href=\"x\">'&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;"
        );
    }

    #[test]
    fn finding_location_and_counts_handle_missing_fields() {
        assert_eq!(finding_location(&json!({})), "—");
        assert_eq!(
            finding_location(&json!({
                "locations": [{"file_path": "src/lib.rs", "range": {"start_line": 12}}]
            })),
            "src/lib.rs:12"
        );
        assert_eq!(
            finding_location(&json!({"locations": [{"file_path": "plain.rs"}]})),
            "plain.rs"
        );
        assert_eq!(count_field(&json!({"files": [1, 2, 3]}), "files"), 3);
        assert_eq!(count_field(&json!({"files": 7}), "files"), 7);
        assert_eq!(count_field(&json!({"files": {"a": 1}}), "files"), 1);
        assert_eq!(count_field(&json!({}), "files"), 0);
    }

    #[test]
    fn route_renders_rich_audit_and_export_pages() {
        let env = TestEnv::new();
        let root = env.path().join("repo");
        let export = env.path().join("export");
        let audit = env.path().join("audit");
        fs::create_dir_all(&root).expect("root");
        write_rich_export(&export);
        write_rich_audit(&audit);
        let state = state_for(&root, Some(&export), Some(&audit));

        let overview = get(&state, "");
        assert_eq!(overview.status, 200);
        let text = body_text(&overview);
        assert!(text.contains("demo-repo"));
        assert!(text.contains("abcdef123456"));
        assert!(text.contains("python"));
        assert!(text.contains("Partial analysis"));
        assert!(text.contains("Only Rust was fully analyzed"));
        assert!(text.contains("2 / 1"));
        assert!(text.contains("aria-current=\"page\""));
        assert!(!text.contains("<script"));

        let findings = get(&state, "findings");
        assert_eq!(findings.status, 200);
        let text = body_text(&findings);
        assert!(text.contains("Invented &lt;finding&gt;"));
        assert!(text.contains("PQC-INV-001"));
        assert!(text.contains("src/lib.rs:42"));
        assert!(text.contains("..."));
        assert!(text.contains("Files checked:"));
        assert!(text.contains("Not checked:"));
        assert!(text.contains("Rust unsafe review"));
        assert!(text.contains("Rules run:"));
        assert!(text.contains("sev-high"));
        assert!(text.contains("unknown"));
        assert!(text.contains("—"));

        let cryptosec = get(&state, "cryptosec");
        assert_eq!(cryptosec.status, 200);
        let text = body_text(&cryptosec);
        assert!(text.contains("audit-001"));
        assert!(text.contains("Open full HTML report"));
        assert!(text.contains("anchor"));
        assert!(text.contains("soroban"));
        assert!(text.contains("static candidates only"));
        assert!(text.contains("runtime behavior"));
        assert!(text.contains("slither"));
        assert!(text.contains("RSA-2048"));
        assert!(text.contains("ML-KEM-768"));
        assert!(text.contains("cryptographic inventory"));
        assert!(text.contains("SHA-1"));
        assert!(text.contains("2 algorithm component(s), 1 library component(s)"));
        assert!(text.contains("CS-001"));
        assert!(text.contains("Reentrancy"));

        let report = get(&state, "cryptosec/report");
        assert_eq!(report.status, 200);
        assert_eq!(report.content_security_policy, REPORT_CSP);
        assert!(body_text(&report).contains("audit report"));

        let ai = get(&state, "ai");
        assert_eq!(ai.status, 200);
        let text = body_text(&ai);
        assert!(text.contains("AI status"));
        assert!(text.contains("deepseek-v4.1-flash"));
        assert!(text.contains("Egress policy"));
        assert!(text.contains("opencodego"));

        let settings = get(&state, "settings");
        assert_eq!(settings.status, 200);
        let text = body_text(&settings);
        assert!(text.contains("OPENCODE_API_KEY"));
        assert!(text.contains("Enter API key"));
        assert!(text.contains("not configured"));
        assert!(text.contains("Credentials file:"));
        assert!(text.contains("Bound address"));

        let saved = get(&state, "settings?saved=1");
        assert!(body_text(&saved).contains("API key saved locally"));
        let cleared = get(&state, "settings?cleared=1");
        assert!(body_text(&cleared).contains("Saved API key cleared"));
        let plain = get(&state, "settings?other=1");
        assert!(!body_text(&plain).contains("API key saved locally"));
        let missing = get(&state, "no-such-page");
        assert_eq!(missing.status, 404);
    }

    #[test]
    fn route_handles_tokens_methods_and_empty_states() {
        let env = TestEnv::new();
        let root = env.path().join("repo");
        fs::create_dir_all(&root).expect("root");
        let state = state_for(&root, None, None);

        let wrong_token = route(
            &state,
            &HttpRequest {
                method: "GET".to_string(),
                target: "/ui/wrong/".to_string(),
                headers: BTreeMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(wrong_token.status, 404);
        let outside = route(
            &state,
            &HttpRequest {
                method: "GET".to_string(),
                target: "/other".to_string(),
                headers: BTreeMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(outside.status, 404);

        let bare_get = route(
            &state,
            &HttpRequest {
                method: "GET".to_string(),
                target: format!("/ui/{TOKEN}"),
                headers: BTreeMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(bare_get.status, 302);
        let expected_location = format!("/ui/{TOKEN}/");
        assert_eq!(
            extra_header(&bare_get, "Location"),
            Some(expected_location.as_str())
        );
        let bare_post = route(
            &state,
            &HttpRequest {
                method: "POST".to_string(),
                target: format!("/ui/{TOKEN}"),
                headers: BTreeMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(bare_post.status, 404);

        let post_readonly = route(
            &state,
            &HttpRequest {
                method: "POST".to_string(),
                target: prefixed("findings"),
                headers: BTreeMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(post_readonly.status, 405);
        assert_eq!(extra_header(&post_readonly, "Allow"), Some("GET"));

        let get_settings_keys = get(&state, "settings/keys");
        assert_eq!(get_settings_keys.status, 404);
        let put_settings_keys = route(
            &state,
            &HttpRequest {
                method: "PUT".to_string(),
                target: prefixed("settings/keys"),
                headers: BTreeMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(put_settings_keys.status, 405);
        assert_eq!(extra_header(&put_settings_keys, "Allow"), Some("POST"));

        let put_root = route(
            &state,
            &HttpRequest {
                method: "PUT".to_string(),
                target: prefixed(""),
                headers: BTreeMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(put_root.status, 405);
        assert_eq!(extra_header(&put_root, "Allow"), Some("GET"));

        let overview = body_text(&get(&state, ""));
        assert!(overview.contains("No PCARA export found"));
        let findings = body_text(&get(&state, "findings"));
        assert!(findings.contains("No check export found"));
        let cryptosec = body_text(&get(&state, "cryptosec"));
        assert!(cryptosec.contains("No CryptoSec audit configured"));
        let report = get(&state, "cryptosec/report");
        assert_eq!(report.status, 404);
        assert!(body_text(&report).contains("No CryptoSec audit directory is loaded"));

        let empty_export = env.path().join("empty-export");
        fs::create_dir_all(&empty_export).expect("empty export");
        let empty_audit = env.path().join("empty-audit");
        fs::create_dir_all(&empty_audit).expect("empty audit");
        let state = state_for(&root, Some(&empty_export), Some(&empty_audit));
        let overview = body_text(&get(&state, ""));
        assert!(overview.contains("Configured export"));
        assert!(overview.contains("does not contain snapshot.json"));
        assert!(overview.contains("Open CryptoSec view"));
        let cryptosec = body_text(&get(&state, "cryptosec"));
        assert!(cryptosec.contains("No CryptoSec audit manifest found"));
        let report = get(&state, "cryptosec/report");
        assert_eq!(report.status, 404);
        assert!(body_text(&report).contains("report.html is not available"));
    }

    #[test]
    fn route_reports_malformed_artifacts_and_handles_minimal_data() {
        let env = TestEnv::new();
        let root = env.path().join("repo");
        fs::create_dir_all(&root).expect("root");

        let export = env.path().join("bad-export");
        fs::create_dir_all(&export).expect("export");
        fs::write(export.join("snapshot.json"), "{broken").expect("write");
        fs::write(export.join("graph.json"), "{}").expect("write");
        fs::create_dir(export.join("check.json")).expect("check dir");
        write_json(&export.join("findings.json"), &json!({"not": "an array"}));
        let audit = env.path().join("bad-audit");
        fs::create_dir_all(&audit).expect("audit");
        fs::write(audit.join("audit.json"), "{broken").expect("write");
        write_json(&audit.join("findings.json"), &json!({"not": "array"}));
        fs::write(audit.join("cbom.json"), "[]").expect("write");
        fs::create_dir(audit.join("report.html")).expect("report dir");

        let state = state_for(&root, Some(&export), Some(&audit));
        let overview = body_text(&get(&state, ""));
        assert!(overview.contains("Some files could not be read"));
        assert!(overview.contains("invalid JSON"));
        assert!(overview.contains("is not a regular file"));
        assert!(overview.contains("No PCARA export found"));
        let findings = body_text(&get(&state, "findings"));
        assert!(findings.contains("expected a JSON array of findings"));
        assert!(findings.contains("No check export found"));
        let cryptosec = body_text(&get(&state, "cryptosec"));
        assert!(cryptosec.contains("No CryptoSec audit manifest found"));
        assert!(cryptosec.contains("invalid JSON"));
        assert_eq!(get(&state, "cryptosec/report").status, 404);

        let mixed_export = env.path().join("mixed-export");
        fs::create_dir_all(&mixed_export).expect("mixed export");
        write_json(
            &mixed_export.join("snapshot.json"),
            &json!({
                "snapshot_id": "snap-mixed",
                "repository": {"root_name": "mixed-repo", "vcs": "git"},
                "languages": [],
                "files": [],
                "diagnostics": []
            }),
        );
        fs::write(mixed_export.join("graph.json"), "{broken").expect("write");
        let state = state_for(&root, Some(&mixed_export), None);
        let overview = body_text(&get(&state, ""));
        assert!(overview.contains("Load status"));
        assert!(overview.contains("some files could not be read"));
        assert!(overview.contains("snap-mixed"));
        assert!(overview.contains("mixed-repo"));

        let minimal_export = env.path().join("minimal-export");
        fs::create_dir_all(&minimal_export).expect("minimal export");
        write_json(
            &minimal_export.join("snapshot.json"),
            &json!({"snapshot_id": "snap-min"}),
        );
        write_json(
            &minimal_export.join("check.json"),
            &json!({"summary": {"findings": 7}}),
        );
        let minimal_audit = env.path().join("minimal-audit");
        fs::create_dir_all(&minimal_audit).expect("minimal audit");
        write_json(
            &minimal_audit.join("audit.json"),
            &json!({"audit_id": "audit-min"}),
        );
        let state = state_for(&root, Some(&minimal_export), Some(&minimal_audit));
        let overview = body_text(&get(&state, ""));
        assert!(overview.contains("snap-min"));
        assert!(overview.contains(">7<"));
        assert!(overview.contains("<span class=\"muted\">none</span>"));
        let findings = body_text(&get(&state, "findings"));
        assert!(findings.contains("findings.json is missing from this export"));
        assert!(findings.contains("<span class=\"muted\">none</span>"));
        let cryptosec = body_text(&get(&state, "cryptosec"));
        assert!(cryptosec.contains("findings.json is not available in this audit directory"));
        assert!(cryptosec.contains("cbom.json is not available in this audit directory"));
        assert!(!cryptosec.contains("Open full HTML report"));
        assert!(!cryptosec.contains("<dt>Project</dt>"));
        assert_eq!(get(&state, "cryptosec/report").status, 404);
    }

    #[test]
    fn tables_truncate_long_lists_and_handle_cbom_edge_cases() {
        let findings: Vec<Value> = (0..=MAX_FINDING_ROWS)
            .map(|index| {
                json!({
                    "severity": "low",
                    "rule_id": format!("R-{index}"),
                    "title": "Finding",
                    "status": "open"
                })
            })
            .collect();
        let html = findings_table(&findings);
        assert!(html.contains("Showing the first 500 of 501 findings."));
        assert!(html.contains("R-0"));
        assert!(html.contains("R-499"));
        assert!(!html.contains("R-500"));
        assert!(findings_table(&[]).contains("No findings in this export"));

        let no_cbom = cbom_section(&json!({}));
        assert!(no_cbom.contains("No CycloneDX components found."));
        let no_algorithms =
            cbom_section(&json!({"components": [{"type": "library", "name": "openssl"}]}));
        assert!(no_algorithms.contains("No cryptographic algorithm components"));
        assert!(no_algorithms.contains("0 algorithm component(s), 1 library component(s)"));
    }

    #[test]
    fn settings_post_validates_requests_and_persists_keys() {
        let env = TestEnv::new();
        let root = env.path().join("repo");
        fs::create_dir_all(&root).expect("root");
        let state = state_for(&root, None, None);
        let origin = format!("http://{}", state.addr);
        let form = "application/x-www-form-urlencoded";

        let evil = post_settings(
            &state,
            &[("Content-Type", form), ("Origin", "http://evil.example")],
            "action=save&key_name=OPENCODE_API_KEY&key_value=oc_key_123",
        );
        assert_eq!(evil.status, 403);

        let null_without_fetch = post_settings(
            &state,
            &[("Content-Type", form), ("Origin", "null")],
            "action=save&key_name=OPENCODE_API_KEY&key_value=oc_key_123",
        );
        assert_eq!(null_without_fetch.status, 403);

        let wrong_type = post_settings(
            &state,
            &[("Content-Type", "text/plain"), ("Origin", origin.as_str())],
            "action=save&key_name=OPENCODE_API_KEY&key_value=oc_key_123",
        );
        assert_eq!(wrong_type.status, 415);

        let unknown_action = post_settings(
            &state,
            &[("Content-Type", form), ("Origin", origin.as_str())],
            "action=delete&key_name=OPENCODE_API_KEY",
        );
        assert_eq!(unknown_action.status, 400);
        assert!(body_text(&unknown_action).contains("Unknown settings action"));

        let placeholder = post_settings(
            &state,
            &[("Content-Type", form), ("Origin", origin.as_str())],
            "action=save&key_name=OPENCODE_API_KEY&key_value=your_key_here",
        );
        assert_eq!(placeholder.status, 400);
        assert!(body_text(&placeholder).contains("Could not save API key"));

        let saved = post_settings(
            &state,
            &[("Content-Type", form), ("Origin", origin.as_str())],
            "action=save&key_name=OPENCODE_API_KEY&key_value=oc%5Fkey%2D123",
        );
        assert_eq!(saved.status, 303);
        let expected_saved = format!("/ui/{TOKEN}/settings?saved=1");
        assert_eq!(
            extra_header(&saved, "Location"),
            Some(expected_saved.as_str())
        );
        assert!(!body_text(&saved).contains("oc_key-123"));

        let saved_second = post_settings(
            &state,
            &[
                (
                    "Content-Type",
                    "application/x-www-form-urlencoded; charset=UTF-8",
                ),
                ("Origin", "null"),
                ("Sec-Fetch-Site", "same-origin"),
            ],
            "action=save&key_name=OPENAI_API_KEY&key_value=sk-openai-123",
        );
        assert_eq!(saved_second.status, 303);

        let settings = body_text(&get(&state, "settings"));
        assert!(settings.contains("configured · saved locally"));
        assert!(settings.contains("Saved locally and used by new pcara commands."));
        assert!(settings.contains("Replace saved key"));
        assert!(settings.contains("Clear saved"));
        assert!(!settings.contains("oc_key-123"));
        assert!(!settings.contains("sk-openai-123"));

        std::env::set_var("OPENCODE_API_KEY", "oc_env_123");
        let settings_env = body_text(&get(&state, "settings"));
        assert!(settings_env.contains("configured · environment"));
        assert!(settings_env
            .contains("Environment variable is set and takes precedence over the saved key."));
        assert!(!settings_env.contains("oc_env_123"));

        let cleared_via_post = post_settings(
            &state,
            &[("Content-Type", form), ("Origin", origin.as_str())],
            "action=clear&key_name=OPENCODE_API_KEY",
        );
        assert_eq!(cleared_via_post.status, 303);
        let expected_cleared = format!("/ui/{TOKEN}/settings?cleared=1");
        assert_eq!(
            extra_header(&cleared_via_post, "Location"),
            Some(expected_cleared.as_str())
        );
        let settings_env_only = body_text(&get(&state, "settings"));
        assert!(settings_env_only.contains(
            "Set by the environment; a saved key would not override it while the environment variable is set."
        ));
        std::env::remove_var("OPENCODE_API_KEY");

        let clear_second = post_settings(
            &state,
            &[("Content-Type", form), ("Origin", origin.as_str())],
            "action=clear&key_name=OPENAI_API_KEY",
        );
        assert_eq!(clear_second.status, 303);
        let settings_cleared = body_text(&get(&state, "settings"));
        assert!(!settings_cleared.contains("Clear saved"));
        assert!(!settings_cleared.contains("configured ·"));

        let clear_unknown = post_settings(
            &state,
            &[("Content-Type", form), ("Origin", origin.as_str())],
            "action=clear&key_name=NOT_A_KEY",
        );
        assert_eq!(clear_unknown.status, 400);
        assert!(body_text(&clear_unknown).contains("Could not clear API key"));

        let save_unknown = post_settings(
            &state,
            &[("Content-Type", form), ("Origin", origin.as_str())],
            "action=save&key_name=NOT_A_KEY&key_value=abc",
        );
        assert_eq!(save_unknown.status, 400);
        assert!(body_text(&save_unknown).contains("unknown API key setting"));

        fs::write(env.path().join("credentials.json"), "{broken").expect("write");
        let broken = body_text(&get(&state, "settings"));
        assert!(broken.contains("Some files could not be read"));
        assert!(broken.contains("is not valid JSON"));
    }

    #[test]
    fn form_parsing_and_formatting_helpers_cover_edge_cases() {
        let parsed = parse_form_body("a=1&&b=two+words&c=%2B%2f%zz%&bare&empty=");
        assert_eq!(parsed.get("a").map(String::as_str), Some("1"));
        assert_eq!(parsed.get("b").map(String::as_str), Some("two words"));
        assert_eq!(parsed.get("c").map(String::as_str), Some("+/%zz%"));
        assert_eq!(parsed.get("bare").map(String::as_str), Some(""));
        assert_eq!(parsed.get("empty").map(String::as_str), Some(""));
        assert_eq!(percent_decode_form("abc%"), "abc%");
        assert_eq!(percent_decode_form("%FF"), "\u{FFFD}");
        assert_eq!(hex_digit(b'a'), Some(10));
        assert_eq!(hex_digit(b'F'), Some(15));
        assert_eq!(hex_digit(b'g'), None);

        assert_eq!(display_path(Path::new(r"\\?\C:\repo")), r"C:\repo");
        assert_eq!(
            display_path(Path::new(r"\\?\UNC\server\share\repo")),
            r"\\server\share\repo"
        );
        assert_eq!(display_path(Path::new("plain/path")), "plain/path");
        assert_eq!(truncate_text("short", 10), "short");
        assert_eq!(truncate_text("abcdef", 3), "abc...");
        assert_eq!(truncate_text("héllo", 2), "hé...");
        assert_eq!(display_value(&json!("text")), "text");
        assert_eq!(display_value(&Value::Null), "");
        assert_eq!(display_value(&json!(7)), "7");
        assert_eq!(display_value(&json!({"a": 1})), r#"{"a":1}"#);

        assert_eq!(
            string_list(Some(&json!([
                "a",
                1,
                {"language_id": "rust"},
                {"name": "Go"},
                {"other": true}
            ]))),
            vec!["a".to_string(), "rust".to_string(), "Go".to_string()]
        );
        let keys = string_list(Some(&json!({"k2": 2, "k1": 1})));
        assert_eq!(keys.len(), 2);
        assert!(keys.contains(&"k1".to_string()));
        assert!(keys.contains(&"k2".to_string()));
        assert!(string_list(None).is_empty());
        assert!(string_list(Some(&json!("not a list"))).is_empty());
        for (severity, class) in [
            ("Critical", "sev-critical"),
            ("high", "sev-high"),
            (" medium ", "sev-medium"),
            ("LOW", "sev-low"),
            ("informational", "sev-informational"),
            ("Info", "sev-info"),
            ("other", "sev-unknown"),
        ] {
            assert_eq!(severity_class(severity), class);
        }
        let component = json!({
            "properties": [
                {"name": "pcara:exposure", "value": "high"},
                {"name": "pcara:replacement", "value": null}
            ]
        });
        assert_eq!(property_value(&component, "pcara:exposure"), "high");
        assert_eq!(property_value(&component, "pcara:replacement"), "");
        assert_eq!(property_value(&component, "missing"), "");
        assert_eq!(property_value(&json!({}), "missing"), "");

        assert!(inline_list(&[]).contains("none"));
        assert!(bullet_list(&[]).contains("none"));
        assert!(inline_list(&["<x>".to_string()]).contains("&lt;x&gt;"));
        assert!(bullet_list(&["<y>".to_string()]).contains("&lt;y&gt;"));
        assert!(error_card(&["bad <file>".to_string()]).contains("bad &lt;file&gt;"));
        let metrics_html = metrics(&[
            ("Label", "1".to_string(), "hint"),
            ("Zero", "0".to_string(), ""),
        ]);
        assert!(metrics_html.contains("<div class=\"hint\">hint</div>"));
        assert!(!metrics_html.contains("<div class=\"hint\"></div>"));
        let empty = empty_state("<Title>", "<b>body</b>");
        assert!(empty.contains("&lt;Title&gt;"));
        assert!(empty.contains("<b>body</b>"));
        let page = page_head("<H1>", "<sub>");
        assert!(page.contains("&lt;H1&gt;"));
        assert!(page.contains("&lt;sub&gt;"));
        assert_eq!(reason_phrase(200), "OK");
        assert_eq!(reason_phrase(302), "Found");
        assert_eq!(reason_phrase(303), "See Other");
        assert_eq!(reason_phrase(400), "Bad Request");
        assert_eq!(reason_phrase(403), "Forbidden");
        assert_eq!(reason_phrase(404), "Not Found");
        assert_eq!(reason_phrase(405), "Method Not Allowed");
        assert_eq!(reason_phrase(415), "Unsupported Media Type");
        assert_eq!(reason_phrase(431), "Request Header Fields Too Large");
        assert_eq!(reason_phrase(500), "Internal Server Error");
        assert_eq!(reason_phrase(599), "Error");
    }

    #[test]
    fn directory_resolution_validates_paths() {
        let temp = tempfile::tempdir().expect("temp");
        let dir = temp.path().join("repo");
        fs::create_dir_all(&dir).expect("dir");
        let file = temp.path().join("file.txt");
        fs::write(&file, "x").expect("file");

        let resolved = canonical_dir(&dir, "repository").expect("canonical dir");
        assert!(resolved.is_dir());
        let missing_error = canonical_dir(&temp.path().join("missing"), "repository")
            .expect_err("missing")
            .to_string();
        assert!(
            missing_error.contains("cannot resolve repository directory"),
            "{missing_error}"
        );
        let file_error = canonical_dir(&file, "repository")
            .expect_err("file")
            .to_string();
        assert!(
            file_error.contains("is not a repository directory"),
            "{file_error}"
        );

        let default_existing = resolve_optional_dir(None, dir.clone(), "export").expect("existing");
        assert!(default_existing.is_some());
        let default_missing =
            resolve_optional_dir(None, temp.path().join("absent"), "export").expect("absent");
        assert!(default_missing.is_none());
        let explicit =
            resolve_optional_dir(Some(dir.clone()), temp.path().join("absent"), "export")
                .expect("explicit");
        assert!(explicit.is_some());
        let explicit_missing =
            resolve_optional_dir(Some(temp.path().join("absent")), dir.clone(), "export")
                .expect_err("explicit missing");
        assert!(explicit_missing
            .to_string()
            .contains("cannot resolve export directory"));
        let explicit_file = resolve_optional_dir(Some(file), dir, "audit").expect_err("file");
        assert!(explicit_file.to_string().contains("not a audit directory"));
    }

    #[test]
    fn run_reports_invalid_paths_before_serving() {
        let temp = tempfile::tempdir().expect("temp");
        let missing = temp.path().join("missing");
        let error = run(UiArgs {
            root: missing,
            export: None,
            audit: None,
            port: 0,
            json: true,
        })
        .expect_err("missing root");
        assert!(error
            .to_string()
            .contains("cannot resolve repository directory"));
        let file = temp.path().join("file.txt");
        fs::write(&file, "x").expect("file");
        let error = run(UiArgs {
            root: file,
            export: None,
            audit: None,
            port: 0,
            json: false,
        })
        .expect_err("file root");
        assert!(error.to_string().contains("is not a repository directory"));
    }

    #[test]
    fn server_handles_connections_and_shuts_down() {
        let env = TestEnv::new();
        let root = env.path().join("repo");
        fs::create_dir_all(&root).expect("root");
        let occupied = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("occupied listener");
        let occupied_port = occupied.local_addr().expect("occupied addr").port();
        let bind_error = UiServer::bind(root.clone(), None, None, occupied_port)
            .expect_err("port already in use");
        assert!(bind_error.to_string().contains("could not bind ui server"));
        drop(occupied);
        let server = UiServer::bind(root.clone(), None, None, 0).expect("bind");
        let addr = server.local_addr();
        assert!(addr.ip().is_loopback());
        assert_ne!(addr.port(), 0);
        let url = server.url();
        let prefix = format!("http://{addr}/ui/");
        assert!(url.starts_with(&prefix));
        assert!(url.ends_with('/'));
        let token = url[prefix.len()..url.len() - 1].to_string();
        assert_eq!(token.len(), 64);
        assert!(token.chars().all(|ch| ch.is_ascii_hexdigit()));
        let debug = format!("{server:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(&token));

        let shutdown = Arc::new(AtomicBool::new(false));
        let thread_shutdown = Arc::clone(&shutdown);
        let handle = thread::spawn(move || server.serve_with_shutdown(thread_shutdown));

        let root_path = format!("/ui/{token}/");
        let ok = raw_exchange(
            addr,
            format!("GET {root_path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        );
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"), "{ok}");
        assert!(ok.contains("Content-Security-Policy: default-src 'none'"));
        assert!(ok.contains("Cross-Origin-Resource-Policy: same-origin"));
        assert!(ok.contains("Cache-Control: no-store"));

        let redirect = raw_exchange(
            addr,
            format!("GET /ui/{token} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        );
        assert!(redirect.starts_with("HTTP/1.1 302 Found\r\n"), "{redirect}");
        assert!(redirect.contains(&format!("Location: {root_path}\r\n")));

        let bad = raw_exchange(addr, b"NOT-HTTP\r\n\r\n");
        assert!(bad.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{bad}");

        let malformed_length = format!(
            "POST {root_path}settings/keys HTTP/1.1\r\nHost: {addr}\r\nContent-Length: nope\r\n\r\n"
        );
        let malformed = raw_exchange(addr, malformed_length.as_bytes());
        assert!(
            malformed.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{malformed}"
        );

        let too_large_body = format!(
            "POST {root_path}settings/keys HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n\r\n",
            MAX_REQUEST_BODY_BYTES + 1
        );
        let too_large = raw_exchange(addr, too_large_body.as_bytes());
        assert!(
            too_large.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
            "{too_large}"
        );

        let huge_header = format!(
            "GET {root_path} HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
            "a".repeat(MAX_REQUEST_HEAD_BYTES + 256)
        );
        let huge = raw_exchange(addr, huge_header.as_bytes());
        assert!(
            huge.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
            "{huge}"
        );

        let short_body = format!(
            "POST {root_path}settings/keys HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 5\r\n\r\nab"
        );
        let truncated = raw_exchange(addr, short_body.as_bytes());
        assert!(
            truncated.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{truncated}"
        );

        let empty_head = raw_exchange(addr, b"\r\n\r\n");
        assert!(
            empty_head.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{empty_head}"
        );
        let incomplete_line = raw_exchange(addr, b"GET\r\n\r\n");
        assert!(
            incomplete_line.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{incomplete_line}"
        );
        let empty_connection = raw_exchange(addr, b"");
        assert!(empty_connection.is_empty(), "{empty_connection}");

        let save_body = "action=save&key_name=OPENCODE_API_KEY&key_value=oc_server_key";
        let save_request = format!(
            "POST {root_path}settings/keys HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nOrigin: http://{addr}\r\nContent-Length: {}\r\n\r\n{save_body}",
            save_body.len()
        );
        let saved = raw_exchange(addr, save_request.as_bytes());
        assert!(saved.starts_with("HTTP/1.1 303 See Other\r\n"), "{saved}");
        assert!(saved.contains(&format!("Location: {root_path}settings?saved=1\r\n")));
        assert!(!saved.contains("oc_server_key"));

        let forbidden = raw_exchange(
            addr,
            format!(
                "POST {root_path}settings/keys HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nOrigin: http://evil.example\r\nContent-Length: 0\r\n\r\n"
            )
            .as_bytes(),
        );
        assert!(
            forbidden.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "{forbidden}"
        );
        let unsupported = raw_exchange(
            addr,
            format!(
                "POST {root_path}settings/keys HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\n\r\n"
            )
            .as_bytes(),
        );
        assert!(
            unsupported.starts_with("HTTP/1.1 415 Unsupported Media Type\r\n"),
            "{unsupported}"
        );
        let not_allowed = raw_exchange(
            addr,
            format!("DELETE {root_path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        );
        assert!(
            not_allowed.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
            "{not_allowed}"
        );
        let missing = raw_exchange(
            addr,
            format!("GET {root_path}missing HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        );
        assert!(
            missing.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "{missing}"
        );

        shutdown.store(true, Ordering::SeqCst);
        handle.join().expect("server thread").expect("serve result");
    }
}
