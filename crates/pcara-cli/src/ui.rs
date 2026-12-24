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
        assert_eq!(count_field(&json!({"files": [1, 2, 3]}), "files"), 3);
        assert_eq!(count_field(&json!({"files": 7}), "files"), 7);
        assert_eq!(count_field(&json!({}), "files"), 0);
    }
}
