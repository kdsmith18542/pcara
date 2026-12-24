# Local browser dashboard (`pcara ui`)

`pcara ui` serves a local browser dashboard for PCARA exports and CryptoSec
audits. Analysis pages are read-only; the Settings page can save or clear local
AI provider API keys. It is part of the `pcara` binary: no Node build, desktop
runtime, external assets, CDN or network access is involved.

```sh
pcara ui <repo> --export pcara-out --audit cryptosec-out
```

The command prints a loopback URL carrying a random per-session token:

```text
http://127.0.0.1:PORT/ui/<token>/
```

Open it in a browser on the same machine. Without `--export` or `--audit`,
`pcara ui` looks for `<repo>/pcara-out` and `<repo>/cryptosec-out` when they
exist. `--port N` selects a fixed loopback port; the default `0` picks an
ephemeral one. `--json` prints the bound URL and configuration as JSON and
flushes it before serving.

## Pages

- **Overview** — repository path and revision, languages, snapshot ID, file /
  symbol / import / reference / bridge counts, graph node and edge counts,
  findings count from the check export, diagnostics and snapshot limitations.
- **Findings** — open-rule findings from `findings.json`, severity and status
  badges, locations, summary counts and the coverage card from `check.json`
  (files checked, rules run and what was not checked). An empty findings list
  is shown with an explicit "not proof of security" note.
- **CryptoSec** — `audit.json` status, IDs, project and tool context,
  findings summary, limitations and unknowns, sidecar list, `findings.json`
  table, CycloneDX 1.7 `cbom.json` algorithm/library inventory, and a link to
  the generated `report.html` when present in the audit directory.
- **AI status** — offline provider status from `pcara-ai`: configured state,
  default `opencodego` / `deepseek-v4.1-flash` provider/model, egress policy
  and data classes. No network calls are made.
- **Settings** — dashboard configuration, security notes and local API key
  settings for PCARA's optional AI providers.

## API key settings

The Settings page edits optional keys for PCARA's own AI review providers:

| Setting | Provider |
|---|---|
| `OPENCODE_API_KEY` | OpenCode Go (default provider/model) |
| `OPENROUTER_API_KEY` | OpenRouter |
| `OPENAI_API_KEY` | OpenAI |
| `ANTHROPIC_API_KEY` | Anthropic |
| `MODEL_API_KEY` | Meta Muse |
| `MIMO_API_KEY` | Xiaomi MiMo |
| `GEMINI_API_KEY` | Google Gemini |

- Keys are stored in a local JSON file: `%APPDATA%\pcara\credentials.json` on
  Windows and `$XDG_CONFIG_HOME/pcara/credentials.json` or
  `~/.config/pcara/credentials.json` otherwise (override the directory with
  `PCARA_CONFIG_DIR`).
- Environment variables take precedence; a saved key is used only when the
  matching environment variable is not set.
- Keys are never displayed after saving. The page shows only configured state
  and source (`environment` or `saved locally`). The browser password field is
  cleared on reload.
- On Unix the file is written with mode `0600`; on Windows the ACL is inherited
  from your user profile.
- Changes apply to new `pcara` commands, including the next MCP-spawned
  `cryptosec ai-review` call; a separately running process can be restarted or
  simply invoke a fresh `pcara` command.
- API key updates require the tokenized URL, a form `POST`, a known key name
  and a same-origin `Origin` header when the browser sends one (`Origin: null`
  from an embedded browser is accepted only together with
  `Sec-Fetch-Site: same-origin`). There is no endpoint to read keys back.

## Security and limits

- Binds only to `127.0.0.1` (`Ipv4Addr::LOCALHOST`); other addresses are not
  configurable.
- Every URL under `/ui/<random-token>/` requires the per-session token; other
  paths return 404. Non-GET requests are 405 except the settings API key form.
- Strict Content-Security-Policy with no scripts, no external styles/fonts,
  no images except data URIs, and `frame-ancestors 'none'`.
- Request headers are capped at 16 KiB and form bodies at 16 KiB; JSON artifact
  reads are capped at 64 MiB.
- No repository code is executed and no AI provider or network request is made.
  Analysis pages only read existing JSON artifacts (snapshot, graph, check,
  findings, audit, CBOM) and serve the generated `report.html` when requested.
- All dynamic text is HTML-escaped. The dashboard never includes raw artifact
  HTML except the generated CryptoSec `report.html` route.

## Testing

```sh
cargo test -p pcara-cli --test ui --locked
cargo test -p pcara-cli --bin pcara --locked
```

The end-to-end tests cover dashboard pages, security headers, token/wrong-token
and method handling, empty states, `report.html` serving, and saving/clearing
API keys without echoing the key or leaking it to the AI status page. The
in-process unit tests cover routing and rendering of rich and malformed
artifacts, request parsing and size caps, loopback server startup/shutdown,
directory resolution, settings POST origin/content-type checks, form decoding,
credential storage, environment precedence and config-dir fallbacks.
