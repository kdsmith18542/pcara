# Using PCARA from AI coding harnesses (MCP)

`pcara mcp` runs a local **Model Context Protocol** server over stdio so AI
coding harnesses such as OpenCode, Claude Code, Codex and other MCP clients can
call PCARA as a native tool. It is a thin adapter over the same deterministic
`pcara` binary: no new analysis logic, no network, no AI provider call, and no
repository code execution.

## Quick start

Build or install the `pcara` binary first, for example:

```sh
cargo install --path crates/pcara-cli --locked
```

Then configure your harness to launch `pcara mcp` as a local stdio MCP server.
The server uses its working directory (normally the project root) to resolve
relative paths. If `pcara` is not on your `PATH`, use its absolute path in the
`command`/`args` (or TOML `command`) above.

### OpenCode

Add the server to `opencode.jsonc` (V2 uses `mcp.servers`):

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "pcara": {
        "type": "local",
        "command": ["pcara", "mcp"],
        "cwd": "."
      }
    }
  }
}
```

OpenCode probes for MCP `2026-07-28` with `server/discover` and this server
implements it directly; setting `"protocol": "legacy"` also works through the
`initialize` handshake.

### Claude Code

```sh
claude mcp add --transport stdio pcara -- pcara mcp
```

Or add a project-scoped `.mcp.json`:

```json
{
  "mcpServers": {
    "pcara": {
      "command": "pcara",
      "args": ["mcp"]
    }
  }
}
```

### Codex

Add to `~/.codex/config.toml` or a trusted project's `.codex/config.toml`:

```toml
[mcp_servers.pcara]
command = "pcara"
args = ["mcp"]
```

### Generic stdio MCP client

Use command `pcara` with argument `mcp` over stdin/stdout (newline-delimited
JSON-RPC 2.0). Do not add shell wrappers or extra flags.

## Tools

| Tool | What it does | Writes artifacts |
|---|---|---|
| `pcara_doctor` | Check embedded schemas, grammars, workspace and version. | No |
| `pcara_languages` | Detect languages and achieved capability tiers. | No |
| `pcara_scan` | Write `snapshot.json` and `graph.json` (default `pcara-out`). | Yes |
| `pcara_check` | Scan and run the open rules; write `findings.json`, `findings.sarif`, `check.json`. | Yes |
| `pcara_validate` | Validate a snapshot, graph or export directory pair. | No |
| `pcara_query` | Run a deterministic read-only graph query. | No |
| `pcara_impact` | Compute reverse blast-radius impact for a changed file or symbol. | No |
| `pcara_cryptosec_audit` | Build a CryptoSec static audit (`audit.json`, `findings.json`, `findings.sarif`, `report.md`, `cbom.json`). | Yes |
| `pcara_cryptosec_gate` | Evaluate CryptoSec audit gate criteria. | No |
| `pcara_cryptosec_compare` | Compare two CryptoSec audits as a retest diff. | No |

All tools return JSON as text and, when the CLI prints a JSON object, the same
object in MCP `structuredContent`. Tool output is capped at 256 KiB per call.
`pcara_cryptosec_gate` returns a normal tool result (`isError: false`) for a
policy failure (CLI exit 3), with the gate JSON showing `ok: false`.

The MCP surface deliberately does **not** expose:

- `cryptosec ai-review` (hosted source egress and provider spend);
- `cryptosec worker run` (executes toolchains, opt-in Linux gVisor only);
- `extension run` (runs external processes);
- `keygen`, `inspect-key`, bundle signing, `release sign` and `release verify`;
- the loopback review server.

Use the `pcara` CLI directly and explicitly for those operations.

## Protocol support

- **Modern MCP `2026-07-28`**: `server/discover`, per-request `_meta` with
  `io.modelcontextprotocol/protocolVersion` and
  `io.modelcontextprotocol/clientCapabilities`, `resultType: "complete"`, and
  `_meta.io.modelcontextprotocol/serverInfo` on results.
- **Legacy MCP handshake**: `initialize` negotiation for `2025-11-25`,
  `2025-06-18`, `2025-03-26` and `2024-11-05`, followed by `tools/list` and
  `tools/call`. `notifications/initialized` is accepted without a response.
- Messages are newline-delimited JSON-RPC 2.0; stdout carries only MCP
  messages, and the server exits cleanly when stdin closes.
- Unknown tools, malformed modern metadata, unsupported protocol versions and
  unknown methods return JSON-RPC errors. Invalid tool arguments and CLI
  failures return a tool result with `isError: true` so the harness can correct
  the call.
- Tool calls invoke the `pcara` executable with fixed, non-interactive
  subcommands and argument vectors (no shell). String arguments that start with
  `-` are rejected to prevent option injection.

## Security and limits

- Analysis is passive: PCARA parses repository files and recorded analyzer
  inputs; it does not build, run or install repository code.
- No network requests and no AI providers are called by any MCP tool.
- `scan`, `check` and `cryptosec_audit` write only under the requested `output`
  directory (defaults `pcara-out` / `cryptosec-out` in the server working
  directory); use `force: true` to overwrite a non-empty output directory.
- The harness must still apply its own tool-approval policy. Tool annotations
  mark filesystem-writing tools as non-read-only and all tools as non-open-world.

## Testing

The stdio server is tested end to end in `crates/pcara-cli/tests/mcp.rs`:

```sh
cargo test -p pcara-cli --test mcp --locked
```

The tests cover the legacy handshake, modern discovery, tool listing, offline
`pcara_check`, `pcara_doctor`, `pcara_languages`, `pcara_cryptosec_audit`,
`pcara_cryptosec_gate`, protocol errors, invalid arguments, unknown tools and
malformed JSON.
