# ADR-0015 — Loopback-only local CryptoSec review server

**Status:** Accepted (owner direction, 2026-12-15)  
**Related:** [ADR-0013](ADR-0013-cryptosec-module.md), [ADR-0014](ADR-0014-cryptosec-signed-bundles.md), `docs/CRYPTOSEC-EVM.md`

## Context

CryptoSec triage decisions are file-based (`pcara cryptosec triage --decisions`),
and the offline HTML report is read-only. Reviewers need an interactive way to
inspect findings, evidence and review history and record manual-review
decisions without hand-editing JSON. A hosted multi-user review service is
Phase 9 / gated, and the core engine must stay generic and passive. Repository
text and analyzer output are untrusted data.

## Decision

1. **Optional first-party module feature.** `pcara cryptosec review
   <audit-dir> [--bind 127.0.0.1] [--port 8765] [--json]` is implemented in
   `pcara-cryptosec` using only `std::net` and existing dependencies; no core
   crate gains EVM/UI/server logic.
2. **Loopback-only binding.** The library and CLI both refuse non-loopback
   bind addresses. There is no remote exposure, TLS termination, user account
   system or multi-tenant authorization; any remote or hosted deployment
   requires a separately reviewed authenticated deployment in Phase 9.
3. **Session-token and request validation.** Each server instance generates a
   random 256-bit hex token and serves the UI at `/review/<token>/`; mutations
   require the `X-CryptoSec-Token` header as well. Requests must carry a `Host`
   header matching the bound socket address (DNS-rebinding defense), any
   `Origin` header must be the same local origin, and no CORS headers are
   emitted. Header/body sizes are bounded (16 KiB / 256 KiB), read/write
   timeouts apply, `Transfer-Encoding`/`Expect` are refused, and connections are
   handled sequentially with connection close.
4. **Self-contained, escaped UI.** HTML, CSS and inline JavaScript contain no
   external assets or network calls (strict CSP with `default-src 'none'`,
   `connect-src 'self'`, `form-action 'none'`, `frame-ancestors 'none'`). All
   manifest, finding, evidence, location and review-history text is HTML
   escaped; dynamic data is not interpolated into the script.
5. **Reuse the manual-review triage path.** `POST /review/<token>/api/decisions`
   parses the existing strict `{decisions:[...]}` contract, applies decisions
   through `apply_triage`, preserves prior review history and static `audit_id`,
   rebuilds deterministic artifacts/reports and writes the audit directory in
   place. Mutations are serialized in-process; operators should run one writer
   per audit directory.
6. **Honest scope.** The review page and API retain static-candidate warnings;
   decisions are manual-review annotations, not proof of exploitability or a
   completed professional audit. The server never executes repository configs,
   build scripts, tests or analyzers.

## Consequences

- Reviewers get a local interactive feedback loop while all audit artifacts
  remain deterministic, schema-validated and exportable as offline reports or
  signed bundles.
- The token URL contains a bearer capability; it is printed only to the local
  operator and is redacted from `Debug` output. Loopback binding is not a
  replacement for OS account security or an authenticated hosted product.
- No new dependencies, schema migrations or core modifications are required.
