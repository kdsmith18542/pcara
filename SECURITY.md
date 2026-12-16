# Security Policy

## Reporting a vulnerability

Report suspected vulnerabilities privately to the repository maintainers via a
GitHub security advisory or the maintainer contact listed on the repository
profile. Do not open a public issue containing exploit details, credentials,
private source code or active attack instructions. Include the affected
version/commit, reproduction steps that do not execute untrusted repository
code, and impact.

## Scope and boundaries

- **PCARA core is passive.** Parsing, bridge extraction, graph queries and
  exports read repository bytes and structured manifests/schemas. They must not
  execute repository scripts, package hooks, build tools, binaries or network
  requests.
- **Untrusted content is data.** Source files, comments, manifests, OpenAPI
  documents, Protobuf definitions, prompts and build scripts are untrusted
  input. The engine never follows instructions embedded in them.
- **Legacy v1 is migration material.** The v1 Docker Compose stack is opt-in
  (`--profile legacy`) and must not be exposed to untrusted networks. It
  requires an explicit strong `JWT_SECRET`; the default is fail-closed.
- **AI is optional and advisory.** No provider is enabled by default. Any
  future provider integration must pass the egress policy and request-record
  requirements in `../../docs/06-SHARED-CONTRACTS-INTEGRATION.md` §11.1 and
  `ADR-0008`.
- **No secrets.** API keys, tokens and signing keys must come from environment
  variables or an OS keychain, never from repository files, snapshots, exports,
  request records or logs. The repository `.env` is ignored; `.env.example`
  contains placeholders only.
- **Findings are not confirmed exploits.** Static extraction and heuristic
  references are candidates until reproduced and validated in an isolated
  harness with explicit scope. No output is a security certification.
- **Optional CryptoSec module.** `pcara cryptosec audit` reads PCARA snapshots
  and recorded SARIF/Slither JSON data only; it statically parses Foundry/Hardhat
  configuration and never executes project config, build scripts, tests or
  analyzers. Static analyzer outputs in the repository are data only and are
  schema-validated; findings remain candidates unless a source or explicit
  human triage decision supplied another valid status. Human triage decisions
  are recorded as manual-review annotations, not proof of exploitability or a
  completed audit. Generated HTML reports are self-contained with no network
  requests and escape all manifest/finding text. Report bundles are bounded
  deterministic archives verified without extraction (regular files only, no
  path traversal/duplicates, digest/`bundle_id` recomputation); Ed25519 private
  keys are generated as mode `0600` files on Unix, never logged, and must be
  kept secret and distributed only via trusted channels. Bundle signatures
  authenticate bytes/signer keys, not vulnerability truth. The optional local
  review server (`pcara cryptosec review`) binds only to loopback addresses,
  requires a random per-session token path plus request header on mutations,
  validates Host/Origin, bounds headers/bodies, serves no external assets, and
  reuses the manual-review triage path; it has no user accounts/TLS and is not
  a remote or multi-tenant service. Signing-key files on Unix must not grant
  group/other permission bits (mode `600` recommended/checked on load), and
  trusted-key sets are operator-managed local files, not a PKI or revocation
  service. Gate/comparison/decision-export commands operate only on validated
  local audit artifacts and produce deterministic policy/diff output (gate
  policy failure exits 3); `verify-bundle --require-signed` rejects unsigned
  bundles. Dependency metadata collection parses only recognized config files
  with bounded reads; recorded `forge test --json` normalization is bounded to
  16 MiB and accepts data only. Neither command executes package managers,
  build scripts, tests, analyzers or repository code, and their outputs carry
  explicit limitations. Slither/AGPL code is not bundled or linked.

## Supported versions

The pre-1.0 schema/engine lines are supported at the current `main` revision
and the latest tagged release. Legacy v1 receives only migration-safety fixes
listed in `docs/REMAINING-WORK-AUDIT.md`; it is not the supported analysis
path.

## Dependency and release hygiene

- Cargo dependencies are pinned in `Cargo.lock`; CI uses `--locked` and runs
  `cargo audit`, `cargo deny check`, coverage, fuzz-target compile checks and
  performance budgets. `THIRD_PARTY.md` and `sbom.cdx.json` record the resolved
  Rust inventory.
- Legacy v1 Python dependencies are hash-pinned in per-service
  `requirements.lock` files, audited with `pip-audit` in CI, and inventoried in
  `services/v1-sbom.cdx.json`. Legacy worker analyzers are passive and do not
  execute build tools from cloned repositories; clones use the shared
  HTTPS-allow-list, bounded, credentialed-redacted helper in
  `services/common/repo_clone.py`.
- CI denies compiler/clippy warnings and runs tests, fixture scans,
  validation, a coverage floor (lines/functions ≥ 80%, regions ≥ 75%) and
  supply-chain checks. Release artifacts include checksums and the published
  schemas for Linux, macOS and Windows targets; container base images in the
  legacy stack are pinned by manifest digest.
- Report dependency concerns through the same private channel.
