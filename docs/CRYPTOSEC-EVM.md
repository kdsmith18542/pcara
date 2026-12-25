# CryptoSec EVM static-audit module (first vertical slice)

**Date:** 2026-12-24  
**Status:** First vertical slice plus threat model, triage, offline reports, signed report bundles, local review server, workflow gate/retest tooling, validated audit sidecars (ADR-0020), offline key revocation lists (ADR-0021), hybrid Ed25519 + ML-DSA-65 bundle signatures (ADR-0023), Rust and mixed Rust/Solidity audits (ADR-0025/ADR-0026), the opt-in Linux gVisor worker (ADR-0027; Phase 6 laboratory/sandbox policy ADR-0031 Accepted), the opt-in AI review layer (ADR-0028, Accepted), post-quantum exposure ranking and CycloneDX 1.7 CBOM (ADR-0029), the optional operator-supplied economic-inputs sidecar (Phase 7), passive Solana/Anchor, CosmWasm and ink! framework classification (Phase 8), and `pcara release sign|verify` tooling for PCARA releases (ADR-0030; no release key is published yet) implemented and verified; optional first-party module around PCARA core
**Crate:** `crates/pcara-cryptosec`  
**CLI:** `pcara cryptosec audit <path> [--sarif FILE]... [--slither-json FILE]... [--slither-version VERSION] [--threat-model FILE] [--dependencies FILE] [--economic-inputs FILE] [--test-results FILE] [--worker-result FILE] [--ai-review FILE] [--output DIR] [--force] [--allow-partial] [--json]`
**Triage CLI:** `pcara cryptosec triage <audit-dir> --decisions FILE [--output DIR] [--force] [--json]`
**Report CLI:** `pcara cryptosec report <audit-dir> [--format html|markdown] [--output FILE]`
**Bundle CLI:** `pcara cryptosec keygen --private-key FILE --public-key FILE [--algorithm hybrid|ed25519] [--force] [--json]`; `pcara cryptosec inspect-key --public-key FILE [--revoked-keys FILE] [--json]`; `pcara cryptosec bundle <audit-dir> --output FILE.tar.gz [--signing-key FILE] [--force]`; `pcara cryptosec verify-bundle <bundle> [--public-key FILE] [--trusted-keys FILE] [--revoked-keys FILE] [--require-signed] [--require-post-quantum] [--json]`
**Review CLI:** `pcara cryptosec review <audit-dir> [--bind 127.0.0.1] [--port 8765] [--json]` (loopback-only local review server)
**Workflow CLI:** `pcara cryptosec gate <audit-dir> [--fail-on-severity LEVEL] [--fail-on-status STATUS]... [--require-reviewed] [--json]`; `pcara cryptosec compare <baseline-audit-dir> <current-audit-dir> [--format json|markdown] [--output FILE]`; `pcara cryptosec decisions <audit-dir> [--output FILE]`
**Metadata CLI:** `pcara cryptosec dependencies <path> [--output FILE]`; `pcara cryptosec test-results <INPUT> [--format forge-json|cargo-test] [--from-worker] [--stderr FILE] [--tool-version VERSION] [--output FILE]`
**Worker CLI:** `pcara cryptosec worker validate-profile PROFILE [--json]`; `pcara cryptosec worker plan PROFILE --command ID --rootfs DIR --repo DIR [--dependency NAME=DIR]...`; `pcara cryptosec worker run PROFILE --command ID --image ROOTFS.tar --repo DIR [--dependency NAME=ARCHIVE]... [--out DIR] [--runsc PATH] [--work-dir DIR] [--json]`; `pcara cryptosec worker prepare-image EXPORT.tar --output ROOTFS.tar [--force] [--json]`
**AI review CLI:** `pcara cryptosec ai-review <audit-dir> --repo DIR --output FILE [--provider PROVIDER] [--model MODEL] [--allow-source-egress PROVIDER] [--max-tokens N] [--max-cost AMOUNT] [--max-areas N] [--force] [--json]` (`--provider` defaults to `opencodego`; for it `--model` defaults to `deepseek-v4.1-flash`; other providers need `--model`)
**Release CLI:** `pcara release sign SHA256SUMS --tag TAG --signing-key FILE --output FILE [--force] [--json]`; `pcara release verify SHA256SUMS --signature FILE (--public-key FILE | --trusted-keys FILE) [--revoked-keys FILE] [--tag TAG] [--archive FILE ...] [--json]` ([RELEASE-SIGNING.md](RELEASE-SIGNING.md))
**Contracts:** reuses `finding.schema.json` `1.0.0`; adds published `cryptosec-audit.schema.json` `1.2.0` (EVM audits still write `1.0.0`; Rust audits write `1.1.0`, ADR-0025; EVM audits that also cover Rust write `1.2.0`, ADR-0026), `cryptosec-bundle.schema.json` `1.1.0` (`1.0.0` bundles still verify), `cryptosec-dependencies.schema.json` `1.0.0`, `cryptosec-economic-inputs.schema.json` `1.0.0`, `cryptosec-test-results.schema.json` `1.1.0` (Forge results recorded outside the worker still write `1.0.0`), `cryptosec-worker-profile.schema.json` `1.0.0`, `cryptosec-worker-result.schema.json` `1.0.0`, `cryptosec-ai-review.schema.json` `1.0.0` and `pcara-release-signature.schema.json` `1.0.0`
**Fixtures:** `fixtures/cryptosec-evm-basic/`; `fixtures/cryptosec-evm-metadata/`; `fixtures/cryptosec-rust-basic/`; `fixtures/cryptosec-mixed-basic/`; `fixtures/cryptosec-solana-basic/`; `fixtures/cryptosec-cosmwasm-basic/`; `fixtures/cryptosec-ink-basic/`; `fixtures/cryptosec-economic-basic/`; `fixtures/cryptosec-bundle-legacy/`

## 1. Modular boundary

CryptoSec is an optional module around the free local PCARA core, not a fork of it:

- No core crate (`pcara-core`, `pcara-semantic`, `pcara-project`, `pcara-parser-ts`,
  `pcara-export`, `pcara-graph`, `pcara-bridges`, `pcara-analyzers`,
  `pcara-extension`, `pcara-language`, `pcara-ai`, `pcara-rules`,
  `pcara-store`) depends on `pcara-cryptosec`.
- `pcara-cryptosec` consumes PCARA snapshot/semantic types, `pcara-analyzers`
  SARIF/finding support, the `pcara-rules` risk-area classification and
  published schemas. It can later be split into a separate binary/package or
  repository without changing PCARA contracts.
- The CLI exposes the optional module as `pcara cryptosec audit ...`; no EVM,
  Solidity-detector, Slither, or audit-report logic was added to the engine
  crates.
- See [ADR-0013](adr/ADR-0013-cryptosec-module.md).

## 2. What the module does

`build_audit(root, snapshot, snapshot_partial, inputs)`:

1. **Classifies an EVM project statically** from the PCARA snapshot and
   repository-relative files:
   - Detects Foundry (`foundry.toml`, `foundry.lock`, `remappings.txt`) and
     Hardhat (`hardhat.config.{js,ts,cjs,mjs}`) configuration files.
   - Extracts `foundry.toml` `profile.default.solc_version`/`solc` and
     `evm_version` with the `toml` parser.
   - Extracts Hardhat compiler/EVM versions with a static text scan of the
     config; it **does not execute** `hardhat.config.*` or any JavaScript.
   - Extracts Solidity `pragma solidity ...;` versions from repository source
     and test files.
   - Records source files (`.sol`) and test files (`.t.sol` or under `test/` /
     `tests/`) with content SHA-256 and PCARA parse status.
   - Records repository identity from the PCARA snapshot (VCS, redacted origin,
     commit/tree hashes, dirty state) when available.
2. **Imports recorded static-analyzer output**:
   - SARIF 2.1.0 through the existing `pcara-analyzers` importer, preserving
     tool, version, rule, severity/confidence and valid source status.
   - Slither `--json` detector output. Paths are mapped to safe
     repository-relative POSIX paths; absolute paths outside the repository
     and path traversal are rejected/skipped with diagnostics. Slither JSON
     does not carry its version, so use `--slither-version` (or a top-level
     `version` field) to record the pinned tool version; otherwise `unknown` is
     recorded and listed in `unknowns`.
3. **Normalizes findings** to `finding.schema.json` `1.0.0`:
   - Producer is `cryptosec@0.1.0` with PCARA engine version and
     `extensions.cryptosec` containing module/audit/input provenance.
   - Source tool status is preserved; Slither findings start as `candidate`
     and are never auto-promoted.
   - Locations are linked to PCARA graph nodes: file node IDs and the smallest
     containing Solidity symbol ID are added to `graph_entities`, `symbol_id`
     and `graph_node_id` where available.
   - Findings are sorted deterministically and validated against the published
     schema.
4. **Builds a versioned audit manifest** validated against
   `cryptosec-audit.schema.json` `1.0.0`: project, scope, threat model
   (`not-collected` unless supplied with `--threat-model`), tool/parser
   provenance, coverage counters, status, findings summary, artifact digests,
   limitations, unknowns and diagnostics.
5. **Applies human triage** through `pcara cryptosec triage`: decisions update
   finding status and append `kind: "manual-review"` evidence with reviewer,
   rationale, optional timestamp and evidence references; prior review history
   is preserved and re-applying the same decision is idempotent. The static
   `audit_id` is preserved because it identifies the snapshot + analyzer inputs;
   triage changes findings/report artifacts and their digests, not the static
   scope.
6. **Writes deterministic artifacts**:
   - `audit.json` — validated audit manifest;
   - `findings.json` — normalized finding array;
   - `findings.sarif` — SARIF 2.1.0 export from the normalized findings;
   - `report.md` — human-readable Markdown report with explicit static-only
     warnings, scope/coverage, tools, findings, limitations, diagnostics and
     artifact checksums.
7. **Exports reports from a validated audit directory**: `pcara cryptosec
   report <audit-dir>` renders Markdown or a self-contained offline HTML triage
   report. The HTML report has no external assets, a strict Content Security
   Policy, status/severity filters and search, displays threat-model/tool/
   coverage/limitations context and manual-review evidence, and HTML-escapes all
   manifest/finding text. Report files are not self-hashed inside themselves;
   the report SHA-256 is in `audit.json`.
8. **Builds and verifies signed/exportable report bundles** (ADR-0014):
   - `cryptosec keygen` creates a hybrid Ed25519 + ML-DSA-65 keypair by default
     (ADR-0023): the private key file holds both 32-byte seeds as
     `ed25519+ml-dsa-65:<seed hex>:<seed hex>` and the public key file holds
     `ed25519+ml-dsa-65:<ed25519 hex>:<ml-dsa-65 hex>`. `--algorithm ed25519`
     creates an Ed25519-only keypair (64 hex characters per file) as before.
     The private key file is written with mode `0600` on Unix and never logged. `--json` prints paths, public key and derived key
     ID only; `inspect-key --public-key FILE [--revoked-keys FILE] [--json]`
     prints a public key and its key ID (`key:sha256:...`, ADR-0016) and, when
     `--revoked-keys` is supplied, whether the key is currently revoked (JSON
     `revoked` boolean or text revocation status; ADR-0021). On Unix, loading a
     signing key file with group/other permission bits is rejected as insecure.
   - `cryptosec bundle <audit-dir> --output report.tar.gz [--signing-key FILE]`
     validates the audit directory, verifies the stored `findings.sarif` and
     `report.md` digests against `audit.json`, renders `report.html`
     deterministically and writes a bounded deterministic `.tar.gz` containing
     exactly `audit.json`, `findings.json`, `findings.sarif`, `report.html`,
     `report.md` and `bundle.json`.
   - `bundle.json` is validated against `cryptosec-bundle.schema.json` `1.1.0`
     (bundles written as `1.0.0` before ADR-0023 still verify against a kept
     copy of the `1.0.0` schema).
     Its `bundle_id` (`bundle:sha256:...`) commits to the schema version,
     producer identity, `audit_id`, `snapshot_id` and the ordered list of
     artifact paths, SHA-256 digests and sizes. The optional signature is not
     part of `bundle_id`. An Ed25519-only signature signs
     `cryptosec-bundle-v1\n{bundle_id}`. A hybrid `ed25519+ml-dsa-65`
     signature (ADR-0023) has Ed25519 and ML-DSA-65 (FIPS 204, deterministic,
     context `cryptosec-bundle-v2`) both sign
     `cryptosec-bundle-v2-hybrid\n{bundle_id}\n{ed25519_hex}\n{ml_dsa_65_hex}`,
     and it verifies only when both halves verify.
   - `cryptosec verify-bundle <bundle> [--public-key FILE] [--trusted-keys FILE] [--revoked-keys FILE] [--json]` checks the
     archive safety/size bounds (64 MiB compressed, 256 MiB uncompressed,
     128 MiB per entry, at most 16 entries, regular files only, exact expected
     paths, no duplicates/traversal), manifest schema, file digests/sizes,
     bundled audit/findings consistency, recomputed `bundle_id` and signature.
     Unsigned bundles verify with an explicit warning; supplying an expected
     public key requires a signed bundle whose embedded key matches and
     verifies. `--trusted-keys FILE` accepts a bounded UTF-8 text file
     (blank lines/`#` comments, one 64-hex key per line, at least one unique
     key); `--public-key` can be combined with it and the signer must match at
     least one trusted key. Verification JSON includes `signer_key_id` and
     `trusted_public_key`. Without any expected/trusted key a valid signature
     only proves internal consistency with the embedded key and emits a warning
     that signer identity is not authenticated.
   - Trust is per algorithm (ADR-0023): `--public-key` and `--trusted-keys`
     accept Ed25519 and hybrid public keys (trusted-keys files up to 256 KiB).
     A trusted Ed25519 key authenticates only Ed25519-only signatures and a
     trusted hybrid key only hybrid signatures from that exact key pair, so
     trusting a hybrid key never lets its Ed25519 half sign alone.
     `--require-post-quantum` rejects unsigned and Ed25519-only bundles.
     Verification JSON adds `signature_algorithm` and `post_quantum`.
   - `--revoked-keys FILE` (ADR-0021) accepts a bounded UTF-8 text file
     (64 KiB maximum; blank lines and `#` comments ignored) whose remaining
     lines are 64-hex Ed25519 public keys, hybrid public keys or derived key IDs
     (`key:sha256:` plus 64 hex characters, case-insensitive). A hybrid signer
     is rejected when its hybrid key ID or the key ID of its Ed25519 half is
     listed, so revoking an Ed25519 key also revokes hybrid keys built on it. Entries are
     normalized to derived key IDs; at least one entry is required and
     duplicates (including a public key and its own key ID) are rejected with
     the line number. Revocation wins over trust: a bundle signed by a listed
     key is rejected with `... is revoked; refusing to verify` even when that
     key is also supplied via `--public-key` or `--trusted-keys`. This supports
     rotation overlap (new key trusted, old key revoked) offline without a
     hosted PKI or changing the bundle schema.
   - Identical audit inputs and signing key produce byte-identical bundles
     (sorted tar entries, mode `0644`, uid/gid `0`, mtime `0`, gzip mtime `0`
     and neutral OS byte).
9. **Serves a local interactive review UI** (ADR-0015):
   - `cryptosec review <audit-dir> [--bind 127.0.0.1] [--port 8765] [--json]`
     binds only to loopback addresses and prints a ready URL. `--port 0`
     requests an ephemeral port; `--json` prints one ready JSON line
     (`ok`, `url`, `bind`, `port`, `audit_id`, `audit_dir`).
   - Each server instance generates a random 256-bit token URL
     (`/review/<token>/`) and requires `X-CryptoSec-Token` on mutation POSTs;
     `Host` must match the bound socket address and any `Origin` must be the
     same local origin. Header/body sizes and connection timeouts are bounded;
     `Transfer-Encoding`/`Expect` and cross-origin requests are refused.
   - The self-contained HTML/CSS/JS page has no external assets or network
     calls, strict CSP, filters/search, locations, evidence and full review
     history, and HTML-escapes all manifest/finding/evidence text. It posts the
     existing strict `{decisions:[...]}` contract to
     `/review/<token>/api/decisions`; decisions reuse `apply_triage` (append
     `manual-review` evidence, preserve history/static `audit_id`, rebuild
     deterministic artifacts in place). `/review/<token>/api/state` returns
     current manifest/findings JSON and `/review/<token>/report` downloads the
     current self-contained HTML report.
   - The server never executes repository/analyzer code and is not a hosted
     multi-user service; run one writer per audit directory and use an
     authenticated deployment for remote access.
10. **Supports review/CI workflow operations** (ADR-0017):
   - **Policy gate** `cryptosec gate <audit-dir>` evaluates `--fail-on-severity
     LEVEL` (open findings at or above severity; `resolved`/`false-positive`/
     `accepted-risk` are closed), repeatable `--fail-on-status STATUS`, and
     `--require-reviewed` (every finding must have `manual-review` evidence).
     At least one criterion is required; exit `0` pass, `3` policy failure, `2`
     policy-definition/usage error. JSON/text output includes counts, sorted
     violations and static-only warnings.
   - **Retest comparison** `cryptosec compare <baseline> <current>` emits
     deterministic JSON or Markdown classifying `new`, `resolved`, `persisting`
     findings and `status_changed` transitions. Matching uses conservative keys
     (`rule_id`, primary path, symbol ID when present, title, description,
     occurrence), never snapshot-dependent finding IDs or line numbers alone;
     moved paths/lines can appear as resolved + new rather than being silently
     equated.
   - **Decision export** `cryptosec decisions <audit-dir>` exports the latest
     manual-review decision per finding as the strict `{ "decisions": [...] }`
     triage JSON format; re-applying it to the same audit is idempotent.
   - **Repeatable analyzer inputs** allow multiple `--sarif` and
     `--slither-json` flags in one audit; each input records separate analyzer
     provenance and is combined deterministically.
   - Markdown/HTML reports and the local review page show manual-review
     progress counts (findings with vs. without `manual-review` evidence).
   - `verify-bundle --require-signed` rejects unsigned bundles even without an
     expected/trusted key; trusted-key sets are still needed to authenticate
     signer identity.
11. **Collects static dependency metadata and normalizes recorded test results**
    (Phase 5 planning items; no execution):
    - `cryptosec dependencies <path> [--output FILE]` statically reads
      recognized Foundry/Hardhat files (`foundry.toml`, `foundry.lock`,
      `remappings.txt`, `package.json`, and `package-lock.json` digest when
      present). It records parsed file SHA-256 digests, frameworks, declared
      dependencies/remappings, warnings for malformed/unsafe content and
      explicit limitations, validated against
      `cryptosec-dependencies.schema.json` `1.0.0`. It never runs a package
      manager, compiler, build script, test or repository code and does not
      claim a resolved/transitive dependency graph or vulnerability status.
    - `cryptosec test-results <forge-test-json> [--forge-version VERSION]
      [--output FILE]` normalizes externally produced Foundry
      `forge test --json` output (bounded to 16 MiB) into deterministic suite/
      test records with `passed`/`failed`/`skipped` statuses, kinds
      (`unit`/`fuzz`/`invariant`/`fork`/`unknown`), reasons, summary counts,
      input file name/SHA-256 and tool version, validated against
      `cryptosec-test-results.schema.json` `1.0.0`. Malformed JSON, unknown
      statuses and invalid labels are rejected; unknown tool version/kinds and
      empty inputs produce explicit warnings. CryptoSec does not execute tests
      or verify the output matches the current source tree.
    - `--format cargo-test` reads Rust `cargo test` stdout instead: one suite
      per test binary (named from cargo's `Running` and `Doc-tests` lines when
      `--stderr` gives cargo's stderr, including edition-2024 crates' two
      doc-test blocks), `ok`/`FAILED`/`ignored` as `passed`/`failed`/
      `skipped`, and a warning when a binary's `test result:` totals don't
      match the tests read or are missing. These documents use `1.1.0`.
    - `--from-worker` reads a `cryptosec worker run` output directory instead
      of a file: it checks `worker-result.json` against its schema and
      `stdout.log`/`stderr.log` against the digests it records, refuses
      truncated stdout (tests past the cap would be missing), and adds a
      `worker` record (the run's canonical worker-result digest, profile
      digest, command, repository tree digest and status). Its limitation says
      the tests ran inside the gVisor worker. When such results are attached to
      an audit, the audit checks them against the attached worker result: a
      different run, or no attached worker result, is listed under unknowns.
      On BDK, `cargo test --workspace` in the worker gives 12 named binaries,
      416 tests (413 passed, 3 ignored) and no warnings.
12. **Attaches validated dependency metadata and recorded test-result sidecars**
    (ADR-0020):
    - `cryptosec audit --dependencies FILE` and `--test-results FILE` accept
      sidecars previously produced by `cryptosec dependencies` /
      `cryptosec test-results`. Each input is bounded to 16 MiB, validated
      against `cryptosec-dependencies` / `cryptosec-test-results` `1.0.0`,
      required to name producer `cryptosec`, and canonicalized; invalid or
      missing inputs are usage errors (exit `2`) before audit artifacts are
      written. Accepted sidecars are written beside the report artifacts as
      `dependencies.json` and `test-results.json`.
    - `audit.json` gains an optional additive `sidecars` object with a summary
      per attached sidecar (`schema_version`, canonical `file`, `sha256`,
      `producer`, dependency `frameworks`/file/dependency/remapping/warning
      counts or test-result `tool`/recorded `input`/`summary` counts and
      `warning_count`) and `artifacts` entries of kind `dependencies-json` /
      `test-results-json`. Summary digests, artifact entries and canonical
      file names must agree; old audits without `sidecars` remain valid.
    - Sidecars are recorded context only: they do not change `audit_id`,
      `status`, coverage, findings, gate or comparison results. Manifest
      `limitations` record the static-declaration and externally-recorded
      non-claims; sidecar warnings or an unknown Forge version are listed in
      `unknowns`.
    - Loading an audit directory verifies sidecar files against `audit.json`
      digests and schemas. In-place triage and the local review server preserve
      existing sidecar files and manifest entries; triage with a separate
      `--output` copies the verified sidecar files from the source audit.
    - `cryptosec bundle` includes declared sidecars in `bundle.json.files` and
      the deterministic archive in canonical order (`ai-review.json` when
      present, `audit.json`, `cbom.json` when present, optional
      `dependencies.json`, optional `economic-inputs.json`, `findings.json`,
      `findings.sarif`, `report.html`, `report.md`, optional
      `test-results.json`, optional `worker-result.json`), so `bundle_id` and
      the optional Ed25519 or hybrid
      Ed25519 + ML-DSA-65 signature cover them. `verify-bundle` checks the exact
      declared archive entry set, canonical order, sidecar digests/schemas and
      that the bundled `audit.json` declaration matches the bundle. Bundles of
      audits without sidecars are unchanged.
    - Markdown and HTML reports render an attached-sidecar section with file
      digests, provenance, counts and the corresponding non-claims, or state
      that none were attached; the local review page also summarizes attached
      sidecars (or states none) and preserves the sidecar files.
13. **Attaches an optional economic-inputs sidecar** (Phase 7):
    - `cryptosec audit --economic-inputs FILE` validates a
      `cryptosec-economic-inputs` `1.0.0` document (16 MiB limit), checks an
      optional `snapshot_id` against the audited snapshot, canonicalizes it and
      writes `economic-inputs.json` beside the report artifacts. The manifest
      records `sidecars.economic_inputs` (canonical file, SHA-256, optional
      snapshot, assumption/limitation counts, normalized assumptions and
      limitations) and an `economic-inputs-json` artifact.
    - Reports render the assumptions (scope path/contract/function, parameter,
      unit, bounds, source, optional note) and limitations, or state when none
      are attached; assumptions are operator-supplied, not verified against
      deployment or chain state, and never financial advice. Bundles include
      `economic-inputs.json` in canonical order after `dependencies.json`, and
      loading/verification rejects tampered or summary-mismatched files.

The CLI computes a PCARA snapshot with the output directory excluded from
discovery, refuses `--output` equal to the scan root, and supports `--force`.
A partial PCARA snapshot still writes honest partial artifacts and exits `4`
unless `--allow-partial` is supplied.

### Rust node and wallet projects (ADR-0025)

A repository with no Solidity sources but with Rust sources is audited as a
Rust project. A repository with both is audited as EVM with its Rust part
added (next section).

- **Classification.** `project.ecosystem` is `rust`, `frameworks` includes
  `cargo`, and `project.rust` records the toolchain channel from the root
  `rust-toolchain.toml` or `rust-toolchain` (null when none is pinned) and the
  Cargo packages the snapshot reads from `Cargo.toml` files. Passive framework
  detection adds additive `anchor` and/or `solana` labels when `Anchor.toml`
  or `anchor-*`/`solana-*` dependencies are present, `cosmwasm` when
  `cosmwasm-std`/`cosmwasm-*`/`cw-*`/`cw_*`/`cw2` dependencies are present,
  and `ink` when `ink`/`ink-*`/`ink_*` dependencies are present (no grammar,
  execution or schema-version change). `Cargo.toml`, `Cargo.lock`,
  `rust-toolchain(.toml)` and `Anchor.toml` are listed as configuration and
  never executed; Cargo features, build scripts, procedural macros and
  dependency sources are not resolved.
- **Scope.** `.rs` files under `tests/`, `benches/`, `examples/` or `fuzz/`,
  or ending in `_test.rs`, are test files; every other `.rs` file is a source
  file. `scope.rust_file_count` and `coverage.rust_files` (total, parsed,
  partial, failed) replace the Solidity counts, which are 0.
- **Findings.** Import SARIF from `pcara check` (or any SARIF 2.1.0
  producer); impact, remediation, rule facts and labels are kept. With no
  import the status is `static-analysis-not-run`.
- **Schema.** Rust audits write `cryptosec-audit` `1.1.0`; the schema requires
  the Rust fields for `rust` and forbids them for `evm`.
- **Everything after the audit** (triage, report, review, gate, compare,
  decisions, bundle, verify-bundle) is shared. Reports title the audit
  "CryptoSec Rust static audit" and show "Toolchain and packages (static
  inspection)" instead of the compiler section.

```bash
pcara check path/to/rust-repo --output /tmp/rust-check
pcara cryptosec audit path/to/rust-repo --sarif /tmp/rust-check/findings.sarif \
  --output /tmp/rust-audit --force
```

Python, Go and TypeScript-only repositories are still rejected with
"no Solidity or Rust source files found".

### Projects that mix Solidity and Rust (ADR-0026)

A bridge and its relayer, a verifier and its prover, or a rollup's contracts
and node often share one repository. Such a repository stays `ecosystem: evm`
and the audit adds its Rust part: `.rs` source and test files in `scope`, Cargo
and toolchain files in the configuration list, `cargo` in `frameworks`,
`project.rust` (toolchain and packages), `scope.rust_file_count` and
`coverage.rust_files`, in a `cryptosec-audit` `1.2.0` manifest. Solidity-only
audits stay on `1.0.0` and Rust-only audits on `1.1.0`, unchanged. A partial
parse in either language marks the audit partial, and the report shows the
compiler and the toolchain sections and one parse row per language. Run
`pcara check` once on the whole repository: it applies the Solidity and the
Rust rules, and its SARIF carries both into the audit.

### Opt-in worker: profiles, plans and runs (ADR-0027)

ADR-0027 approves an opt-in, Linux-only worker that may run a project's
toolchain inside gVisor. A versioned worker profile
(`cryptosec-worker-profile` `1.0.0`) lists the pinned runtime, the toolchain
image by SHA-256, the allowed commands, the declared outputs and the limits.
`pcara cryptosec worker validate-profile PROFILE [--json]` checks a profile and
prints its digest; `pcara cryptosec worker plan PROFILE --command ID --rootfs
DIR --repo DIR [--dependency NAME=DIR]...` prints the OCI spec and `runsc`
arguments without running anything.

`pcara cryptosec worker run PROFILE --command ID --image ROOTFS.tar --repo DIR
[--dependency NAME=ARCHIVE]... [--out DIR] [--runsc PATH] [--work-dir DIR]
[--json]` runs one allowed command. It runs on Linux x86_64 only, as root or
without root. Without root, it runs itself again inside a new user, mount and cgroup
namespace (`unshare --map-auto --map-root-user --mount --cgroup`, so it needs the
`uidmap` package and subordinate ids for the user in `/etc/subuid` and
`/etc/subgid`), mounts the scratch tmpfs there, and puts the sandbox in its own
cgroup under the caller's delegated cgroup v2 subtree, which needs the cpu,
memory and pids controllers. Rootless runsc leaves that cgroup's limits
unset, so the worker writes the profile's memory, swap, pids and cpu limits
there itself, then waits for gVisor's processes to appear under them and
stops the run if they are not limited. Start it from such a subtree, for example with
`systemd-run --user --scope -p Delegate=yes`. Ubuntu 23.10 and later also block
unprivileged user namespaces through AppArmor unless an administrator allows
them (`kernel.apparmor_restrict_unprivileged_userns`). Without cgroup v2 or
without delegation it refuses to run, so the limits never weaken (ADR-0027
§4). One host-side layer differs: an unprivileged user cannot load runsc's
eBPF device filter, so rootless runs pass `--device-cgroup=skip`; the
sandbox's host processes then run as that ordinary user, who cannot open
privileged devices anyway. Root runs keep the filter. Before anything starts it checks that `runsc --version`
matches the profile's pin (and the binary's SHA-256 when the profile gives
one) and that the image and every dependency archive match their SHA-256. It
unpacks them into a private work directory, mounts a tmpfs of the profile's
scratch size, and starts `runsc run` with no network, the repository and
dependencies read-only, uid/gid from the profile, no capabilities and the
cgroup CPU, memory and process limits. When the command's timeout or the
wall-clock limit passes, it kills the whole sandbox. It keeps at most the
profile's number of stdout and stderr bytes, copies only the declared outputs
(never through a symlink, never over `max_bytes`), and removes the sandbox,
its mounts and the work directory on every path. If gVisor itself fails to
start the command, the run is an error and no result is written.

The output directory gets `worker-result.json` (`evidence_kind`
`executed-worker`, profile name and digest, runtime version and platform,
image and dependency digests, the command, `status` of `succeeded`, `failed`,
`killed` or `timed-out`, exit code or signal, time taken, stream sizes and
truncation, and each output's state and SHA-256), `stdout.log`, `stderr.log`
and `outputs/`. The exit code is 0 only when the command succeeded.
`worker-result.json` follows the published schema `cryptosec-worker-result`
`1.0.0`, and the worker checks every result against it before writing it.

`cryptosec audit` never calls the worker, but `cryptosec audit ...
--worker-result worker-result.json` attaches a result as the
`worker-result.json` sidecar. `audit.json` records a summary under
`sidecars.worker_result` (evidence kind `executed-worker`, profile digest,
command, runtime and platform, image digest, status and exit code, outputs
collected and whether output was truncated) and an artifact of kind
`worker-result-json`. `report.md` and `report.html` gain a "Worker result"
section, and report bundles include the file, so it is covered by the bundle's
digests and its Ed25519 or hybrid Ed25519 + ML-DSA-65 signature. Loading an
audit or verifying a bundle refuses a worker result whose bytes or summary
don't match `audit.json`. The worker result is evidence, not a finding: it does
not change the audit's status, findings or `audit_id`. A command that did not
succeed, truncated output and uncollected outputs are listed under unknowns.
The worker also records `repository_tree_sha256`, a `pcara-tree-v1` digest of
the repository tree it mounted (every entry except `.git`; symlinks by target,
never followed), taken before the command runs. `cryptosec audit` computes the
same digest for the directory it audits and records `matches_audited_tree`: a
match is stated as a limitation, a mismatch is listed under unknowns, and the
report's "Source tree" row says which. A one-line edit to the tree is enough to
turn a match into a mismatch.

`pcara cryptosec worker prepare-image EXPORT.tar --output ROOTFS.tar [--force]
[--json]` makes the image digest reproducible. `docker export` of the same
pinned image gives a different tar each time, because Docker adds container
files (`/.dockerenv`, `/etc/hostname`, `/etc/hosts`, `/etc/resolv.conf`) with
the current time. `prepare-image` drops those files and device nodes, sorts
entries by path, zeroes every timestamp, drops owner names (keeping numeric
ids), and stores each group of hard links once under its first path, then
prints the SHA-256 to put in `image.rootfs_sha256`. Two exports of
`busybox:1.37` made at different times, and of the 1.6 GB `rust:1.96.0`
image, give identical output (`busybox:1.37@sha256:5b0da975…` gives
`22b1d379…`, which CI checks on GitHub's machines). It reads the tar as data
and runs nothing.

The `pids` limit is the workload's own process limit: the worker sets it as
`RLIMIT_NPROC`, which gVisor enforces inside the sandbox on every platform, and
gives the host cgroup 256 more for gVisor's own tasks. A host cgroup limit
alone would not do: under the `kvm` platform the workload's processes are not
host tasks at all, and under `systrap` gVisor's own threads would use up most
of a small limit.

### Opt-in AI review (ADR-0028, Accepted)

`pcara cryptosec ai-review AUDIT_DIR --repo DIR --output FILE [--provider
PROVIDER] [--model MODEL] [--allow-source-egress PROVIDER] [--max-tokens N]
[--max-cost AMOUNT] [--max-areas N] [--force] [--json]` reviews a finished
audit with a model. It rescans `--repo` and refuses to run unless the
snapshot matches the audit's. `scan`, `check` and `audit` never call a model.

- **Providers.** `opencodego` (`OPENCODE_API_KEY`) is the default and starting
  AI reviewer; for it only, `--model` defaults to `deepseek-v4.1-flash`. Other
  choices are `openrouter` (`OPENROUTER_API_KEY`), `openai`
  (`OPENAI_API_KEY`), `anthropic` (`ANTHROPIC_API_KEY`), `muse`
  (`MODEL_API_KEY`), `mimo` (`MIMO_API_KEY`), `gemini` (`GEMINI_API_KEY`),
  `local` (an OpenAI-compatible runtime at `PCARA_LOCAL_AI_URL`) and
  `replay:FILE` (recorded answers, no network). Every provider other than
  `opencodego` needs an explicit `--model`. Provider keys can come from the
  named environment variable or be saved locally through `pcara ui` Settings
  (`docs/UI.md`); environment variables take precedence.
- **Egress.** Every request is `full-source` through the `pcara-ai` gateway
  (`docs/P3-AI.md`). A hosted provider is refused, with nothing sent, unless
  `--allow-source-egress` names that provider and `--max-tokens` or
  `--max-cost` is set; allowed requests use data collection denied and record
  `zdr` where the gateway policy sets it. Only OpenRouter has per-request
  retention routing; for the other hosted providers the operator must choose a
  zero-retention model and account. The default OpenCode Go model
  `deepseek-v4.1-flash` was listed with 0-day retention on 2026-12-24 under
  DeepSeek's ZDR agreement, which is renewed monthly and was valid through
  2026-12-31 at that time; other Go models can retain data for 30 days or more.
  Recheck the current ZDR terms before a live run. Secrets are redacted before
  egress. The output lists the request records, which hold content hashes and
  usage, never prompts or keys.
- **Areas.** Functions holding audit findings, state-changing Solidity entry
  points (`external`/`public`, not `view`/`pure`), and Rust functions in RPC,
  peer, consensus or key-handling code (by symbol or path word: the rules'
  consensus, wallet, P2P, external-input and consensus-path words plus RPC,
  key-handling and peer-message words) together with the functions they call
  within two hops; tests, examples, fuzzing, vendored and generated files are
  skipped. Most severe first, up to `--max-areas` (25).
- **Slices.** The area's numbered source, its direct callees and callers
  within a 400-line budget, and the audit findings in those lines.
- **Evidence check.** Each hypothesis must cite exact lines with a quote. It
  is dropped, with the reason recorded, if a citation names a file not in the
  snapshot, lines outside the file or outside the slice, or a quote that does
  not match the source.
- **Refute pass.** A second call argues against each surviving hypothesis;
  its objections count only when their citations pass the same check.
- **States.** `confirmed` when a same-category or data-flow audit finding
  overlaps the cited lines and no checked objection refutes it; `likely` when
  only the model found it and the refute pass did not refute it; `candidate`
  otherwise. AI findings use the `finding` 1.0.0 envelope with status
  `candidate`; none is marked validated.

`cryptosec audit --ai-review FILE` attaches the result as `ai-review.json`:
it must be a review of the same audit (`audit_id`) and snapshot. The manifest
gains `sidecars.ai_review` with counts and every AI finding, and an
`ai-review-json` artifact; `audit_id`, `findings.json`, gates and comparisons
do not change. Reports show confirmed and likely AI findings in the sidecar
section and candidates in an appendix. Bundles carry `ai-review.json` first in
canonical order, so `bundle_id` and signatures cover it; reloads, triage and
`verify-bundle` refuse an edited review.

### Post-quantum exposure and the crypto inventory (ADR-0029)

Every `PQC-INV-001` finding carries an exposure tier, most exposed first:
consensus or validator, transaction or wallet, long-lived published, P2P
handshake, session, unclassified, dev or build only. `exposure_basis` names
the function, caller, path or package that decided it and `exposure_method`
is `heuristic`: the tier is read from names, paths and calls, not proved.

Every audit also writes `cbom.json`, a CycloneDX 1.7 crypto inventory built
from those findings: one `cryptographic-asset` component per algorithm with
`nistQuantumSecurityLevel: 0` and the algorithm properties pcara can state
unambiguously, every use as an occurrence with its exposure, the best
exposure and the NIST replacement as `pcara:` properties, and Cargo or npm
libraries linked to the algorithms they provide. It has no timestamp and its
serial number comes from `audit_id`, so the same audit gives the same bytes.
The manifest lists it as the `cbom-json` artifact; reloads, triage, bundles
and `verify-bundle` rebuild it from the findings and refuse a copy that
differs. Audits written before it, with no `cbom-json` artifact, stay valid.
Reports gain a "Quantum readiness" table when the audit has inventory
findings. The CBOM lists algorithms the code imports, calls or depends on;
it does not find keys, certificates or protocols in the running system.

## 3. Usage

The module imports analyzer results; it does not run Slither itself. Run your
pinned analyzer externally, then import its output:

```sh
slither . --json slither.json
cargo run --locked -p pcara-cli -- cryptosec audit . \
  --slither-json slither.json --slither-version 0.11.5 \
  --threat-model threat-model.json \
  --output cryptosec-out --force
```

Threat model input format (all entries must be non-empty; at least one entry is
required; unknown fields are rejected):

```json
{
  "assets": ["Vault user deposits"],
  "actors": ["unprivileged depositor", "external attacker contract"],
  "trust_boundaries": ["contract versus arbitrary external caller"],
  "assumptions": ["Solidity 0.8.24 / EVM cancun is the deployment target."]
}
```

Human triage decisions (`needs-review`, `reproduced`, `validated`, `resolved`,
`false-positive`, `accepted-risk`, `candidate`, or a namespaced status):

```json
{
  "decisions": [{
    "finding_id": "finding:sha256:...",
    "status": "needs-review",
    "reviewer": "security-auditor",
    "rationale": "Confirm external-call ordering with a regression test.",
    "reviewed_at": "2026-12-15T17:00:00Z",
    "evidence_refs": ["tests/Vault.reentrancy.t.sol"]
  }]
}
```

Apply decisions in place (or pass `--output DIR`):

```sh
cargo run --locked -p pcara-cli -- cryptosec triage cryptosec-out \
  --decisions triage.json
```

Render a self-contained offline HTML triage report (or Markdown):

```sh
cargo run --locked -p pcara-cli -- cryptosec report cryptosec-out \
  --format html --output cryptosec-report.html
```

Generate a signing keypair (hybrid Ed25519 + ML-DSA-65 by default), build a
deterministic signed report bundle, and verify it offline with the trusted
public key, requiring the post-quantum signature:

```sh
cargo run --locked -p pcara-cli -- cryptosec keygen \
  --private-key signing.key --public-key signing.pub
cargo run --locked -p pcara-cli -- cryptosec bundle cryptosec-out \
  --signing-key signing.key --output cryptosec-report.tar.gz
cargo run --locked -p pcara-cli -- cryptosec verify-bundle \
  cryptosec-report.tar.gz --public-key signing.pub --require-post-quantum --json

# Inspect a public key / key ID, or verify against a team trusted-keys file
cargo run --locked -p pcara-cli -- cryptosec inspect-key \
  --public-key signing.pub --json
cargo run --locked -p pcara-cli -- cryptosec inspect-key \
  --public-key signing.pub --revoked-keys revoked.keys --json
cargo run --locked -p pcara-cli -- cryptosec verify-bundle \
  cryptosec-report.tar.gz --trusted-keys trusted.keys --json
```

`trusted.keys` is UTF-8 text with blank lines and `#` comments ignored; each
remaining line is one 64-hex Ed25519 public key or one hybrid public key
(`ed25519+ml-dsa-65:...`, as written by `keygen`). Key IDs are deterministic
`key:sha256:...` fingerprints (not certificates or identity proof), and
trusted-key distribution remains the operator's responsibility.

Reject a compromised or retired signer offline with `--revoked-keys FILE`
(each line is a 64-hex public key or a `key:sha256:...` key ID; comments and
blank lines allowed). Revocation wins over trust even during a rotation
overlap:

```sh
cargo run --locked -p pcara-cli -- cryptosec verify-bundle \
  cryptosec-report.tar.gz --trusted-keys trusted.keys \
  --revoked-keys revoked.keys --json
```

For rotation, add the new key to `trusted.keys`, add the retired key's public
key or key ID (from `keygen --json`/`inspect-key`) to `revoked.keys`, and
verify bundles signed by either key: the new signer passes while the revoked
signer is rejected.

Keep `signing.key` secret (the keypair command refuses to overwrite existing
files unless `--force` is supplied). Omitting `--signing-key` produces a valid
unsigned bundle with a warning; `verify-bundle` without `--public-key` verifies
the embedded signature but warns that signer identity is not authenticated.
The bundle manifest and verification JSON are contract-validated/deterministic;
the archive is bounded and never extracted to disk by `verify-bundle`.

Run review policy gates and export/share current manual-review decisions:

```sh
cargo run --locked -p pcara-cli -- cryptosec gate cryptosec-out \
  --fail-on-severity high --json
cargo run --locked -p pcara-cli -- cryptosec gate cryptosec-out \
  --require-reviewed
cargo run --locked -p pcara-cli -- cryptosec decisions cryptosec-out \
  --output reviewed-decisions.json
```

Compare a baseline audit with a later re-audit (JSON or Markdown):

```sh
cargo run --locked -p pcara-cli -- cryptosec compare \
  baseline-audit cryptosec-out --format json
cargo run --locked -p pcara-cli -- cryptosec compare \
  baseline-audit cryptosec-out --format markdown \
  --output retest-comparison.md
```

Multiple recorded analyzer outputs can be combined in one audit by repeating
`--sarif` and/or `--slither-json`; `--slither-version` applies to imported
Slither JSON inputs. See
[`CRYPTOSEC-EVM-WORKFLOW.md`](CRYPTOSEC-EVM-WORKFLOW.md) for the complete
end-to-end workflow.

Collect static dependency metadata or normalize externally recorded Foundry
test results:

```sh
cargo run --locked -p pcara-cli -- cryptosec dependencies . \
  --output dependencies.json
cargo run --locked -p pcara-cli -- cryptosec test-results forge-test.json \
  --forge-version 0.2.0 --output test-results.json
```

Attach validated sidecars to an audit; they are recorded in `audit.json`,
written as `dependencies.json` / `economic-inputs.json` /
`test-results.json`, shown in reports and covered by bundles and their
signatures without changing the audit's static status, findings or `audit_id`:

```sh
cargo run --locked -p pcara-cli -- cryptosec audit . \
  --slither-json slither.json --slither-version 0.11.5 \
  --dependencies dependencies.json --test-results test-results.json \
  --economic-inputs economic-inputs.json \
  --output cryptosec-out --force
```

Start the local interactive review server for an audit directory (loopback
only; open the printed token URL in a local browser; Ctrl-C to stop):

```sh
cargo run --locked -p pcara-cli -- cryptosec review cryptosec-out \
  --bind 127.0.0.1 --port 8765
```

Review decisions made in the local UI are saved as `manual-review` evidence in
the audit directory, preserving prior review history and the static `audit_id`.
Use `--json` for a single machine-readable readiness line with the URL and
actual port.

SARIF alternative:

```sh
slither . --sarif slither.sarif
cargo run --locked -p pcara-cli -- cryptosec audit . \
  --sarif slither.sarif --output cryptosec-out --force
```

Classification/scope only (no analyzer results) is explicit and is **not** a
static audit:

```sh
cargo run --locked -p pcara-cli -- cryptosec audit . --output cryptosec-out --force --json
```

## 4. Honest status and non-claims

The offline HTML report is a static review view (no server, no accounts, no
network calls); it does not mutate findings. Triage changes are applied through
`pcara cryptosec triage` or the loopback-only `pcara cryptosec review` local
server, keeping audit artifacts deterministic and reviewable. The local review
server has no user accounts, TLS or remote exposure; it is not the Phase 9
hosted multi-user service. A signed report bundle authenticates the bundle bytes and signer key
over the report contents (an Ed25519 signature or a hybrid Ed25519 + ML-DSA-65
signature where both halves must verify); it does **not** convert static
candidates into validated findings, certify an audit, establish key trust,
replace independent verification, or prove completeness. Unsigned bundles
provide consistency checks only.

`audit.json.status` describes the static-analysis input state and is one of:

| Status | Meaning |
|---|---|
| `static-analysis-not-run` | No analyzer results were supplied. Scope/project classification only; the report says so explicitly. |
| `static-analysis-imported` | Analyzer results were imported, normalized and validated; findings remain candidates/triaged per source status. |
| `static-analysis-partial` | Results were imported, but the snapshot, Solidity parse status, or import reported partial/error conditions (listed in diagnostics). |

The manifest always includes the limitation that this is **not a completed
professional audit or proof of absence of vulnerabilities**. A zero-finding
run is explicitly described as not establishing safety. The threat model is
marked `not-collected` until a project-specific threat model is supplied; no
assets/actors/boundaries are fabricated. Human triage decisions are recorded as
`manual-review` evidence and do not change the static status or auto-promote a
finding without an explicit reviewer decision.

This slice does **not**:

- execute repository build scripts, Foundry tests, Hardhat configs, tests,
  fuzzing, symbolic execution, fork/private-chain simulation or exploit
  reproduction from `scan`, `check`, `audit`, `ai-review`, triage, report,
  bundle or verification commands; only the explicit opt-in Linux-only worker
  (`pcara cryptosec worker run`, ADR-0027) runs an allow-listed command,
  inside gVisor `runsc` with no network, a read-only repository and profile
  limits. Its `worker-result.json` is recorded evidence, not a finding or proof
  that the command was safe or that the whole host is isolated;
- measure real test or line coverage (coverage fields describe PCARA
  snapshot/Solidity parse coverage only);
- auto-promote a finding to `validated` or claim exploitability; AI review
  findings are model hypotheses whose cited lines passed a snapshot check and
  refute pass, never validated findings, and the review is not a substitute
  for a professional audit or a guarantee of recall;
- send source code to a hosted AI provider without explicit
  `--allow-source-egress` for that provider and a token or cost cap; the
  default provider `opencodego` and model `deepseek-v4.1-flash` are starting choices
  only, and live provider quality is not yet measured by the benchmark;
- prove quantum readiness, key compromise or runtime exposure from the CBOM or
  exposure tiers: exposure is a heuristic from names, calls, paths and
  packages, and `cbom.json` lists algorithms the audited source imports, calls
  or depends on, not keys, certificates, protocols or runtime state;
- bundle or link Slither (AGPL-3.0) or any other static analyzer; it only reads
  recorded SARIF/Slither JSON data;
- make a bundle signature a legal/security certification or PKI/key-management
  service (key IDs are local fingerprints, trusted-key and revoked-key files
  are operator-managed offline files, and there is no certificate authority,
  network key distribution, revocation-date policy or hosted key management);
- claim that ML-DSA-65 (`fips204`) has had a third-party audit, or that a
  hybrid signature protects against a broken Ed25519 or ML-DSA implementation
  beyond requiring both halves to verify;
- provide authenticated remote/hosted multi-user review, TLS termination or
  multi-tenant access control (the local review server is loopback-only);
- prove that audit comparison differences mean a vulnerability is fixed or
  converted static candidates into confirmed findings;
- prove that dependency metadata is complete/resolved or that recorded test
  results are current, correct or proof of security; results recorded outside
  the worker were not run by CryptoSec, worker results ran only inside the
  recorded sandbox and profile, and a tree-digest match is evidence, not a
  guarantee;
- imply that attaching sidecars changed the audit's static status, findings,
  `audit_id` or gate results, or that a bundle containing sidecars executed or
  verified the recorded tests/dependencies by itself (the bundle only commits
  to their bytes and digests; a worker result records a sandboxed run, not a
  finding);
- claim that PCARA releases are currently signed: `pcara release sign` and
  `pcara release verify` exist (ADR-0030), but no release key exists or is
  published yet, so releases carry checksums only, and the release workflow
  does not verify or check signatures; signing is done offline by the owner
  with a hybrid key.

## 5. Fixture and verification

`fixtures/cryptosec-evm-basic/` contains a synthetic Foundry-style Solidity
fixture, a synthetic `threat-model.json`, and recorded-format `slither.json`
and `slither.sarif` inputs. `fixtures/cryptosec-evm-metadata/` contains static
Foundry/Hardhat dependency files and a synthetic recorded `forge-test.json`
document.

- `crates/pcara-cryptosec/tests/audit.rs` (14 tests): Slither JSON manifest,
  findings and report/artifacts; SARIF import with status preservation and
  PCARA symbol linking; explicit not-run state; unknown version and skipped
  out-of-repo location diagnostics; absolute/outside path mapping; malformed,
  failed and non-EVM rejection; static Hardhat config parsing with a marker
  proving config JavaScript is not executed; threat-model validation/rendering;
  triage manual-review evidence, history, unknown/duplicate rejection and
  idempotency; self-contained deterministic HTML escaping/filter report;
  deterministic signed/unsigned bundle construction, schema validity, tar
  metadata/content checks, verification with/without expected key, tamper/wrong
  key/unsafe path/non-regular/duplicate/oversized archive rejection, keygen
  path/format/permission checks, key IDs, trusted-key sets/file parsing and
  insecure private-key permission rejection.
- `crates/pcara-cryptosec/tests/evidence.rs` (2 tests): static Foundry/Hardhat
  dependency metadata collection, digest/provenance/ordering, malformed/unsafe
  input warnings and empty-repository behavior; recorded Forge test-result
  normalization, counts/kinds/reasons, unknown-version/kind/empty warnings and
  malformed/unsupported input rejection.
- `crates/pcara-cryptosec/tests/revocation.rs` (2 tests): revoked-keys file
  parsing (public keys, key IDs, case normalization, comments, duplicate
  public-key/key-ID entries, malformed/non-hex/empty/oversized inputs and
  file-loading errors); revocation winning over trusted keys, key-rotation
  overlap acceptance of the replacement signer, unrelated-key revocation,
  revoked-signer rejection with and without trusted keys, file-level
  verification and unsigned-bundle behavior.
- `crates/pcara-cryptosec/tests/sidecars.rs` (4 tests): attaching validated
  dependency/test-result sidecars to an audit manifest, artifacts and
  Markdown/HTML reports; unchanged `audit_id`/static status/findings with
  digests carried in artifacts; canonical file write/load and tamper/missing/
  inconsistent-manifest rejection; invalid/oversized/wrong-producer sidecar
  input rejection and degraded-sidecar warning/unknown surfacing; canonical
  bundle file order with both/one/no sidecars, deterministic signed bundles,
  verification and tampered/missing-sidecar archive rejection; triage
  preservation in place and verified sidecar copy to a separate output
  directory.
- `crates/pcara-cryptosec/tests/workflow.rs` (3 tests): gate severity/status/
  review criteria and invalid-policy rejection, gate pass/fail and closed-status
  semantics, new/resolved/persisting/status-change comparison and deterministic
  Markdown, decisions export idempotent round-trip, report review-progress
  counts.
- `crates/pcara-cryptosec/tests/review.rs` (2 tests): loopback-only bind refusal,
  tokenized ready URL, redirect, CSP/security headers and fully escaped review
  page, state JSON, report download attachment, Host/Origin/token/content-type
  rejection, body-size limit, successful decision persistence/idempotency, two
  reviewer history entries via shared triage evidence, schema validity and
  clean shutdown; attached-sidecar review-page summary (dependencies and
  recorded test results counts, report sidecar section, sidecar files intact).
- `crates/pcara-cli/tests/golden.rs` (10 CryptoSec end-to-end tests): audit
  checks schema validity, deterministic artifacts, digests, report warnings,
  no-analyzer honesty, non-EVM failure; triage/threat-model test checks
  `--threat-model`, in-place triage evidence/status/digests/idempotency and
  unknown-finding rejection; report test checks HTML/Markdown export,
  stdout/file equality, content and invalid-format rejection; bundle test
  checks keygen (secret-file permissions/no secret in output/force), signed and
  unsigned bundle creation/force refusal, deterministic re-creation,
  `verify-bundle --json`/text, expected-key enforcement, wrong-key and tamper
  rejection; review command test spawns the local server, checks loopback
  enforcement/ready JSON/CSP review page, posts a decision through the local
  HTTP API, verifies persisted artifacts and reads back the updated page/report;
  key-management test checks keygen `--json`, `inspect-key`, trusted-keys
  verification/set mismatch/empty/missing errors, combined `--public-key` and
  Unix insecure-permission refusal; workflow test checks repeated
  `--sarif`/`--slither-json` inputs, gate pass/fail/exit-3/invalid policy,
  decisions export/output-file, require-reviewed gate, compare JSON/Markdown/
  output-file/invalid format and bundle `--require-signed`; revocation test
  checks `verify-bundle --revoked-keys` rejection by public key and key ID even
  when trusted, rotation acceptance of a replacement signer, unrelated revoked
  key allowance, unsigned-bundle handling, text revocation-list notice,
  `inspect-key --revoked-keys` revoked/not-revoked/unchecked JSON and text
  status, and malformed/empty/missing revoked-file exit-2 errors; metadata test checks
  dependency and recorded test-result commands, JSON/schema validity, stdout/
  file equality and missing/invalid input rejection; sidecar test checks
  `audit --dependencies/--test-results` sidecar artifacts/manifest/report/HTML
  output, triage `--output` sidecar copying, bundle/`verify-bundle` canonical
  sidecar file list, recorded-context status preservation and exit-2
  invalid/missing sidecar rejection.
- `crates/pcara-export` compatibility fixtures
  `fixtures/contracts-v1/cryptosec-audit.valid.json`,
  `fixtures/contracts-v1/cryptosec-bundle.valid.json`,
  `fixtures/contracts-v1/cryptosec-dependencies.valid.json` and
  `fixtures/contracts-v1/cryptosec-test-results.valid.json` validate the
  published schemas and mutation rejection.
- Workspace verification after adding workflow/CI tooling: `cargo fmt --all
  -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`,
  `cargo test --workspace --locked` (182 passed, 0 failed), coverage gate
  (`cargo llvm-cov` thresholds pass), `cargo audit` (clean), `cargo deny check`
  (advisories/bans/licenses/sources ok, including BSD-3-Clause for
  `ed25519-dalek`), fuzz check locked (including `verify_bundle` and
  `parse_forge_test_results` targets),
  and `cargo package --workspace --allow-dirty` (all 14 crates verify).
- Windows verification for ADR-0020/ADR-0021 and Windows test compatibility
  (2026-12-18, Python 3.12.10 on `PATH`): `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets --locked -- -D warnings` and
  `cargo test --workspace --locked --no-fail-fast` (215 passed, 0 failed).
  The CLI runs on a dedicated 32 MiB-stack worker thread so bounded-depth
  parser recursion reaches partial-analysis handling instead of overflowing
  Windows' 1 MiB default main-thread stack; parity/extension tests discover
  `python3` with a `python` fallback and normalize Windows paths and
  module-map keys. Legacy clone-hardening policy tests
  (`python3 services/api-gateway/test_v1_clone.py`) also pass on Windows
  (7/7) using a `.cmd` fake-git launcher and `taskkill /F /T` process-tree
  cleanup while keeping POSIX `killpg`/`start_new_session` behavior.
- Current verification for the worker, AI review, CBOM and release-signing
  changes (2026-12-24, Windows, Python 3.12.10 on `PATH`):
  `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets --locked -- -D warnings`,
  `cargo test --workspace --locked --no-fail-fast` (297 passed, 0 failed,
  0 ignored) and `cargo check --manifest-path fuzz/Cargo.toml --locked` pass.
  The Linux-only gVisor conformance tests run in CI's `worker-sandbox` job.
- Local real-repository smoke test: a local Foundry/Hardhat EVM repository was
  scanned with PCARA and its externally produced Slither `0.11.5` JSON
  (469 results, 58 Solidity files: 45 source/13 test) was imported. The module
  detected both frameworks and `foundry_solc=0.8.24` /
  `hardhat_solc_versions=[0.8.24, 0.8.27]`, linked locations to PCARA graph
  entities where present, and correctly marked the audit
  `static-analysis-partial` because the snapshot had an unrelated TypeScript
  parse diagnostic. The tool output fixture is not committed.

## 6. Follow-up work

The module now includes project-supplied threat models, a file-based human
triage/human-review workflow, a loopback-only local interactive review server,
a self-contained offline HTML/Markdown report with filters/search, and
deterministic optionally signed report bundles (Ed25519 or hybrid Ed25519 +
ML-DSA-65, both halves required for hybrid) with derived key IDs, trusted-key
sets and offline verification, policy gates, decision export, conservative
retest comparisons, static dependency metadata and recorded test-result
normalization (including `cargo test` output and results from the worker),
validated audit sidecar attachment with manifest summaries, report sections and
bundle inclusion/verification (ADR-0020), offline signer revocation lists for
trust/rotation workflows (ADR-0021), Rust-only and mixed Rust/Solidity project
audits (ADR-0025/ADR-0026), the opt-in Linux-only gVisor worker for bounded
builds/tests/fuzzing with executed-worker evidence (ADR-0027), the opt-in AI
review layer over the `pcara-ai` gateway with line-citation checking, refute
pass and `ai-review.json` sidecar (ADR-0028, Accepted), post-quantum exposure
ranking and the CycloneDX 1.7 CBOM (ADR-0029), and offline hybrid signing and
verification of PCARA release checksums (`pcara release sign|verify`, ADR-0030).

Delegated decisions for Phase 4 and CryptoSec Phases 6–8 are approved in
[PHASE-4-AND-6-8-DECISIONS.md](PHASE-4-AND-6-8-DECISIONS.md). Phase 6's
gVisor-only laboratory/sandbox policy is accepted in
[ADR-0031](adr/ADR-0031-cryptosec-laboratory-sandbox-policy.md) (no network,
pinned images/SBOM/license review, unprivileged limits, hard kill, approved
corpus and budget; no fork RPC/exploit reproduction; existing ADR-0027 worker
implements the controls). Phase 7's economic/value-flow rules, synthetic
fixture, `cryptosec-economic-inputs` 1.0.0 schema and optional
`economic-inputs.json` audit/report/bundle sidecar are implemented. Phase 8's
Solana/Anchor Rust passive framework labels (`fixtures/cryptosec-solana-basic/`)
and the second Rust increment for CosmWasm and ink! (`fixtures/cryptosec-cosmwasm-basic/`,
`fixtures/cryptosec-ink-basic/`) are implemented with `ecosystem: rust`/schema
`1.1.0` unchanged.

Remaining work is owner-gated, externally blocked or deferred, not actionable
local code work: pricing of AI review (ADR-0010), deferred until longer
testing, and a measured live AI-review benchmark (ADR-0028 §7; the starting
provider/model is `opencodego`/`deepseek-v4.1-flash` and other providers need
explicit flags); creating, storing and publishing the PCARA release private
key and signing releases offline (ADR-0030; until then releases carry checksums
only and the release workflow does not verify signatures); authenticated
remote/hosted multi-user review (Phase 9, ADR-0010/ADR-0015); an external
trusted-key distribution/PKI service; monetization/licensing packaging
(ADR-0010 business decisions); and a third-party audit of the `fips204`
ML-DSA-65 implementation. Phase 4 recorded-file PolyForge integration waits
only for a current PolyForge schema/sample (the saved v0.2 spec is in
[POLYFORGE-TECHNICAL-SPEC.md](POLYFORGE-TECHNICAL-SPEC.md)); Move/Sui/Aptos and
Vyper/Cairo and new Phase 6 fuzzing images need later fixture/ADR or
SBOM/license/conformance work. The supported local path is passive import of
recorded analyzer output (`--sarif`/`--slither-json`, `test-results`,
`--dependencies`, `--economic-inputs`) or, when a project's toolchain must
run, the explicit opt-in worker. Minimal scope notes are in
[PHASE-4-AND-6-8-SCOPE.md](PHASE-4-AND-6-8-SCOPE.md).
