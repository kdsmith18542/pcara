# ADR-0020 — CryptoSec audit sidecars for dependency metadata and recorded test results

**Status:** Accepted (implementation decision, 2026-12-18)  
**Related:** [ADR-0006](ADR-0006-output-schemas.md), [ADR-0013](ADR-0013-cryptosec-module.md), [ADR-0014](ADR-0014-cryptosec-signed-bundles.md), [ADR-0017](ADR-0017-cryptosec-gate-and-retest.md), `docs/CRYPTOSEC-EVM.md`, `docs/CRYPTOSEC-EVM-WORKFLOW.md`

## Context

`pcara cryptosec dependencies` and `pcara cryptosec test-results` produce
separate, schema-validated `cryptosec-dependencies` and
`cryptosec-test-results` JSON documents, but an audit manifest, audit
directory and report bundle had no way to record that such sidecars were
attached. Sidecars kept beside an audit were detached from the manifest
digests, invisible in reports, and absent from signed report bundles, so a
bundle could not commit to the dependency metadata or recorded test results
that reviewers used. Integrating them must not execute package managers,
compilers, build scripts, tests or repository code, and must not turn static
candidates or recorded test output into claims of a completed audit.

## Decision

1. **Explicit attachment on `cryptosec audit`.** `--dependencies FILE` and
   `--test-results FILE` accept previously produced sidecar JSON documents.
   Each is bounded to 16 MiB, parsed as data only, validated against its
   published schema (`cryptosec-dependencies` / `cryptosec-test-results`
   `1.0.0`) and required to name `cryptosec` as producer. Invalid or missing
   inputs are usage errors (exit `2`) raised before any audit artifact is
   written. Accepted sidecars are re-serialized as canonical pretty JSON and
   written to the audit directory as `dependencies.json` and
   `test-results.json`.
2. **Additive manifest summary.** `cryptosec-audit` `1.0.0` gains an optional
   top-level `sidecars` object with optional `dependencies` and
   `test_results` summaries: `schema_version`, canonical `file`, `sha256`,
   `producer`, plus `frameworks` / file / dependency / remapping / warning
   counts for dependency metadata and `tool`, recorded `input`, `summary`
   counts and `warning_count` for test results. `artifacts` keeps the three
   canonical report entries and appends `dependencies-json` (`dependencies.json`)
   and/or `test-results-json` (`test-results.json`). Old manifests without
   `sidecars` remain valid and unchanged; no required field, existing meaning
   or bundle file list changes for audits without sidecars. Manifest
   consistency (summary digests match artifact entries, canonical names, no
   stray sidecar artifacts) is enforced in addition to JSON Schema validation.
3. **Recorded context, not analysis.** Attached sidecars do not change
   `audit_id`, static-analysis `status`, coverage counters, findings, gate or
   comparison semantics. Manifest `limitations` and `unknowns` record the
   honest non-claims: dependency metadata is declared configuration parsed
   statically (no resolved graph or vulnerability status), recorded test
   results were not executed by CryptoSec and are not verified against the
   current source tree, and sidecar warnings or an unknown Forge version are
   surfaced explicitly.
4. **Fail-closed loading and triage preservation.** Loading an audit directory
   verifies both sidecar files against their manifest digests and schemas;
   missing, tampered or schema-invalid sidecars are rejected. In-place triage
   and the loopback review server rewrite the report artifacts while leaving
   existing sidecar files and their manifest entries untouched. Triage to a
   separate `--output` directory copies the verified sidecar files from the
   source audit directory.
5. **Bundle inclusion and verification.** When an audit declares sidecars,
   `cryptosec bundle` reads the verified sidecar files and includes them in
   `bundle.json.files` and the archive in canonical order
   (`audit.json`, optional `dependencies.json`, `findings.json`,
   `findings.sarif`, `report.html`, `report.md`, optional `test-results.json`).
   `bundle_id` and the optional Ed25519 signature therefore commit to the
   sidecar bytes. `verify-bundle` requires the archive entry set to match
   `bundle.json`, checks canonical file order, validates sidecar digests and
   schemas, and cross-checks that the bundled `audit.json` declaration matches
   the files in the bundle. Bundles of audits without sidecars are unchanged.
6. **Report visibility.** Markdown and HTML reports render an attached-sidecar
   section (or state that none were attached) with file digests, producer,
   counts, tool/input provenance and the static/recorded non-claims. Sidecar
   text is escaped in HTML.

## Consequences

- Published schema changes are additive and optional: only
  `schemas/cryptosec-audit.schema.json` (and its `pcara-export` mirror) gains
  `sidecars`, the two sidecar `$defs` and two artifact `kind` values;
  `cryptosec-bundle.schema.json` only clarifies its description. Registry
  versions stay `1.0.0` and the existing compatibility fixtures remain valid.
- No new crate dependencies or core-crate changes are required; everything
  stays inside the optional `pcara-cryptosec` module, its CLI subcommands and
  docs.
- Signed bundles now carry the same dependency/test-result evidence that
  reviewers saw, while still proving only bundle integrity and signer key
  possession — not vulnerability truth, executed tests or a professional audit.
- Remaining CryptoSec product work (hosted multi-user review, isolated
  tool-execution workers, PKI/revocation UX, licensing packaging) is unchanged.

## Alternatives considered

- **Keep sidecars outside audits and bundles.** Rejected: detached files are
  not covered by `bundle_id`, signatures or manifest digests, so a reviewer
  could not tell which metadata or recorded results belonged to a report.
- **Embed full sidecar content inside `audit.json`.** Rejected: duplicates
  data and inflates every manifest/report read. A summary plus SHA-256 artifact
  reference and the bundled file keeps the manifest small while verification
  remains explicit.
- **Execute dependencies/tests automatically during `audit`.** Rejected:
  violates the passive, no-repository-execution boundary. Operators run tools
  externally in a pinned environment and attach the recorded output.
- **Require a new major schema version.** Rejected: the change only adds
  optional fields and artifact kinds for new capabilities; existing audits,
  fixtures and bundles remain valid without modification.
