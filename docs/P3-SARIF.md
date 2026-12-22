# P3-04 — SARIF 2.1.0 importer / exporter

**Date:** 2026-12-15  
**Status:** Implemented and verified  
**Module:** `crates/pcara-analyzers/src/sarif.rs`  
**CLI:** `pcara sarif import <file> --snapshot-id <id> [--json]` and
`pcara sarif export <findings.json> [--output <file>]`  
**Fixtures:** `fixtures/sarif-v2.1/`

## 1. Behavior

`import_sarif(document, snapshot_id)` accepts a SARIF 2.1.0 document and maps
each `runs[].results[]` entry to a normalized finding validated against
`finding.schema.json` (`1.0.0`):

- **Version gate:** only `version: "2.1.0"` is accepted.
- **Tool provenance:** `run.tool.driver.name`/`version` are preserved in every
  finding's evidence (`tool`, `tool_version`, `kind: "external-tool"`) and in
  `extensions.sarif.driver`; `informationUri`, `helpUri`, run/result index,
  original level/kind/status and fingerprints are recorded as evidence facts
  and SARIF extension metadata. The normalized producer is `pcara` with the
  crate/engine version.
- **Status preservation:** `result.properties.status` is retained when it is a
  valid normalized status (`candidate`, `needs-review`, `reproduced`,
  `validated`, `resolved`, `false-positive`, `accepted-risk`) or a namespaced
  value (`name:value`); absent/invalid values fall back to `candidate` and the
  original string is preserved in `extensions.sarif.original_status` / facts.
- **Severity/confidence:** explicit valid `properties.severity` /
  `properties.confidence` are preserved; otherwise severity maps from SARIF
  level (`error`→`high`, `warning`→`medium`, `note`→`low`, `none`→
  `informational`) or rule defaults, and confidence maps from rule precision or
  defaults to `unassessed`.
- **Locations and paths:** `physicalLocation.artifactLocation.uri` is normalized
  to a repository-relative POSIX path; absolute paths, drive-qualified paths,
  `file:` URIs and any `..` segment are rejected as `UnsafePath`. Region values
  default to line/column 1; reversed regions are rejected. Results without a
  physical location may use logical locations (`fullyQualifiedName`) or
  `properties.graph_entities` as graph entity references; results with neither
  are skipped with a `sarif.result.skipped_no_location` diagnostic.
- **Finding identity:** deterministic `finding:sha256:...` IDs use supplied
  `partialFingerprints.pcaraFindingId` when valid, otherwise a stable hash of
  snapshot, rule, location, fingerprints and ordinal.
- **Titles/description/remediation:** result message/title/rule
  shortDescription/fullDescription/help are mapped to normalized fields.

`export_sarif(findings)` validates normalized findings against
`finding.schema.json`, emits a SARIF 2.1.0 document with one `pcara` run,
unique rules, locations/regions, levels derived from severity, and a
`properties` bag carrying status/severity/confidence/category/title/snapshot
ID/graph entities. `partialFingerprints.pcaraFindingId` preserves finding IDs
on re-import. The finding's `remediation` becomes the rule's `help`, and the
properties bag also carries `impact`, the facts of the first `rule-match`
evidence (`facts`, such as a post-quantum algorithm and family) and the
finding's `extensions` (such as `pcara` severity and confidence labels).
`import_sarif` reads these back: `impact` into the finding, carried facts into
the evidence facts without overriding the facts the import records itself,
and carried extensions other than `sarif` and `cryptosec`. So a `pcara check`
finding passed to `pcara cryptosec audit --sarif` keeps them.

## 2. Fixtures and tests

- `fixtures/sarif-v2.1/import.valid.sarif.json`: run from
  `demo-scanner@2.3.4` with five results (`validated`, `candidate`,
  architecture logical location, namespaced `custom:triaged`, and a skipped
  locationless result).
- `fixtures/sarif-v2.1/roundtrip.findings.json`: one validated and one
  candidate normalized finding for export → import round-trip.
- `fixtures/sarif-v2.1/unsafe-path.sarif.json`: `../../etc/passwd` traversal
  that must fail.

Tests (`crates/pcara-analyzers/tests/sarif.rs`, 4 tests):

1. Import fixture: 4 schema-valid findings, 1 skipped diagnostic, statuses
   preserved, severity/confidence mapping, logical graph entity references,
   tool/version provenance, deterministic IDs.
2. Negative cases: SARIF 2.0 version, traversal/absolute URI, reversed region,
   missing driver, empty runs, invalid snapshot ID.
3. Round-trip: export fixture findings, re-import, assert every core field and
   candidate/validated status is unchanged; invalid export input rejected.
4. Round-trip of impact, remediation, rule facts and extensions, with the
   import's own facts and `sarif` extension never overridden.

CLI test: `sarif_import_and_export_commands_preserve_status_and_provenance` in
`crates/pcara-cli/tests/golden.rs` exercises both commands end-to-end.

## 3. Limitations

- SARIF `kind` (`pass`/`notApplicable`) is preserved as metadata; it does not
  silently rewrite an absent normalized status beyond explicit
  `properties.status`.
- `$schema` is not fetched or validated over the network; the 2.1.0 version
  field gates the document.
- Rule relationships, taxonomies, code flows, fixes and suppressions are not
  converted into additional findings; their core rule/message/location data is
  preserved.
- Only the first `rule-match` evidence's facts are carried; other evidence
  items, preconditions, limitations and unknowns are not round-tripped.
- Later Phase 3 work (P3-05 AI provider/egress layer and P3-06 UI parity/contract migration) is complete; see `docs/P3-AI.md` and `docs/P3-UI-PARITY-MATRIX.md`.
