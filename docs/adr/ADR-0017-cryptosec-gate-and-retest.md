# ADR-0017 — CryptoSec policy gate and conservative retest comparison

**Status:** Accepted (owner direction, 2026-12-16)  
**Related:** [ADR-0013](ADR-0013-cryptosec-module.md), [ADR-0014](ADR-0014-cryptosec-signed-bundles.md), `docs/CRYPTOSEC-EVM.md`, `docs/CRYPTOSEC-EVM-WORKFLOW.md`

## Context

Static audit results need to drive iterative remediation and CI decisions
without turning static candidates into confirmed vulnerabilities or fabricating
cross-snapshot identity. Operators need:
- a deterministic policy gate over existing findings/manual-review evidence;
- a retest diff between a baseline and current audit that is honest about
  matching limits;
- a way to archive/share the current manual-review decisions in the same
  strict JSON format accepted by `cryptosec triage`;
- multiple recorded analyzer inputs in one audit.

## Decision

1. **Policy gate (`pcara cryptosec gate`) evaluates only existing validated
   audit data.** Criteria are `--fail-on-severity LEVEL` (open findings at or
   above severity), `--fail-on-status STATUS` (exact match, repeatable) and
   `--require-reviewed` (every finding must have at least one `manual-review`
   evidence record). At least one criterion is required. Closed statuses for
   severity checks are `resolved`, `false-positive` and `accepted-risk`; all
   other statuses are open. Exit codes: `0` pass, `3` policy failure, `2`
   usage/policy-definition errors, `1` other errors. Results include static-only
   warnings, counts and sorted violations in JSON or text.
2. **Conservative retest comparison (`pcara cryptosec compare`).** Findings are
   matched across audits using `rule_id`, primary file path, symbol ID (when
   present), title, description and per-signature occurrence — never the
   snapshot-dependent `finding_id` and never line numbers alone. Unmatched
   baseline entries are `resolved`; unmatched current entries are `new`;
   matched entries are `persisting` with `status_changed` when manual-review
   status differs. A path/line move may appear as resolved + new rather than
   being silently equated. Output is deterministic JSON or Markdown with explicit
   warnings that a diff does not prove fixes or vulnerability truth.
3. **Decisions export (`pcara cryptosec decisions`).** Exports the latest
   `extensions.cryptosec.triage` manual-review decision per finding as the
   strict `{ "decisions": [...] }` triage input format, sorted by finding ID;
   re-applying the export to the same audit is idempotent.
4. **Repeatable analyzer inputs.** `cryptosec audit` accepts repeated `--sarif`
   and `--slither-json` flags and combines all recorded inputs deterministically
   with separate analyzer provenance entries.
5. **Signed-bundle strictness.** `verify-bundle --require-signed` rejects
   unsigned bundles even when no expected/trusted key is supplied; it does not
   authenticate the embedded key unless trusted keys are supplied.
6. **Review progress visibility.** Markdown/HTML reports and the local review
   page show how many findings have manual-review evidence and how many remain
   unreviewed; no automated proof or promotion is implied.

## Consequences

- CI can fail on explicit policy criteria with a dedicated exit code while
  preserving the honest static-only warning.
- Retest comparison provides useful remediation tracking without inventing
  stable cross-snapshot finding identities.
- No published schema changes or core crate dependencies are required; all work
  stays inside the optional CryptoSec module and CLI.
