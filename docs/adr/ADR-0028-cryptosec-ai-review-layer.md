# ADR-0028 — CryptoSec AI review layer

**Status:** Accepted — 2026-12-24 (owner approval: "0028 is approved for cryptosec", 2026-12-24; proposed 2026-12-23, work started on the owner's request "Start the AI review", 2026-12-23)

**Related:** [ADR-0006](ADR-0006-output-schemas.md), [ADR-0013](ADR-0013-cryptosec-module.md), [ADR-0019](ADR-0019-findings-and-first-rules.md), [ADR-0020](ADR-0020-cryptosec-audit-sidecars.md), [ADR-0024](ADR-0024-crate-data-flow-for-rules.md), `docs/P3-AI.md` (egress policy, `06` §11.1), roadmap Doc "CryptoSec on PCARA: roadmap" ("The audit layer")

## Context

CryptoSec today is deterministic: PCARA's rules, imported SARIF/Slither
results and the sandboxed worker produce candidate findings, and humans
triage them. The roadmap's audit layer adds an AI review on top of those
checks, grounded in the engine's graph, so that CryptoSec can find issues
the rules do not encode while keeping false positives low. It must:

- use only what the engine has already published (snapshot, graph, audit
  findings), as ADR-0006 and ADR-0013 intend, and never run repository code;
- send code to a model only when the operator explicitly opts in, through
  the existing `pcara-ai` gateway (egress policy, redaction, budgets,
  structured output, request records; `docs/P3-AI.md`);
- never let a model's claim reach the report unchecked, and never present
  AI output as validated or as a completed audit.

`pcara-ai` provides the provider adapters (OpenCode Go, OpenRouter, OpenAI,
Anthropic, Meta Muse, Xiaomi MiMo, Gemini and local OpenAI-compatible
runtimes), `EgressPolicy`, `BudgetTracker`, JSON-schema validated structured
output and content-free `RequestRecord`s. On 2026-12-24 the owner chose
OpenCode Go (`opencodego`) as the starting AI reviewer, with other providers
available by explicit selection. On 2026-12-24 the owner also chose
`deepseek-v4.1-flash` (DeepSeek V4.1 Flash 1214) as the default model for
`opencodego`; other providers need `--model`. OpenCode Go lists it with
structured output and 0-day retention under DeepSeek's ZDR agreement, which
is renewed monthly and was valid through 2026-12-31 at the time of writing.
The owner deferred pricing (ADR-0010) until there has been longer testing;
the measured live benchmark also remains open. This ADR does not decide
pricing or the benchmark.

## Decision

### 1. A separate, opt-in command that writes a sidecar

`pcara cryptosec ai-review <audit-dir> --repo <path> --output <file>` reads a
finished audit directory (verified as for triage), rescans the repository
to rebuild the snapshot, and refuses to run if the snapshot ID differs from
the audit's. It writes one `cryptosec-ai-review` `1.0.0` JSON document.
`cryptosec audit --ai-review FILE` attaches that document as a sidecar
(`ai-review.json`), exactly as ADR-0020 attaches dependency metadata and
test results: validated, canonicalized, summarized in `sidecars`, covered by
manifest digests, bundles and signatures, and refused when its snapshot ID
does not match. Without `--ai-review`, audits are unchanged.

The deterministic pipeline never calls a model. `scan`, `check` and `audit`
stay offline.

### 2. Egress: nothing leaves without explicit flags

- `--provider` defaults to `opencodego` (OpenCode Go); the other choices are
  `openrouter`, `openai`, `anthropic`, `muse`, `mimo`, `gemini`, `local` and
  `replay:FILE`. For `opencodego` only, `--model` defaults to
  `deepseek-v4.1-flash`; every other provider needs an explicit `--model` (the
  engine itself has no default model).
- Slices contain source text, so every request is classified
  `full-source`. A hosted provider is refused unless the operator also
  passes `--allow-source-egress <provider>`, which maps to
  `EgressPolicy::allow_full_source` with data collection denied and `zdr`
  recorded. Only OpenRouter has per-request retention routing; for OpenCode
  Go, OpenAI, Anthropic, Meta Muse, Xiaomi MiMo and Gemini the operator must
  choose a zero-retention model and account. The default `deepseek-v4.1-flash`
  was listed as 0-day retention on OpenCode Go on 2026-12-24 under DeepSeek's
  ZDR agreement, which is renewed monthly and was valid through 2026-12-31 at
  that time; other Go models can retain data for 30 days or more. Recheck the
  current ZDR terms before a live run. A local runtime needs no extra flag
  because traffic stays on the machine.
- A hosted run also needs `--max-tokens` or `--max-cost`; the run stops at
  the cap (`BudgetTracker`).
- Secrets are redacted by the gateway before egress. Request records keep
  only content hashes, models used and usage; prompts and keys are never
  stored. The sidecar lists those records.
- `replay:FILE` serves recorded responses with no network, for tests,
  benchmarks and reproducing a report.

### 3. Risky areas and graph slices

An area is one function or method symbol from the snapshot, selected when
it contains or is the target of an audit finding (rule hit, imported
analyzer result or data-flow finding), or when it is an entry point that
the rules classify as risky (Solidity `external`/`public` functions that
write state or move value; Rust functions reached from RPC, peer, consensus
or key-handling code as the rules mark it). Areas are ordered by the
highest severity of their findings, then by path, and capped by
`--max-areas` (default 25).

Each slice holds the area's source lines; the signatures and source of its
direct callees and callers from resolved or heuristic references (up to a
fixed line budget, callers and callees beyond it listed by name only); and
the audit findings located in those lines. Every line is prefixed with its
repository path and line number. The slice's SHA-256 is recorded.

### 4. Hypotheses must cite exact lines

The model answers in a JSON schema: each hypothesis has a title, category,
severity, a claim, and one or more citations `{path, start_line, end_line,
quote}`. The evidence check then drops any hypothesis that cites a path not
in the snapshot, a line range outside the file or outside the slice it was
shown, or a quote that does not match the source at those lines (compared
after collapsing whitespace). Dropped hypotheses are kept in the sidecar
with the reason, never in the findings.

### 5. Refute pass

For each hypothesis that passes the evidence check, a second call receives
the same slice and the hypothesis and is asked to argue that it is wrong.
It returns `refuted`, `not-refuted` or `uncertain`, with objections that
must also cite lines. Objections whose citations fail the evidence check
are ignored.

### 6. Confidence states

- **confirmed:** the hypothesis overlaps an audit finding of the same
  category at the cited lines, or a data-flow finding's evidence path
  (ADR-0024) covers the cited lines; and the refute pass did not refute it
  with a checked objection.
- **likely:** AI only, and the refute pass returned `not-refuted` with no
  checked objection.
- **candidate:** everything else that passed the evidence check, including
  hypotheses refuted with a checked objection.

AI findings use the `finding` `1.0.0` envelope with producer
`cryptosec-ai-review`, status `candidate`, confidence `high` (confirmed),
`medium` (likely) or `low` (candidate), and the state, citations, refute
verdict, objections and slice digest in `extensions.cryptosec_ai_review`.
They are never marked `validated`; humans still triage them. Reports list
confirmed and likely AI findings beside the other findings, and candidates
in an appendix.

### 7. Measured, not claimed

Precision and recall are measured on the existing CryptoSec benchmark
corpus with recorded runs. A run against a live hosted model needs a key
and the owner's approval to spend; the starting provider/model is
`opencodego`/`deepseek-v4.1-flash`. Pricing (ADR-0010) is deferred until there
has been longer testing and a measured live benchmark. Until that run is done,
results are reported only from replayed responses and are not product claims.

## Consequences

- `pcara-cryptosec` gains a dependency on `pcara-ai`. The free engine
  crates do not change and still make no network calls.
- New published schema `cryptosec-ai-review` `1.0.0`; `cryptosec-audit`
  gains an optional `sidecars.ai_review` summary and one artifact kind.
  Existing audits, bundles and fixtures stay valid.
- Tests run with `replay:` responses and need no API key or network.
- Accepted by the owner on 2026-12-24 for CryptoSec. Still open to the owner:
  pricing of AI review (ADR-0010), deferred until longer testing; a measured
  live benchmark run; and approval of any other default models (the
  `opencodego`/`deepseek-v4.1-flash` choice is recorded in Decision §2 and
  `docs/P3-AI.md`).

## Alternatives considered

- **Call the model inside `cryptosec audit`.** Rejected: audit must stay
  offline and deterministic, and an opt-in step is easier to see and audit.
- **Send whole files or the whole repository.** Rejected: more code leaves
  the machine, costs rise, and the model is not grounded in the graph.
- **Trust the model's citations.** Rejected: unchecked citations are the
  main source of false positives in AI audit tools.
- **Drop refuted hypotheses.** Rejected: a refutation is itself a model
  claim; keeping them as candidates in an appendix lets a reviewer decide.
