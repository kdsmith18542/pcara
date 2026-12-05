# ADR-0010 — Business model decision memo

**Status:** Accepted as direction (2026-12-05) — recommendation A + selective D; hosted monetization deferred; open questions remain for Phase 9  
**Related:** specification pack ADR-010; `../01-MASTER-SPECIFICATION.md` §1.1; `../07-IMPLEMENTATION-ROADMAP.md` Phase 9

## Context

The specification pack records the business model as an open decision. Two partially overlapping models exist in the source material:

- v1 `docs/pcara.md` describes a freemium/SaaS product with paid AI/code-interpreter features.
- v2 `docs/v2_technical_spec.md` describes a free local analysis engine with a paid insights/dashboard layer.

Neither is a decision. The business model blocks only hosted Phase 9 work, not the local engine. It still needs a written memo at G0 because it affects licensing, telemetry, account requirements and how much of the web layer must remain hosted.

## Options

### A. Open-core local engine, paid hosted insights (recommended)

- Local CLI/library and core scans are free and run offline.
- Paid hosted tier adds team workspaces, shared dashboards, historical snapshots, policy/reporting and managed AI explanations.
- CryptoSec audits are priced and sold separately as a professional service/product.
- License: open-source core (Apache-2.0 is the current repository license); hosted-only components may be proprietary.

**Pros:** matches local-first and privacy positioning; low friction; clear product boundary; hosted value is collaboration and history, not access to the analyser.
**Cons:** must resist putting core analysis behind a paywall; hosted infrastructure and support costs; requires a credible team/enterprise feature set.

### B. Paid desktop/team licences

- Engine is distributed as a paid binary or paid team seat; source may be available under a non-commercial licence.
- No hosted dependency.

**Pros:** simple revenue; privacy.
**Cons:** conflicts with the existing Apache-2.0 repository unless relicensed; difficult to enforce; slows adoption; no recurring collaboration value.

### C. Usage-based hosted API

- Charge per scan, repository, token or analysis minute.

**Pros:** aligns cost with usage.
**Cons:** local-first users can avoid it; unpredictable bills; requires metering and abuse controls; weak fit for a developer tool that runs on the client.

### D. Services and audits

- Give away the engine and sell expert analysis, integration and CryptoSec audit engagements.

**Pros:** fastest early revenue; validates demand.
**Cons:** does not scale; depends on specialists; not a product model by itself. It can coexist with A.

## Recommendation

Adopt **A plus selective D**:

- Keep the deterministic local engine free and offline.
- Sell hosted collaboration/history/insights and managed AI explanations as a team subscription.
- Sell CryptoSec audits and integrations as a separate professional offering.
- Keep the engine licence permissive; require an explicit ADR before adding any hosted-only feature that changes the engine's local behavior.
- Do not add telemetry or account requirements to local scans. Any egress is opt-in per call under the provider/egress policy (specification pack ADR-008).

## Open questions for ratification

1. Is the intended licence for the Rust engine Apache-2.0 (matching the current repository) or dual/open-core with a separate hosted licence?
2. What is the smallest paid hosted feature that a real user would pay for: shared snapshot history, team policy dashboards, or managed AI explanations?
3. Is CryptoSec sold as an audit service, a product subscription, or both? Its product boundary and licences must be settled separately.
4. What usage limits (repositories, snapshots, AI budget) define the free hosted tier, if any?
5. Which telemetry, if any, is acceptable for local mode? Default should be none.

## Consequences and triggers

- This memo does **not** authorize Phase 9 work. It only prevents licensing and product-boundary decisions from being made accidentally by implementation.
- Revisit at G0 for ratification, and again before any hosted billing, account system or AI budget is built.
- If no model is ratified, keep the engine free/local and defer hosted monetization; that is the lowest-risk default.

## Alternatives considered

- **Defer the decision indefinitely.** Acceptable for the engine but leaves licensing, hosted scope and AI cost policy ambiguous. The memo records the default instead of leaving it unstated.
- **Copy the v1 freemium blueprint.** Rejected: it assumes a hosted, AI-centric product that the target architecture deliberately moved away from.
