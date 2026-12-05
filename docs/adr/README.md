# Architecture decision records (implementation)

These ADRs record Phase 0 implementation decisions for the PCARA repository. They complement, and do not replace, the product-level decisions in the specification pack at `../../../docs/` (notably ADR-001…ADR-010 in `../../../docs/01-MASTER-SPECIFICATION.md`).

| ADR | Title | Status |
|---|---|---|
| [ADR-0001](ADR-0001-workspace-layout.md) | Workspace layout and non-destructive migration | Proposed — pending G0 |
| [ADR-0002](ADR-0002-cli-contract.md) | CLI contract | Proposed — pending G0 |
| [ADR-0003](ADR-0003-tree-sitter-strategy.md) | Tree-sitter strategy and capability tiers | Proposed — pending G0 |
| [ADR-0004](ADR-0004-v1-api-retention.md) | v1 API and frontend retention | Proposed — pending G0 |
| [ADR-0005](ADR-0005-local-storage.md) | Local workspace storage (recommends ratifying pack ADR-009) | Proposed — pending G0 |
| [ADR-0006](ADR-0006-output-schemas.md) | Output schemas and versioning | Proposed — pending G0 |
| [ADR-0010](ADR-0010-business-model.md) | Business model decision memo | Proposed — not ratified |

Status vocabulary: **Proposed** (under review), **Accepted** (binding for implementation), **Superseded** (replaced by a later ADR), **Rejected**.

> **Implementation note (2026-12-04):** Phase 1 was built under provisional
> adoption of ADR-0001…ADR-0006 while G0 ratification is outstanding. This does
> not change their status; the product owner still ratifies or rejects them
> before the G1 gate. Evidence is in [`../PHASE-1-STATUS.md`](../PHASE-1-STATUS.md).

Implementation ADRs are accepted only for the scope they state. A decision that changes a product boundary or a specification-pack ADR requires an update to the pack as well.
