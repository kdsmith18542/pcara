# ADR-0031 — CryptoSec Phase 6 laboratory policy and sandbox decisions

**Status:** Accepted — 2026-12-24 (delegated owner approval: "approve the decisions for me in a way that's best for the project including sandbox", 2026-12-24)  
**Related:** [ADR-0013](ADR-0013-cryptosec-module.md), [ADR-0020](ADR-0020-cryptosec-audit-sidecars.md), [ADR-0022](ADR-0022-cryptosec-tier-c-worker-gate.md), [ADR-0027](ADR-0027-cryptosec-sandboxed-worker-policy.md), [ADR-0028](ADR-0028-cryptosec-ai-review-layer.md)

## Context

Phase 6 asks whether fuzzing, symbolic execution, private-chain/fork
simulation or exploit reproduction should become opt-in laboratory evidence.
The project already has one approved execution boundary: the opt-in Linux
`pcara cryptosec worker` under ADR-0027, built on gVisor `runsc` with pinned
images, no network, read-only inputs, resource limits, a hard wall-clock kill,
bounded output collection and negative conformance tests in CI. The delegated
owner decision is to approve the Phase 6 policy and sandbox choices now,
without opening a second execution path or weakening any existing control.

## Decision

### 1. Sandbox boundary

- **Only the existing ADR-0027 worker may run repository or laboratory code.**
  `scan`, `check`, `audit`, `ai-review`, triage, report, bundle, gate,
  compare, MCP default tools and dashboard commands never invoke it and stay
  passive/offline.
- **Backend:** gVisor `runsc` only, Linux x86_64, `systrap` by default or
  `kvm` where available. No Docker/`runc`/host fallback, no Firecracker local
  backend, and no second sandbox implementation. Any unavailable control
  fails closed and runs nothing on the host.
- **Pinned inputs:** the `runsc` version (and digest when pinned), toolchain
  rootfs archive SHA-256, SBOM file and license-review record are mandatory
  per profile. Images are provisioned out of band; the worker never downloads
  anything.
- **Runtime controls:** `network: none`, no DNS; root filesystem and
  repository/dependency inputs read-only; one bounded tmpfs scratch; workload
  uid/gid 65534 with no capabilities and `no_new_privileges`; cgroup CPU,
  memory and PID limits; worker-enforced hard wall-clock kill; bounded
  stdout/stderr with truncation recorded; output collection only from declared
  paths, without following symlinks or `..`; complete sandbox/scratch cleanup
  on every exit path. Rootless runs require cgroup v2 delegation and otherwise
  refuse to run.
- **Evidence:** every run writes `worker-result.json` (`executed-worker`) with
  profile digest, runtime, image digest, command, limits and output digests;
  it attaches to an audit only as a sidecar and never changes `audit_id`,
  findings, gates or comparisons, and never promotes a finding by itself.

### 2. Approved laboratory scope

- **Approved now:** (a) the existing pinned Forge/Cargo test evidence path;
  (b) opt-in fuzzing/invariant runs through a dedicated, pinned worker profile
  once its image has an SBOM, license review and conformance run — for example
  libFuzzer targets or Forge invariant/fuzz tests, with a short default smoke
  duration (60 seconds) and the per-command cap in section 4; (c) recorded
  external analyzer/lab output imported passively as before.
- **Not approved in the local sandbox:** symbolic execution engines are not
  added to the initial profiles without a later measured need and additional
  conformance review; private-chain/fork RPC simulation and exploit
  reproduction are rejected for the sandbox because they require chain state,
  network/RPC or attack execution and cannot be made reproducible offline.
  Recorded results from an operator-controlled external environment remain
  importable only as passive recorded evidence, never validated findings.
- **CI:** no fork RPC, hosted service, network dependency or new paid runner.
  The existing `worker-sandbox` job remains the only CI execution of the
  worker and must continue to pass all gVisor escape/limit conformance tests.

### 3. Approved corpus

- Synthetic fixtures in this repository under `fixtures/` (including
  `cryptosec-*`, `solidity-basic`, `rust-crypto`).
- The existing pinned ADR-0027 benchmark projects when already present
  locally at their pinned commits/lockfiles (BDK wallet 3.2.0,
  OpenZeppelin Contracts v4.7.2, Zebra, Lighthouse and consensus-specs);
  no new network fetch is part of a worker run or CI job.
- One immutable synthetic corpus per new fuzzing profile may be added with a
  checksum and license review; corpus changes are reviewed like code.

### 4. Approved cost and resource budget

Any Phase 6 worker profile must stay at or below these ceilings unless a new
owner decision raises them:

| Control | Ceiling |
|---|---:|
| CPUs | 4 |
| Memory | 4,096 MB |
| PIDs | 512 |
| Scratch tmpfs | 4,096 MB |
| stdout / stderr | 4 MiB each |
| Wall-clock per command | 900 seconds (15 minutes) |
| Default fuzzing smoke run | 60 seconds |

No new hosted, cloud or paid execution spend is approved. Local lab runs are
opt-in and manual; CI cost stays within the existing `worker-sandbox` job.

### 5. Conformance and acceptance

Before any new Phase 6 profile or fuzzing image may run in CI or be listed as
supported, it must pass the ADR-0027 negative conformance tests (network/DNS
denial, host-file invisibility, read-only repository/image, fork/memory/scratch
exhaustion, symlink and `..` output escapes, output floods, signal-ignoring
timeout kill and cleanup) plus image digest reproducibility and SBOM/license
checks. The implementation may reuse `pcara cryptosec worker run` and its
existing profile/result schemas; no new execution path or schema change is
required for this decision.

## Consequences

- Phase 6 is no longer owner-gated: sandbox, scope, corpus and budget
  decisions are approved. Implementation of a specific pinned fuzzing profile
  still requires its image SBOM, license review and conformance evidence.
- Unsafe fork/exploit/networked laboratory work remains deliberately excluded;
  recorded external evidence stays passive and non-validating.
- Existing deterministic commands, worker results and audit contracts remain
  unchanged.
