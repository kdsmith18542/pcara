# ADR-0022 — Tier-C isolated worker execution remains gated

**Status:** Accepted — 2026-12-22 (owner acceptance of this gate; first recorded 2026-12-18). Tier-C worker execution stays disabled: implementing it still needs an owner-approved sandbox/host-execution policy meeting the criteria below  
**Related:** [ADR-0013](ADR-0013-cryptosec-module.md), [ADR-0010](ADR-0010-business-model.md), `docs/CONTRACTS-V1.md` §3, `docs/CRYPTOSEC-EVM.md`, `docs/CRYPTOSEC-EVM-WORKFLOW.md`, `docs/REMAINING-WORK-AUDIT.md`

## Context

The remaining-work audit still lists two items under CryptoSec product depth:

- executing Foundry/build/test/fuzz tools in an **isolated worker profile**;
- optional **sandboxed analyzer execution**.

These are intentionally not implemented in the local engine or CryptoSec module.
The passive workflow already covers the audit need without running untrusted
code: operators run pinned tools externally in a controlled environment and
import recorded output with `cryptosec audit --sarif/--slither-json`,
`cryptosec test-results`, and `cryptosec dependencies`; those sidecars can be
attached to an audit manifest and signed/verified report bundle (ADR-0020).
What is missing for automatic execution is not a small feature implementation
but an explicit security boundary and product decision:

1. **Guardrail.** `CONTRIBUTING.md` and ADR-0013 require that analysis paths
   never execute repository code, build scripts, configs or tests. Tier-C
   worker execution requires a separately reviewed sandbox/host-execution
   policy.
2. **No OS-level sandbox exists here.** `pcara-extension::ProcessAdapter`
   (Tier-B) gives bounded process hygiene only: cleared environment, temporary
   workdir, timeouts, cancellation and stdout/stderr limits. `CONTRACTS-V1`
   §3 explicitly states it does not provide filesystem/network/privilege
   isolation. Running `forge test`, Hardhat, compilers, fuzzers or external
   analyzers against an untrusted repository without an OS-level sandbox would
   execute untrusted code on the host.
3. **No sandbox runtime or toolchain is specified or bundled.** A real worker
   needs a chosen isolation backend (container/VM/OS sandbox), pinned
   toolchain images/digests, read-only repository mounts with bounded writable
   tmp, network denial, non-root/UID isolation, CPU/memory/PID/disk/time
   limits, output caps, and guaranteed cleanup. Docker is not required by the
   supported local engine and is not a universal target-host capability.
4. **No host-execution policy or owner sign-off.** ADR-0013 defers sandboxed
   tool/build/test execution to a separate design; ADR-0010 and
   `REMAINING-WORK-AUDIT.md` gate Phase 4/PolyForge and Phase 9 hosted work, and
   no security owner has approved executing repository code on hosts.
5. **No toolchain in scope.** Foundry/`forge` is not installed or pinned here;
   tests use recorded fixtures only.

## Decision

1. **Tier-C worker execution stays disabled and out of scope for this
   release.** No `pcara cryptosec` command executes repository code, build
   tools, compilers, tests, fuzzers or analyzers. The supported boundary is
   passive: external execution in an operator-controlled environment followed
   by recorded-output import and validated sidecars.
2. **Worker execution is a gated item, not an open coding task.** It may be
   implemented only after an owner-approved Tier-C sandbox/host-execution
   policy exists. Minimum acceptance criteria for any future worker:
   - a versioned **worker profile** contract separate from audit manifests:
     isolation backend with pinned runtime/image digest, read-only repository
     input plus bounded scratch space, network `none`, no host credentials or
     environment inheritance, explicit resource/time/output limits, an
     allow-list of toolchain commands and versions, and declared output
     collection paths;
   - enforced OS-level isolation (no host network egress, no host filesystem
     writes, non-root identity, process-tree/cgroup/job-object limits and
     kill-on-exit) with negative conformance tests for network egress,
     host-file read/write, fork/memory/disk exhaustion, symlink/path escape
     and stdout/stderr floods;
   - pinned toolchain artifacts with checksums, SBOM/license review and
     offline execution with no runtime package downloads;
   - an explicit opt-in command/profile path (for example a separate worker
     service or `pcara cryptosec worker ...` command) that is never invoked by
     `cryptosec audit`, never falls back to host execution, and clearly marks
     outputs as executed-worker evidence versus recorded external input;
   - a documented cross-platform support decision and CI-capable sandbox
     environment.
3. **Backlog wording is updated** so these items are marked blocked/gated with
   their prerequisites instead of "open"/actionable. Other gated items follow
   the same pattern:
   - hosted multi-user review (Phase 9, gated by ADR-0010/ADR-0015);
   - external key distribution / hosted PKI service (certificates, revocation
     dates, network distribution) — local trusted-key files and offline
     revocation lists (ADR-0016, ADR-0021) are complete;
   - monetization/licensing packaging (business decisions in ADR-0010).
4. **Safe workflow remains documented.** Run foundry/forge, compilers, fuzzers
   or analyzers outside PCARA/CryptoSec in a controlled environment, then
   import the recorded output. This keeps the critical property that scanning
   and auditing a repository never runs its code or configuration.

## Consequences

- Users are not given a false impression that sandboxed tool execution is
  available, and no untrusted code can be triggered through audit commands.
- Future worker work has explicit security, profile-contract and non-execution
  acceptance criteria instead of remaining an ambiguous backlog line.
- The only remaining development that can change this gate requires an owner
  decision on the isolation technology and host-execution policy; it cannot be
  completed safely by local code changes alone.
- Completed local alternatives stay available: recorded test-result
  normalization, static dependency metadata, SARIF/Slither import, audit
  sidecars, signed bundles, trusted-key sets, offline revocation lists and the
  loopback-only review server.

## Alternatives considered

- **Run tools directly in the current process or via `ProcessAdapter`.**
  Rejected: no OS isolation and violates the no-execution guardrail.
- **Call the Tier-B process adapter an isolated worker.** Rejected: it bounds
  process I/O and environment but does not prevent network/filesystem/privilege
  abuse.
- **Require Docker for a worker profile.** Rejected for the local engine: the
  supported Rust engine is Docker-free by design and target hosts may not run
  containers; isolation backend selection is part of the gated decision.
- **Leave the backlog wording as "open".** Rejected: it implies an actionable
  task while the real blocker is an unresolved security/product decision.
