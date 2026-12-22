# ADR-0027 — Sandbox and host-execution policy for the CryptoSec worker

**Status:** Accepted — 2026-12-22 (owner approval: "write the sandbox policy and aprrove it and continue working", 2026-12-22)  
**Satisfies:** [ADR-0022](ADR-0022-cryptosec-tier-c-worker-gate.md) (Tier-C worker execution stays gated until an owner-approved sandbox/host-execution policy exists)  
**Related:** [ADR-0013](ADR-0013-cryptosec-module.md), [ADR-0020](ADR-0020-cryptosec-audit-sidecars.md), `docs/CONTRACTS-V1.md` §3

## Context

ADR-0022 keeps every `pcara cryptosec` command from running repository code
and lists what must exist before a worker may build, test, fuzz or analyze a
repository: a versioned worker profile, enforced OS-level isolation with
negative conformance tests, pinned offline toolchains, an explicit opt-in
command that never falls back to the host, and a cross-platform and CI
decision. This ADR is that policy. It approves a design; the worker itself is
built in later changes that must meet it.

### Measured cost (2026-12-22)

Measured on a 4 vCPU / 16 GB Linux cloud VM without `/dev/kvm`, so gVisor ran
in its `systrap` mode. Each pair is the same OCI image and command under the
default `runc` runtime and under gVisor `runsc` (release-20261222.0), with
network `none` and the repository mounted read-only.

| Workload | runc | runsc |
|---|---:|---:|
| BDK `wallet-3.2.0` `cargo build --all-targets` (two runs) | 69–72 s | 151–170 s |
| Same build, scratch on tmpfs | 67 s | 143 s |
| BDK `cargo test` (413 tests pass in both) | 5.6 s | 9.9 s |
| OpenZeppelin v4.7.2 `solc 0.8.9` compile (304 artifacts) | 4.7 s | 8.5 s |
| OpenZeppelin `npm ci --offline` (452 MB `node_modules`) | 9.8 s | 17.1 s |
| Zebra `cargo check -p zebra-chain` | 26 s | 48 s |
| libFuzzer, 60 s, PCARA `parse_python` target | 6,460 exec/s | 6,038 exec/s |
| Sandbox start and stop (busybox `true`) | ~0.3 s | ~0.3 s |

Builds that spawn many processes and touch many files run about 2.1–2.4×
slower; compiles, tests and installs about 1.7–1.8×; CPU-bound fuzzing about
7% slower. gVisor's binaries take 183 MB. Toolchain images are the larger
cost: 2.2 GB for a Rust image, 24 MB for a static `solc` image. A Foundry
image could not be fetched in that environment and is unmeasured.

Escape checks under `runsc` (workload as `nobody`, `no-new-privileges`):
network egress and DNS failed; writes to the read-only repository were
refused; a host file outside the mounts was not visible; `mount` and `dmesg`
were denied; the kernel reported `4.19.0-gvisor`; a 128-process limit stopped
a fork loop. A memory hog under a 512 MB cap was killed in about 20 s in three
runs but, in one earlier run, sat at the cap for over ten minutes without
being killed. The memory cap held throughout; the run just did not end.
Hence the hard wall-clock kill below.

`runsc` also ran an OCI bundle directly, without Docker. Rootless `runsc`
could not create cgroups on that cgroup v1 host, so it could not enforce
memory or process limits there.

## Decision

### 1. Scope and separation

- A new opt-in command family, `pcara cryptosec worker ...`, is the only path
  that may execute repository code, build scripts, compilers, tests, fuzzers
  or analyzers. `cryptosec audit` and every other existing command keep the
  no-execution guarantee and never call the worker.
- There is no fallback: if the sandbox cannot be started with every control
  below enforced, the worker fails closed and runs nothing on the host.
- Worker results are written as **executed-worker evidence**: a result
  manifest that names the profile digest, runtime version, image digest,
  commands, exit codes, limits hit and output digests. It is attached to an
  audit only as a sidecar marked `executed-worker`, never mixed with recorded
  external input (ADR-0020), and never promotes a finding by itself.

### 2. Isolation backend

- **gVisor `runsc`**, invoked directly with an OCI runtime bundle the worker
  writes. Docker, containerd and Podman are not required; the PCARA engine
  stays container-free.
- The gVisor platform is `systrap` by default, or `kvm` where `/dev/kvm` is
  usable. The worker records which one ran.
- The `runsc` version is pinned in the profile and checked before each run;
  the worker refuses any other version or a binary whose SHA-256 does not
  match a pinned value when one is given.
- **Firecracker microVMs** are the planned backend for a hosted service. They
  need a profile backend value and conformance run of their own and are out
  of scope here.

### 3. Worker profile contract

A versioned JSON profile (`cryptosec-worker-profile` schema, `1.0.0`),
separate from audit manifests, published and drift-checked like other
schemas. It declares, and the worker enforces:

- `backend`: `gvisor-runsc`, runtime version and optional binary digest;
- `image`: a toolchain root filesystem archive by SHA-256, with its SBOM file
  by SHA-256 and a license-review record (reviewer and date). The worker
  refuses an image with no SBOM or review record;
- `toolchain`: the tool names and versions in the image (for example
  `forge 1.x`, `solc 0.8.24`, `rustc 1.96.0`, `cargo-fuzz 0.12`);
- `commands`: an allow-list of argv templates (for example `cargo test
  --offline --locked`, `forge test --json --offline`), each with its own time
  limit. Nothing outside the list runs, and no shell string is evaluated;
- `inputs`: the repository, mounted read-only at a fixed path, and optional
  pre-fetched dependency archives by SHA-256, also read-only;
- `scratch`: one bounded tmpfs for build output and caches;
- `outputs`: declared collection paths inside scratch, each with a size cap;
- `limits`: CPU, memory, process count, scratch size, stdout/stderr bytes and
  wall-clock time, all required and with documented maximums;
- `network`: only the value `none` is accepted in `1.0.0`;
- `env`: an explicit allow-list of variables and values; nothing is
  inherited from the host.

### 4. Enforced controls

- Network namespace with no interfaces but loopback (`runsc --network=none`).
- Root filesystem from the pinned image, read-only, with a memory-backed
  overlay; repository and dependency inputs read-only; only the tmpfs scratch
  is writable, and it is discarded after outputs are collected.
- Workload runs as an unprivileged UID/GID (65534 by default) with
  `no_new_privileges`, no capabilities and the default seccomp policy.
- Resource limits applied through cgroups on the sandbox: CPU quota, memory
  limit, PID limit. If cgroup limits cannot be applied (for example rootless
  on a host without cgroup v2 delegation), the worker refuses to run; it never
  passes `--ignore-cgroups`. Rootless `runsc` is used where cgroup v2
  delegation exists; otherwise the operator runs the worker as root.
- Hard wall-clock limit enforced by the worker outside the sandbox: on
  timeout it kills the whole sandbox (`runsc kill` then `runsc delete
  --force`) and records `timeout`, regardless of what the workload does.
- stdout and stderr are read through bounded buffers and truncated at the
  profile cap, with the truncation recorded.
- Collected outputs are copied out with size caps, without following
  symlinks, and only from the declared paths; anything else is dropped.
- The sandbox and scratch are deleted on every exit path, including the
  worker being interrupted.

### 5. Toolchains

- Toolchain images are root filesystem archives pinned by SHA-256 and
  provisioned out of band (built or mirrored by the operator). The worker
  never downloads anything; offline flags are part of the allowed commands.
- Each image needs an SBOM and a license review before it may be named in a
  profile. Reviewed images and their digests are listed in the repository.

### 6. Conformance tests (must pass before the worker ships)

Negative tests, each expected to fail safely, run in CI under the real
backend: network egress (TCP and DNS), host file read outside the mounts,
write to the repository and to the image, fork/PID exhaustion, memory
exhaustion, scratch disk exhaustion, symlink and `..` escape when outputs are
collected, a symlink in the repository pointing outside it, and stdout/stderr
floods. A wall-clock test checks that a workload ignoring signals is still
killed and cleaned up. Positive tests check that an allowed command produces
the expected executed-worker manifest.

### 7. Platforms and CI

- **Linux x86_64 only** in this version (gVisor is Linux-only). On macOS,
  Windows and other architectures `pcara cryptosec worker` reports that it is
  unsupported and exits without running anything; the recorded-output import
  path stays the supported workflow there.
- CI gets a Linux job that installs a pinned `runsc` and runs the conformance
  suite; the worker is not released until that job passes. If CI cannot run
  gVisor, work stops and the gap is reported rather than the tests being
  skipped.

## Consequences

- Repository code can now be executed, but only through an opt-in command,
  inside gVisor, offline, read-only, with limits and a hard kill, and with
  results labeled as executed evidence.
- Users pay roughly 2× on builds and under 10% on fuzzing compared with an
  unsandboxed container, plus disk for toolchain images.
- Hosts without cgroup v2 delegation need root to run the worker; the worker
  never weakens limits to run rootless.
- macOS and Windows users keep the import workflow.
- ADR-0022's gate is met by this policy for design purposes; each worker
  change must still show the controls and tests above.

## Alternatives considered

- **Plain Docker/`runc`.** Rejected: shares the host kernel, so one kernel
  bug in a build script's reach is a host compromise.
- **Firecracker now.** Deferred: stronger isolation, but it needs KVM, a
  guest kernel and image tooling; better suited to the hosted service.
- **Rootless only.** Rejected as a hard requirement: on cgroup v1 hosts it
  cannot enforce memory and process limits, and a worker without limits fails
  the policy.
- **Allow network for dependency downloads.** Rejected: dependencies are
  fetched out of band and mounted read-only, by digest.
