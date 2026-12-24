# CryptoSec benchmark corpus

**Date:** 2026-12-22 (tags, commits and advisories re-checked that day)  
**Manifest:** [`benchmarks/cryptosec/corpus.json`](../benchmarks/cryptosec/corpus.json)  
**Reproducer:** [`scripts/cryptosec_benchmark.py`](../scripts/cryptosec_benchmark.py)  
**Offline tests:** [`scripts/test_cryptosec_benchmark.py`](../scripts/test_cryptosec_benchmark.py) (run in CI)

The benchmark measures whether CryptoSec finds real problems in real crypto
code, rather than in fixtures written to match its rules. Five public projects,
one for each kind of code CryptoSec is meant to cover, are pinned to a release
that later received published security fixes. The advisories that affect each
pinned release are the ground truth.

It complements [`BENCHMARK.md`](BENCHMARK.md) (synthetic performance corpus)
and [`G2-CORPUS.md`](G2-CORPUS.md) (real-repository bridge accuracy) and
follows the same rules as the G2 corpus: sources are fetched at run time and
never vendored, and repository code is never executed.

## 1. Corpus

| Project | Kind | Pinned release | Commit | License | Known issues | Inventory items |
|---|---|---|---|---|---:|---:|
| [Zebra](https://github.com/ZcashFoundation/zebra) | Zcash node | `v7.0.0` | `e8db87eb69254e0d4eedd058eadd48bdfa09065a` | MIT OR Apache-2.0 | 15 | 6 |
| [Lighthouse](https://github.com/sigp/lighthouse) | Ethereum consensus client | `v8.2.3` | `6db6ae9382b7d6f5bd1e0ca0d349bc0dc94adba2` | Apache-2.0 | 4 | 2 |
| [BDK wallet](https://github.com/bitcoindevkit/bdk_wallet) | Bitcoin wallet library | `wallet-3.2.0` | `1fc17f70b8b4e1107f02d6a8da90c0b072d9e6fb` | MIT OR Apache-2.0 | 1 | 1 |
| [OpenZeppelin Contracts](https://github.com/OpenZeppelin/openzeppelin-contracts) | Solidity contracts | `v4.7.2` | `64e48203cecad94f02de9891ecdeed4d629c6dae` | MIT | 6 | 1 |
| [Consensus specs](https://github.com/ethereum/consensus-specs) | Executable consensus spec (Python) | `v1.7.0` | `2c9db45badf116acf6b96fb256cdeb47c04a9b1a` | CC0-1.0 | 0 | 2 |

Notes on the choices:

- **Zebra:** the 10 advisories fixed in 7.1.0 (published 2026-11-17) give line
  references pinned to v7.0.0. Five more published 2026-12-10, fixed in 7.2.0,
  say they affect every release up to 7.1.0. Their file references are pinned
  to v7.1.0; the same files exist at v7.0.0. Advisories fixed in 7.0.0 or
  earlier are left out because they do not affect the pinned release.
- **Lighthouse:** four advisories fixed in 8.3.0 affect 8.2.3. They name no
  files, so the files come from their fix commits.
- **BDK wallet:** there is no published advisory. Release 3.2.1 fixed
  unconfirmed transactions being accepted without verifying the signatures of
  wallet-owned inputs (pull request 660), which the manifest records as the
  known issue. Post-quantum migration is tracked upstream in issue 668.
- **OpenZeppelin Contracts:** six advisories affect 4.7.2, led by ECDSA
  signature malleability (CVE-2022-35961, fixed in 4.7.3).
- **Consensus specs:** no published advisories. It is in the corpus for the
  post-quantum inventory: BLS signatures and KZG commitments over BLS12-381.
  The shortlist named `v1.7.0-beta.6`; the final `v1.7.0` has been released
  since, so the corpus pins the final release.

## 2. Ground truth and scoring

For each known issue the manifest records the advisory ID, severity, the
release that fixed it, a link to the source, a bug class and the source files
the advisory or its fix names. For each inventory item it records the
algorithm and a file and token at the pinned commit that show it is used.
Before scoring, the script checks that every listed file and token exists at
the pinned commit, so a mistyped path fails loudly instead of counting as a
miss.

`pcara check` is run on each checkout and three numbers are reported:

- **File hits:** a known issue counts when any finding, from any rule, is in
  one of its files. This is generous and mostly coincidence today: a panic
  finding in a 3,000-line state service is not the advisory's bug.
- **Class hits:** the measure to improve. A known issue counts only when a
  finding in one of its files comes from a rule written for that issue's bug
  class (`RULES_BY_CLASS` in the script). A rule is added to that table only
  when it is built to find the class.
- **Inventory hits:** an expected primitive counts when a post-quantum
  inventory finding (`PQC-INV-001`) names a matching algorithm.
- **Exposure:** an inventory item may also record the exposure tier
  (ADR-0029) that a reviewer expects for it, judged from what the project uses
  the primitive for. The item's reported tier is the most exposed tier on any
  matching inventory finding. Exact counts a match of the tier; group counts a
  match of high (consensus or validator, transaction or wallet, long-lived
  published), medium (P2P handshake) or low (session, unclassified, dev or
  build only).
- **Unmatched alarms:** findings from a rule in `RULES_BY_CLASS` that are not
  in a file of a known issue of a class the rule targets. Each is a false
  alarm or a bug nobody has published; a person has to tell which.

The CryptoSec EVM audit (`pcara cryptosec audit`) is not run here: it imports
recorded Slither or SARIF output, and the benchmark does not run analyzers.

## 3. Reproduce

```sh
cargo build --release --locked -p pcara-cli
python3 scripts/cryptosec_benchmark.py --pcara target/release/pcara
python3 scripts/cryptosec_benchmark.py --pcara target/release/pcara --json   # machine-readable
python3 scripts/cryptosec_benchmark.py --project bdk-wallet                  # one project
python3 scripts/cryptosec_benchmark.py --offline                             # manifest only, no network
```

The script fetches each pinned commit with `git fetch --depth 1` into
`target/cryptosec-bench/` (about 130 MB in total), checks out that exact
commit and refuses to continue if `HEAD` differs. It then runs `pcara check
--allow-partial --no-cache` and writes outputs to `target/cryptosec-bench-out/`.
It exits 0 whatever the recall, because it measures rather than gates.

## 4. First results (2026-12-22, main at `d7a898a`)

| Project | Files analysed | Findings | File hits | Class hits | Inventory |
|---|---:|---:|---:|---:|---:|
| Zebra | 749 of 1,462 (partial) | 279 | 10 / 15 | 0 / 15 | 4 / 6 |
| Lighthouse | 898 of 1,234 (partial) | 195 | 1 / 4 | 0 / 4 | 2 / 2 |
| BDK wallet | 45 of 68 | 22 | 1 / 1 | 0 / 1 | 0 / 1 |
| OpenZeppelin Contracts | 266 of 487 | 11 | 1 / 6 | 0 / 6 | 1 / 1 |
| Consensus specs | 544 of 751 | 0 | n/a | n/a | 0 / 2 |
| **Total** | | **507** | **13 / 26** | **0 / 26** | **8 / 12** |

What this says:

- **No current check finds any of the 26 published bugs.** The open rules look
  for local code patterns (unchecked arithmetic, panics, secrets, `unsafe`,
  nondeterminism). The advisories are about protocol logic: unbounded queues
  and memory, peer scoring, data that is trusted before it is verified, and
  signature and proof handling. The 13 file hits are panic, arithmetic and
  nondeterminism findings that happen to sit in the same large files.
- **The post-quantum inventory works on Rust dependencies and Solidity
  `ecrecover`, and misses three things:** primitives reached through a
  re-exporting crate (BDK's secp256k1 through `bitcoin`), Zcash's own
  signature and proof systems (RedJubjub, RedPallas, Halo2), and Python
  bindings the table does not list yet (`py_arkworks_bls12381`, `ckzg`).
- **Noise is high for a reviewer:** 507 findings across the corpus, against
  26 known bugs that none of them are.

Suggested next steps, in order of value per effort: add the missing Python
and Zcash entries to the post-quantum inventory; resolve re-exported crypto
crates (`bitcoin::secp256k1`); then add rule families for the classes that
dominate the corpus (unbounded collections fed by peers, and data used before
it is verified) and record them in `RULES_BY_CLASS`.

### Update 2026-12-22: inventory gaps closed

The post-quantum inventory now knows Zcash's RedJubjub and RedPallas
signatures (`reddsa`, `redjubjub`), Halo2 and Groth16 proofs (`halo2*`,
`bellman`, in a new `proof-system` family), secp256k1 reached through the
`bitcoin` crate, and the Python BLS and KZG bindings (`py_arkworks_bls12381`,
`milagro_bls_binding`, `blspy`, `ckzg`). An import of `bitcoin` counts only
when its path reaches keys or signatures (`secp256k1`, `key`, `bip32`, `psbt`,
`sighash` and similar), so `use bitcoin::Amount` is not reported.

| Project | Inventory before | Inventory after | Inventory findings before | after |
|---|---:|---:|---:|---:|
| Zebra | 4 / 6 | 6 / 6 | 16 | 50 |
| Lighthouse | 2 / 2 | 2 / 2 | 8 | 8 |
| BDK wallet | 0 / 1 | 1 / 1 | 0 | 25 |
| OpenZeppelin Contracts | 1 / 1 | 1 / 1 | 11 | 11 |
| Consensus specs | 0 / 2 | 2 / 2 | 0 | 2 |
| **Total** | **8 / 12** | **12 / 12** | **35** | **96** |

Each new inventory finding, listed by library and source line, is a Cargo
manifest line or an import of one of these libraries; none points at
unrelated code. Before the `bitcoin` import filter, BDK had 10
more findings for imports such as `Amount`, `Address` and `Network`; the
filter removed them. File hits and class hits for the 26 known issues are
unchanged, since inventory findings are not bug findings.

### Update 2026-12-22: first protocol-bug checks (Solidity)

Three Solidity rules in `pcara-rules`, each written for a bug class in the
corpus and listed in `RULES_BY_CLASS`:

- `SOL-SIG-001` (signature-verification): a signature accepted both as a
  64-byte compact signature and as 65 bytes, or `ecrecover` with no bound on
  `s` in a function that consumes no nonce (the second form at low severity).
- `SOL-CALLDATA-001` (access-control): Yul `calldataload(sub(calldatasize(),
  N))` with no check that the call carries N bytes, as in ERC-2771 sender
  extraction.
- `SOL-ARRAYS-001` (input-validation): a loop bounded by one array parameter
  that reads another at the same index, when nothing ties the two lengths: no
  comparison, no hash over both (which binds them to a stored proposal), no
  call to the parent implementation with both, and, for an internal
  function, the same at every call site in the file.

| Project | Class hits before | after | Unmatched alarms |
|---|---:|---:|---:|
| OpenZeppelin Contracts `v4.7.2` | 0 / 6 | 3 / 6 | 0 |
| Zebra, Lighthouse, BDK wallet, consensus specs | 0 / 20 | 0 / 20 | 0 |
| **Total** | **0 / 26** | **3 / 26** | **0** |

The three hits are the ECDSA malleability advisory (the `signature.length ==
64` branch), the ERC2771Context zero-sender advisory (the `calldataload` line)
and the GovernorCompatibilityBravo calldata-trimming advisory (the loop
bounded by `signatures.length`). Each check goes quiet on the release that
fixed its advisory: ECDSA in `v4.7.3`, GovernorCompatibilityBravo in `v4.8.3`
and ERC2771Context in `v4.9.3`.

Six Solidity code bases outside the corpus (OpenZeppelin Contracts `v5.1.0`,
Safe `v1.4.1`, Permit2, Uniswap v3-core, solmate and Compound, about 600
files) give 9 alarms, none of them a published bug:

- 7 low-severity `ecrecover` notes (Compound governors' vote-by-signature,
  Safe's signature check, Permit2's verifier). Malleability looks harmless
  in each, because a vote can be cast once or a nonce sits in the caller.
- Permit2's verifier accepts compact signatures, the same shape as the
  OpenZeppelin advisory; Permit2 uses nonces, so it looks safe.
- Safe's `HandlerContext` reads the sender with the same unchecked
  `calldataload(sub(calldatasize(), 20))` as the ERC2771Context advisory.
  Safe's fallback always appends the sender, so it looks safe in normal use,
  but it is the one alarm worth a second look.

Before the call-site and `super` checks, `SOL-ARRAYS-001` raised 12 more
alarms in OpenZeppelin `v4.7.2` alone (Governor execution hooks and ERC1155
supply hooks, whose lengths are checked when the proposal or batch is made).

What static checks can and cannot reach in the 26:

| Reach | Issues | Classes |
|---|---:|---|
| Caught now | 3 | Solidity signature encodings, calldata suffix, parallel arrays |
| Possible with more work, likely noisy | 11 | resource exhaustion (7) and denial of service (2) in node code, unbounded recursion (1), wallet signatures not verified before use (1, needs data flow) |
| Out of reach of pattern checks | 12 | data trusted before it is verified (6), consensus logic (1), error handling that bans honest peers (1), forged-child input validation (1), front-running (1), proxy selector clash (1), Merkle multiproof soundness (1) |

The last group needs knowledge of the protocol: which check authenticates
which data, what a proof must establish, or how peers are scored. That is
work for a reviewer with a specification, or for model-assisted review on
top of these findings, not for a syntax rule.

### Update 2026-12-22: limits on queues fed by peers (node code)

`RUST-UNBOUNDED-001` (resource-exhaustion and denial-of-service) flags a
struct field that is a waiting room (its name says queue, queued, pending,
awaiting, in-flight, requests, buffer, cache, orphan, retries and similar),
is a growable collection (`HashMap`, `BTreeMap`, `VecDeque`, `Vec`,
`FuturesUnordered` and others, also behind a lock), grows in a function that
takes a block, request, message, peer or similar input, and has no limit
anywhere in its file: no `len()` comparison, no `truncate` or `retain`, and no
companion counter such as `queued_bytes` checked against a maximum. Test
helpers and mocks are skipped. It reports at low severity and candidate
confidence, because limits set in another file, by a bounded channel or by the
protocol are invisible to it.

| Project | Class hits before | after | Unmatched alarms |
|---|---:|---:|---:|
| Zebra `v7.0.0` | 0 / 15 | 3 / 15 | 2 |
| Lighthouse `v8.2.3` | 0 / 4 | 2 / 4 | 6 |
| OpenZeppelin Contracts `v4.7.2` | 3 / 6 | 3 / 6 | 0 |
| BDK wallet, consensus specs | 0 / 1 | 0 / 1 | 0 |
| **Total** | **3 / 26** | **8 / 26** | **8** |

The class-hit measure is file-level, so each new hit was read by hand:

- **Right place:** Zebra's checkpoint queue (`checkpoint.rs` `queued`) and
  orphan queue (`service.rs` `finalized_state_queued_blocks`) for
  GHSA-8qxv-5f2c-452c, unbounded retention of unverifiable blocks; and
  Lighthouse's `active_inbound_requests` map for GHSA-8rp4-6f4x-5j4p, the
  memory leak when a peer disconnects. Lighthouse's map had a per-peer,
  per-protocol limit that the check does not recognise (it counts with a
  filter, not `len()`), so the finding is right about the map but not about
  why.
- **Same map, related bug:** GHSA-rvxr-393q-q925 (memory exhaustion serving
  data column requests) was fixed in the same commit and file; the finding
  points at the request map, not at the response path.
- **Coincidence:** GHSA-vw2c-5w35-x5q6 (sync aborts on one known hash) and
  GHSA-hj54-2mfv-4xg8 (balance-query amplification) count only because their
  advisories name the same large files.

So the check points at the bug for 2 issues, perhaps 3, not 5. Both clear
hits go quiet on the fixes: Zebra `v7.1.0` caps the checkpoint queue by bytes,
and Lighthouse commit `b7a6e64` replaces the map with an inbound limiter.

Outside the benchmark, on four Rust node code bases (reth, rust-lightning
`v0.1.1`, fuel-core and grin), it raises 31 alarms (reth 18, rust-lightning 7,
fuel-core 5, grin 1), none of them a published bug. Most look bounded by
means the check cannot see (one request per peer, channel capacity, protocol
limits). Each is a short question for a reviewer rather than a bug report.

### Update 2026-12-22: first data-flow check (signed data stored before verification)

`RUST-UNVERIFIED-001` uses a small data-flow pass over one Cargo package
(ADR-0024): a public function that takes signed data (a transaction, block,
header, attestation, proof and similar) and stores it on its own state before
any verification call, in the function or in the crate functions it calls up
to three deep. It is mapped to data-authenticity and signature-verification.

| Project | Class hits before | after | Unmatched alarms before | after |
|---|---:|---:|---:|---:|
| BDK wallet `wallet-3.2.0` | 0 / 1 | 1 / 1 | 0 | 1 |
| Zebra `v7.0.0` | 3 / 15 | 3 / 15 | 2 | 4 |
| Lighthouse `v8.2.3` | 2 / 4 | 2 / 4 | 6 | 11 |
| OpenZeppelin Contracts, consensus specs | 3 / 6 | 3 / 6 | 0 | 0 |
| **Total** | **8 / 26** | **9 / 26** | **8** | **16** |

- **The BDK hit is the bug itself:** `apply_unconfirmed_txs` passes the
  caller's transactions straight to `batch_insert_relevant_unconfirmed`. The
  fix (bdk_wallet PR 660, commit `76bcc71`) adds a helper that runs the script
  interpreter over the wallet's own inputs, and the check is quiet there and
  in `tx_builder.rs`, because that helper reaches a verify call.
- **The 6 Zebra and Lighthouse data-authenticity issues stay out of reach.**
  Their data is verified somewhere, just not for the property the advisory is
  about (a coinbase height, a block body against its header, blob data in one
  builder path), or the storing happens in another crate. Zebra's queued
  blocks also arrive in types named as verified (`SemanticallyVerifiedBlock`),
  so the check is quiet there.
- **Alarms:** 9 in the benchmark besides the BDK hit: BDK's external-signer
  list and foreign-UTXO builder (the second sits in a file the fix changed),
  Zebra's mempool dependency graph and RPC queue, and Lighthouse's slasher
  queues, fork-choice `on_block`, a builder method and historic data-column
  import, all fed data verified in their callers or in other crates.

On four Rust node code bases outside the benchmark it raises 19 alarms (reth
8, grin 6, fuel-core 4, rust-lightning 1), none a published bug. Most are
storage or execution layers that receive data verified upstream. A function
whose callers in the same crate all pass the data to a verification call
first is not reported, but that removes only 2 alarms (from 21): most callers sit in
other crates of the workspace, which the pass does not read yet.

### Update 2026-12-22: callers across the workspace

`RUST-UNVERIFIED-001` now counts callers in every crate of the same Cargo
workspace, not only in the storing function's crate, and a value bound from a
verification call's result (`let checked = verify_block(raw)?;`) counts as
verified when it is passed on. Verification inside the storing function is
still judged with its own crate's functions.

| | Before | After |
|---|---:|---:|
| Benchmark class hits | 9 / 26 | 9 / 26 |
| `RUST-UNVERIFIED-001` alarms in the benchmark | 9 | 8 |
| Unmatched alarms in the benchmark (all rules) | 16 | 15 |
| Alarms on reth, grin, fuel-core, rust-lightning | 19 | 16 |

It cuts 4 alarms of 28: Lighthouse's `weak_subjectivity_state`, reth's
`append_block` and `insert_bal`, and one fuel-core input-spending path. The
BDK hit stays. Most of the rest are reached through many call sites, and one
site that the pass cannot show was verified (data renamed through a method,
a field of a verified struct, a trait call) keeps the finding. Following
values through method results and struct fields is the next step that would
cut more, and it needs type information the name-based pass does not have.

### Update 2026-12-22: CryptoSec audits for the Rust projects (ADR-0025)

`pcara cryptosec audit` now accepts Rust projects, so the `pcara check`
findings on the three Rust checkouts can be imported into a full audit. Run
with `--sarif` on each project's `findings.sarif` (release build):

| Project | Audit | Toolchain | Packages | Rust files | Status | Check findings | Imported |
|---|---|---|---:|---:|---|---:|---:|
| Zebra | `1.1.0` rust | 1.91.0 | 13 | 745 | partial (1 file parsed in part) | 321 | 321 |
| Lighthouse | `1.1.0` rust | not pinned | 86 | 895 | partial (3 files parsed in part) | 206 | 206 |
| BDK wallet | `1.1.0` rust | 1.96.0 | 1 | 45 | imported | 50 | 50 |
| OpenZeppelin | `1.0.0` evm | n/a | n/a | n/a | imported | 14 | 14 |

Every finding arrives. "Partial" means the PCARA snapshot parsed a few files
only in part, which the audit reports rather than hides. The consensus specs
(Python) are still rejected with "no Solidity or Rust source files found".
Detection is unchanged at 9 of 26 class hits.

### Update 2026-12-22: projects that mix Solidity and Rust (ADR-0026)

None of the corpus projects mixes the two languages, so the check ran on four
public repositories that do, pinned by tag and commit, with `pcara check`
then `pcara cryptosec audit --sarif` (release build):

| Project | Pin | Before | After | Rust files added | Packages | Toolchain | Findings |
|---|---|---|---|---:|---:|---|---:|
| risc0-ethereum | `v3.2.0` `bc57ee1b` | `1.0.0` evm, 33 Solidity | `1.2.0` evm + Rust | 34 | 11 | 1.97.1 | 20 / 20 |
| sp1-contracts | `v6.1.1` `d3629729` | `1.0.0` evm, 90 Solidity | `1.2.0` evm + Rust | 1 | 1 | not pinned | 0 / 0 |
| op-succinct | `v5.0.0` `bc3de311` | `1.0.0` evm, 24 Solidity | `1.2.0` evm + Rust | 120 | 18 | nightly-2026-05-15 | 50 / 50 |
| hyperlane-monorepo | `agents-v4.0.0` `229da1a1` | `1.0.0` evm, 355 Solidity | `1.2.0` evm + Rust | 988 | 59 | not pinned at the root | 1,082 / 1,082 |

Findings on Rust files already came through the SARIF import before this
change (all of risc0-ethereum's 20 are Rust); what was missing was the Rust
part of the scope, coverage, configuration and report. The findings counts are
the same before and after. Hyperlane's status is partial both before and after,
from snapshot diagnostics outside the audited files.

On four of the owner's own repositories, none of which mixes the languages,
`audit.json` and `report.md` are byte-for-byte identical before and after:
Resurgence-Protocol (`c795309`, Solidity), CanvasContracts (`9d1207c`), BaaLS
(`97cffcf`) and chrononode (`af3c704`) (Rust). Benchmark detection is unchanged
at 9 of 26 class hits.

### Update 2026-12-23: post-quantum exposure ranking (ADR-0029)

Every `PQC-INV-001` finding now carries an exposure tier, the evidence for it
and `exposure_method: heuristic`. Ten inventory items record the tier a
reviewer expects; the ranking gets 5 exactly and 7 in the right group (debug
build, pinned corpus):

| Project | Item | Expected | Reported |
|---|---|---|---|
| zebra | ECDSA on secp256k1 (transparent inputs) | transaction or wallet | transaction or wallet |
| zebra | RedJubjub and RedPallas | transaction or wallet | transaction or wallet |
| zebra | BLS12-381 (Sapling Groth16) | transaction or wallet | consensus or validator (group match) |
| zebra | Halo2 over Pallas and Vesta | transaction or wallet | consensus or validator (group match) |
| zebra | Ed25519 (JoinSplit signatures) | transaction or wallet | unclassified |
| lighthouse | BLS on BLS12-381 | consensus or validator | consensus or validator |
| lighthouse | secp256k1 (node identity in ENRs) | long-lived published | dev or build only |
| bdk-wallet | secp256k1 through `bitcoin` | transaction or wallet | transaction or wallet |
| openzeppelin-contracts | ECDSA (`ecrecover`) | transaction or wallet | transaction or wallet |
| consensus-specs | BLS on BLS12-381 | consensus or validator | dev or build only |

The misses have plain causes. Zebra's Ed25519 is re-exported from
`zebra-chain/src/primitives.rs` and used under another name, which the name
index does not follow. Lighthouse's node key reaches `k256` through libp2p
and discv5 rather than its own code, and its direct `k256` line is a
dev-dependency. The consensus-specs pyspec lives under `tests/`, which the
dev-path rule reads as test code. Of 96 inventory findings across the five
projects, 55 now have a tier above unclassified, 29 are dev or build only and 12 are unclassified; before tuning (word lists for
shielded and transparent spends, Solidity signatures read as account
signatures, test functions and common method names not followed as callers),
the same run left 24 unclassified and put Zcash test vectors under consensus.
Class hits (9 of 26), findings (593) and inventory hits (12) are unchanged.

### Update 2026-12-24: Phase 7 economic/value-flow rules

Three syntax-local economic rules were added after the five-project corpus
run: `SOL-ECON-001` (unbounded numeric fee/rate/threshold/quorum setter),
`SOL-ECON-002` (divide-before-multiply value arithmetic) and `SOL-ECON-003`
(`msg.value` in a loop in a function that transfers or credits value). They
were not run against the five-project corpus for this note, so the corpus
tables above are unchanged. Their synthetic positive/near-miss fixture and
expected labels live in `fixtures/cryptosec-economic-basic/`; they are
syntax-local candidates for human review, not financial advice or confirmed
losses.

## 5. Limits

- Ground truth is file-level. Line ranges in the advisories are not scored,
  so even a class hit would show the right place, not the right bug.
- The issue lists are the published advisories, not every bug in the pinned
  releases. A finding outside them may be real; the benchmark cannot tell.
- Twelve of the 26 issues take their files from a fix commit, a fix pull
  request or references pinned to the next release, rather than from advisory
  text pinned to the same release (see `location_source` in the manifest).
- Five projects is a small corpus. It is meant to show where CryptoSec falls
  short before more rules are built, not to give a headline accuracy figure.
