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
