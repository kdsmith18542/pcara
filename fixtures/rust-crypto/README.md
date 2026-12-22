# rust-crypto fixture

A small Cargo workspace for `pcara check`. Each rule has at least one hit and
one near miss:

- `node/src/consensus/state.rs`: hash-map iteration, wall-clock time and a
  float in consensus code (RUST-NONDET-001), unchecked balance arithmetic
  (RUST-ARITH-001); the BTreeMap and checked_sub lines are near misses.
- `node/src/net/handler.rs`: unwrap and indexing on peer bytes
  (RUST-PANIC-001); `limit.min(...)` is a near miss.
- `wallet/src/keys.rs`: a seed type that derives Debug (RUST-SECRET-001) and an
  `unsafe` block (RUST-UNSAFE-001); `PublicKey` deriving Debug is a near miss.
- `node/tests/`: test code, never reported.
- Cargo manifests, `client/sign.ts`, `scripts/keys.py` and
  `contracts/Permit.sol`: quantum-vulnerable crypto (PQC-INV-001).
- `contracts/Permit.sol`: a raw `ecrecover` with no bound on `s`
  (SOL-SIG-001, low); `recover` through the ECDSA library is a near miss.

The code is written to be read, not built: crate versions are illustrative.
