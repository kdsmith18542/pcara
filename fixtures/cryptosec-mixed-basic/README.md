# cryptosec-mixed-basic fixture

A Foundry contract and the Rust relayer that feeds it, in one repository, for
`pcara cryptosec audit` on a project that mixes Solidity and Rust (ADR-0026).
The audit covers both: `ecosystem: evm` with the Solidity compiler settings,
plus the Rust toolchain, the `bridge-relayer` package and Rust coverage counts,
in a `cryptosec-audit` `1.2.0` manifest.

`pcara check` reports a raw `ecrecover` with no bound on `s` in
`src/Bridge.sol` (SOL-SIG-001), `RUST-UNVERIFIED-001` for
`Relayer::apply_unconfirmed`, which stores a deposit without verifying it, and
post-quantum inventory items for `ecrecover` and `k256`. The code is written to
be read, not built.
