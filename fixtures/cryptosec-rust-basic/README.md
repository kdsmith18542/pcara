# cryptosec-rust-basic fixture

A one-crate Rust wallet for `pcara cryptosec audit` on a Rust project. It has
no Solidity, so the audit classifies it as `ecosystem: rust` and writes a
`cryptosec-audit` `1.1.0` manifest. `pcara check` reports a post-quantum
inventory item for `k256` and `RUST-UNVERIFIED-001` for
`Wallet::apply_unconfirmed`, which stores a transaction without verifying it.
`rust-toolchain.toml` pins the toolchain the manifest records. The code is
written to be read, not built.
