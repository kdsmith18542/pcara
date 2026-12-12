# rust-basic fixture

Positive fixture for the Rust Tree-sitter adapter. It is never built or run.

- `Cargo.toml` is a two-crate workspace manifest (`vault`, `cli`); PCARA does not resolve workspaces yet.
- `vault/src/lib.rs` declares `mod` files that must resolve to `vault.rs`, `vault/audit.rs` and `checks/mod.rs`.
- The vault crate has structs, enums, traits, inherent and trait impls, consts, statics, `unsafe`, `macro_rules!` and nested `use` lists.
- `cli/src/broken.rs` is syntactically invalid and must produce `partial` status.
