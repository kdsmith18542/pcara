# cryptosec-evm-basic fixture

Synthetic EVM/Foundry-style fixture for the optional `pcara-cryptosec` static-audit
module. It is read passively or scanned; nothing in it is compiled or executed.

- `foundry.toml` declares Solidity `0.8.24` and EVM `cancun` statically.
- `src/Vault.sol` and `test/Vault.t.sol` exercise source/test scope classification
  and Tree-sitter symbol/range linking.
- `threat-model.json` is a synthetic project-specific threat model input fixture.
- `slither.json` and `slither.sarif` are recorded-format analyzer fixtures, not
  claims about a live audit of the contract.
- The module must emit static candidates only and must not describe the output
  as a completed professional audit.
