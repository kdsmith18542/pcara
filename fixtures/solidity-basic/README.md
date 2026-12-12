# solidity-basic fixture

Positive fixture for the Solidity Tree-sitter adapter. It is never compiled or run.

- `src/Vault.sol` has a contract with inheritance, a modifier, events, a custom error, a struct, an enum, constructor, `receive`, `fallback` and an overloaded function.
- Relative imports must resolve to `src/interfaces/IVault.sol` and `src/libraries/SafeMath.sol`.
- The `@openzeppelin/` import is a remapping and must stay unresolved.
- `test/Broken.sol` is syntactically invalid and must produce `partial` status.
