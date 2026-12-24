# cryptosec-economic-basic fixture

Synthetic fixture for the Phase 7 economic/value-flow rules
(`SOL-ECON-001`, `SOL-ECON-002`, `SOL-ECON-003`). It is never compiled or run.

- `contracts/Treasury.sol` has one positive case per rule: an unbounded
  `setFee`/`setQuorum` setter, divide-before-multiply fee arithmetic, and
  `msg.value` inside a loop that transfers value.
- `contracts/SafeTreasury.sol` holds the near misses: a constructor assignment,
  `require` and `if ... revert` bounds, an internal setter, a literal reset,
  safe multiply-then-divide, `msg.value` outside a loop, and a loop with
  `msg.value` only in a check that moves no value.
- `test/Treasury.t.sol` repeats positive patterns on a Solidity test path that
  the rules must skip.
- `labels.json` records the expected findings for the fixture.
- `economic-inputs.json` is an example optional `cryptosec-economic-inputs` 1.0.0
  sidecar for attaching operator assumptions with `pcara cryptosec audit
  --economic-inputs`.

These are syntax-local candidates for review, not confirmed losses or financial
advice, and they do not fetch market, oracle or chain data.
