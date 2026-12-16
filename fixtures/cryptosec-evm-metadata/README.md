# cryptosec-evm-metadata fixture

Synthetic EVM fixture for static dependency metadata collection and recorded
test-result normalization. `foundry.toml`, `foundry.lock`, `remappings.txt`,
`package.json` and `package-lock.json` are parsed as data only; `forge-test.json`
is a synthetic recorded `forge test --json` document and is never produced by
executing tests here. Nothing in this directory is executed by PCARA/CryptoSec.
