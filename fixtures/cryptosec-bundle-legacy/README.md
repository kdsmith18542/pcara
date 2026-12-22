# CryptoSec bundle schema 1.0.0 compatibility fixtures

These bundles were written by `pcara cryptosec bundle` at commit `236e3fd`
(bundle schema `1.0.0`, Ed25519 signatures only), from an audit of
`fixtures/cryptosec-evm-basic` with its recorded Slither output. They prove that
verifiers which write schema `1.1.0` (hybrid Ed25519 + ML-DSA-65 signing,
ADR-0023) still verify bundles written before it.

| File | Contents |
| --- | --- |
| `signed-ed25519-1.0.0.tar.gz` | Bundle signed with a throwaway Ed25519 test key |
| `unsigned-1.0.0.tar.gz` | The same bundle, unsigned |
| `signer-ed25519.pub` | Public half of the throwaway test key (its private half was not kept) |

Do not regenerate these with a newer `pcara`: their value is that an older
release wrote them.
