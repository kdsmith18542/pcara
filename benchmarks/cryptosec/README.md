# CryptoSec benchmark corpus

`corpus.json` pins five real crypto projects and lists the published issues
that affect each pinned release, plus the quantum-vulnerable primitives each
uses. `scripts/cryptosec_benchmark.py` fetches the pinned commits at run time
and scores `pcara check` against this ground truth. No project source is kept
in this repository.

See [`docs/CRYPTOSEC-BENCHMARK.md`](../../docs/CRYPTOSEC-BENCHMARK.md) for the
corpus, how scoring works, how to reproduce it and the first results.
