# ffi-c-basic fixture

Positive/negative Phase 2 C-ABI FFI fixture.

- `native/math.h` exports `pcara_add` and an unmatched `pcara_unused`.
- `python/bindings.py` consumes `pcara_add` through `ctypes.CDLL`.
- `rust/consumer.rs` declares `extern "C" { fn pcara_add... }`.
