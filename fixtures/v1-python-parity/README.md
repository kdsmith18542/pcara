# v1 Python analyzer parity fixture

Synthetic Python package used by `crates/pcara-analyzers/tests/parity.rs` to
compare the legacy `services/analyzers/python/python_analyzer.py` output with the
Rust port in `pcara-analyzers`.

- `app.py`: dangerous calls (`eval`, `open`), a high-complexity function (>10),
  and a simple function.
- `nested.py`: nested function complexity, `exec`, and an `async def` that the
  legacy `ast.FunctionDef`-only analyzer ignores.
- `pkg/{model,view,controller}.py`: imports and MVC-like filenames for
  architecture/dependency parity.
- `broken.py`: syntax error skipped by security/complexity/dependency passes.

The Rust parity test runs the legacy analyzer live (`python3`, stdlib only),
normalizes path roots and list ordering, and compares all five analysis-result
objects while also validating every normalized finding against
`finding.schema.json` and checking tool/version provenance.
