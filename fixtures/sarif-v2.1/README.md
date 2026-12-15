# SARIF 2.1.0 import/round-trip fixtures

- `import.valid.sarif.json`: one run from `demo-scanner@2.3.4` with five
  results: validated, candidate, architecture/logical-location, namespaced
  status (`custom:triaged`), and one locationless result that must be skipped
  with a diagnostic.
- `roundtrip.findings.json`: two schema-valid normalized findings (one
  `validated`, one `candidate`) used to test export → SARIF 2.1.0 → import
  preservation of normalized fields and producer status.
- `unsafe-path.sarif.json`: a location URI containing `..` traversal that must
  be rejected.

Tests: `crates/pcara-analyzers/tests/sarif.rs`.
