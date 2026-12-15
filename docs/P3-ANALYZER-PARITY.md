# P3-03 — Ported v1 Python analyzer and parity evidence

**Date:** 2026-12-15  
**Status:** Implemented and verified  
**Scope:** Port one legacy analyzer into the Rust engine with normalized findings and provenance  
**Legacy source:** `services/analyzers/python/python_analyzer.py`  
**Rust port:** `crates/pcara-analyzers/src/lib.rs` (`python_v1` module)  
**CLI:** `pcara analyze-v1 <path> [--analysis-types ...] [--json]`

## 1. What was ported

The passive legacy v1 `PythonAnalyzer` is ported onto Tree-sitter for all five
of its analysis types while preserving its legacy-shaped output for parity:

| Analysis type | Ported behavior | Normalized output |
|---|---|---|
| `syntax_analysis` | valid/total counts, per-file classes/functions/imports/lines-of-code stats, syntax-error file/line | diagnostics (`v1.python.syntax_error`, `v1.python.invalid_utf8`) |
| `dependency_analysis` | module map, per-file import dependency sets, total dependencies | `graph_edges` with `imports` kind, producer/tool/version and evidence facts |
| `complexity_analysis` | per-file total = 1 + sum(function complexity), per-function cyclomatic complexity (`if`/`elif`/`while`/`for`/`try`/`with`/boolean operators, including nested functions), threshold `> 10` | findings `PCARA.V1.PY.HIGH_COMPLEXITY` |
| `security_analysis` | calls to simple-name dangerous functions (`eval`, `exec`, `compile`, `__import__`, `input`, `raw_input`, `open`) with legacy line/issue/severity | findings `PCARA.V1.PY.DANGEROUS_CALL.<name>` |
| `architecture_analysis` | package structure and MVC filename heuristic (`model` + `view` + `controller`) | legacy-shaped output |

Legacy quirks deliberately preserved for parity:

- `async def` functions are ignored where the legacy `ast.FunctionDef` walk
  ignored `AsyncFunctionDef`.
- Nested function control-flow nodes count toward the enclosing function's
  complexity, matching `ast.walk(func_node)`.
- Files with syntax errors are skipped by dependency/complexity/security passes
  while still appearing in `module_map` and syntax errors.
- Attribute calls (`obj.eval(...)`) are not flagged, matching the legacy
  `ast.Name`-only check.
- Legacy output collections are deterministic in the Rust port (sorted files
  and findings); parity tests normalize list ordering before comparison.

Every normalized finding is validated against `finding.schema.json` and carries:

- `producer`: `{product: "pcara", version: 0.1.0, engine_version: 0.1.0}`;
- `snapshot_id`: from a real `pcara scan` of the analyzed repository when run
  through the CLI;
- `status: "candidate"`, distinct `severity`/`confidence`;
- repository-relative source location with 1-based range;
- evidence record naming `tool: "v1-python-analyzer"`,
  `tool_version: "1.0.0"`, `kind: "external-tool"`, and legacy facts
  (`legacy_analysis_type`, function/line/severity/complexity);
- namespaced `extensions.pcara` provenance (legacy analyzer, analysis type,
  legacy issue/function fields).

Dependency edges carry `producer`, `tool`, `tool_version` and an evidence
object with extractor/version/facts.

## 2. Parity fixture and live comparison

`fixtures/v1-python-parity/` contains a synthetic Python package covering
dangerous calls, high and low complexity, nested functions, an ignored
`async def`, broken syntax, imports, package/MVC names and a non-Python file
filter test.

`crates/pcara-analyzers/tests/parity.rs`:

1. runs the **original** `PythonAnalyzer` live with `python3` (stdlib only) on
   the fixture for all five analysis types;
2. runs the Rust port via `analyze_python_directory`;
3. normalizes absolute path roots, legacy BFS function ordering and syntax
   error message text, then asserts the legacy-shaped Rust output equals the
   legacy analyzer output;
4. validates all findings against `finding.schema.json` and checks tool/
   version/snapshot provenance;
5. checks 4 security issues, 1 high-complexity finding (`complicated`, 12),
   12 dependency edges with provenance, and the broken-file diagnostic.

Observed fixture result: 6 Python files analyzed (5 parsed), 4 dangerous-call
findings, 1 high-complexity finding, 12 import edges, 1 syntax diagnostic.
Legacy and Rust analysis-result JSON matched exactly after normalization.

Run:

```sh
flock -w 7200 /tmp/opencode/compile.lock cargo test --locked -p pcara-analyzers
flock -w 7200 /tmp/opencode/compile.lock cargo run --locked -p pcara-cli -- \
  analyze-v1 fixtures/v1-python-parity --json
```

## 3. Limitations / non-claims

- This is a port of the legacy passive regex/AST analyzer, not a full Python
  type checker or compiler adapter; findings remain `candidate` and require
  validation.
- Syntax error text is normalized to a Tree-sitter diagnostic; legacy
  `SyntaxError` message strings are not byte-identical (file/line/valid counts
  and all other analysis results are parity-checked).
- Legacy BFS ordering of function lists is normalized in parity comparisons;
  the Rust port emits source-order lists deterministically.
- P3-04 SARIF importer, P3-05 AI provider/egress layer and P3-06 UI
  parity/contract migration are complete; see `docs/P3-SARIF.md`,
  `docs/P3-AI.md` and `docs/P3-UI-PARITY-MATRIX.md`.
