# malformed fixture

Negative fixture for parser and discovery robustness.

- `empty.py` is valid but empty.
- `binary.py` contains a NUL byte.
- `invalid_utf8.ts` is not valid UTF-8.
- `escape` is a symlink that must not be followed.
- `deep/` exercises path handling.
