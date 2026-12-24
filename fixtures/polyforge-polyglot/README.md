# polyforge-polyglot fixture

Synthetic polyglot workspace for the passive `pcara polyforge` first vertical
slice. It contains Rust (`crates/core`, `crates/api`), Node (`apps/web`), Python
(`services/worker`) and Go (`tools/cli`) manifests plus root `Forge.toml`
workspace/tasks settings. Nothing is built, installed or executed.

Expected graph edges (workspace-local only):
- `crates/api` -> `crates/core` (runtime, Cargo path dependency)
- `apps/web` -> `crates/core` (runtime, matching workspace package name)
- `services/worker` -> `crates/core` (runtime, Python requirement name match) and `services/worker` -> `crates/core` (manual dependency in `Forge.toml`)
