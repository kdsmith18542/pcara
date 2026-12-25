# polyforge-supply-basic fixture

Synthetic workspace for PolyForge license, CycloneDX SBOM, policy and
normalized analyzer commands. Manifests, lockfiles and analyzer output are
fake and no tool is executed.

Intentional policy findings:
- `gpl-dep` / `left-pad` use denied `GPL-3.0` licenses
- `unknown-dep` has no manifest/recorded license
- `apps/web` has a `postinstall` script while `allow_postinstall = false`
- `tools/cli` (Go) has no `go.sum` while `require_lockfiles = true`
- recorded high/medium vulnerabilities fail/warn under the configured thresholds
