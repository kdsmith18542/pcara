#!/usr/bin/env python3
"""Regenerate sbom.cdx.json and THIRD_PARTY.md from cargo metadata."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TIMESTAMP = "2026-12-15T00:00:00Z"


def main() -> int:
    metadata = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--format-version", "1", "--locked"],
            cwd=ROOT,
            text=True,
        )
    )
    packages = sorted(
        metadata["packages"],
        key=lambda package: (package["name"].lower(), package["name"], package["version"]),
    )
    components = []
    rows = []
    for package in packages:
        name = package["name"]
        version = package["version"]
        license_expression = package.get("license") or "UNKNOWN"
        repository = (
            package.get("repository")
            or package.get("homepage")
            or f"https://crates.io/crates/{name}"
        )
        components.append(
            {
                "bom-ref": f"pkg:cargo/{name}@{version}",
                "licenses": [{"expression": license_expression}],
                "name": name,
                "purl": f"pkg:cargo/{name}@{version}",
                "type": "library",
                "version": version,
            }
        )
        rows.append(f"| {name} | {version} | {license_expression} | {repository} |")
    sbom = {
        "bomFormat": "CycloneDX",
        "components": components,
        "metadata": {
            "component": {
                "bom-ref": "pcara-workspace@0.1.0",
                "licenses": [{"expression": "Apache-2.0"}],
                "name": "pcara",
                "type": "application",
                "version": "0.1.0",
            },
            "timestamp": TIMESTAMP,
            "tools": {
                "components": [
                    {
                        "name": "pcara-workspace",
                        "type": "application",
                        "version": "0.1.0",
                    }
                ]
            },
        },
        "specVersion": "1.5",
        "version": 1,
    }
    (ROOT / "sbom.cdx.json").write_text(
        json.dumps(sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    header = f"""# Third-party dependency inventory

Generated from `Cargo.lock` / `cargo metadata` on 2026-12-15. The PCARA
workspace itself is licensed under Apache-2.0 (see `LICENSE`); the crates
below retain their own licenses. Review this inventory before redistribution
or public binary release; the machine-readable SBOM is `sbom.cdx.json`.

| Crate | Version | License | Source |
|---|---|---|---|
"""
    (ROOT / "THIRD_PARTY.md").write_text(
        header + "\n".join(rows) + "\n", encoding="utf-8"
    )
    print(f"wrote sbom.cdx.json and THIRD_PARTY.md with {len(components)} components")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
