#!/usr/bin/env python3
"""Generate a deterministic CycloneDX SBOM for the legacy v1 Python lockfiles."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCKFILES = [
    "services/api-gateway/requirements.lock",
    "services/analyzers/python/requirements.lock",
    "services/analyzers/javascript/requirements.lock",
    "services/analyzers/csharp/requirements.lock",
    "services/analyzers/go/requirements.lock",
    "services/analyzers/java/requirements.lock",
    "services/polyglot-analyzer/requirements.lock",
]
IMAGES = [
    ("postgres", "15.8-alpine"),
    ("redis", "7.4-alpine"),
    ("chromadb/chroma", "0.5.23"),
    ("python", "3.11.9-slim"),
    ("node", "18.20-alpine"),
    ("mcr.microsoft.com/dotnet/sdk", "8.0.401"),
]
PACKAGE_RE = re.compile(r"^([A-Za-z0-9_.-]+)==([^\s\\]+)")
HASH_RE = re.compile(r"--hash=sha256:([0-9a-f]{64})")


def parse_lock(path: Path) -> dict[tuple[str, str], set[str]]:
    packages: dict[tuple[str, str], set[str]] = {}
    current: tuple[str, str] | None = None
    for line in path.read_text(encoding="utf-8").splitlines():
        match = PACKAGE_RE.match(line)
        if match:
            name = match.group(1).lower().replace("_", "-")
            current = (name, match.group(2))
            packages.setdefault(current, set())
        hash_match = HASH_RE.search(line)
        if hash_match and current is not None:
            packages[current].add(hash_match.group(1))
    return packages


def main() -> int:
    merged: dict[tuple[str, str], set[str]] = {}
    for relative in LOCKFILES:
        for key, hashes in parse_lock(ROOT / relative).items():
            merged.setdefault(key, set()).update(hashes)
    components = []
    for (name, version), hashes in sorted(merged.items()):
        components.append(
            {
                "bom-ref": f"pkg:pypi/{name}@{version}",
                "hashes": [{"alg": "SHA-256", "content": value} for value in sorted(hashes)],
                "name": name,
                "purl": f"pkg:pypi/{name}@{version}",
                "type": "library",
                "version": version,
            }
        )
    for image, tag in IMAGES:
        components.append(
            {
                "bom-ref": f"pkg:docker/{image}@{tag}",
                "name": image,
                "purl": f"pkg:docker/{image}@{tag}",
                "type": "container",
                "version": tag,
            }
        )
    document = {
        "bomFormat": "CycloneDX",
        "components": components,
        "metadata": {
            "component": {
                "bom-ref": "pcara-v1-legacy",
                "name": "pcara-v1-legacy",
                "type": "application",
                "version": "1.0.0",
            },
            "timestamp": "2026-12-15T00:00:00Z",
            "tools": {
                "components": [
                    {
                        "name": "scripts/generate_v1_sbom.py",
                        "type": "application",
                        "version": "1.0.0",
                    }
                ]
            },
        },
        "specVersion": "1.5",
        "version": 1,
    }
    output = ROOT / "services" / "v1-sbom.cdx.json"
    output.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {output} with {len(components)} components")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
