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
    (
        "postgres",
        "15.8-alpine",
        "sha256:8b963ea3038c3b32182ee7f592ccde21242fa7c5fd9d1b72aa333c27f1bfc809",
    ),
    (
        "redis",
        "7.4-alpine",
        "sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe",
    ),
    (
        "chromadb/chroma",
        "0.5.23",
        "sha256:18e67eecc172abbcd9413d751bde64983b3d167fe497c98f979083eb24c0c942",
    ),
    (
        "python",
        "3.11.9-slim",
        "sha256:8fb099199b9f2d70342674bd9dbccd3ed03a258f26bbd1d556822c6dfc60c317",
    ),
    (
        "node",
        "18.20-alpine",
        "sha256:8d6421d663b4c28fd3ebc498332f249011d118945588d0a35cb9bc4b8ca09d9e",
    ),
    (
        "mcr.microsoft.com/dotnet/sdk",
        "8.0.401",
        "sha256:c9966505b18c198b7b5000b07ec3c7102bc257de580be270ce39ec278d549ef8",
    ),
    (
        "golang",
        "1.21-alpine",
        "sha256:2414035b086e3c42b99654c8b26e6f5b1b1598080d65fd03c7f499552ff4dc94",
    ),
    (
        "eclipse-temurin",
        "17-jdk-jammy",
        "sha256:8fa8154a51eb54bcc7d2579576ed1003beeb81e1efd6b9b2e2bee92d3e42ece3",
    ),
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
    for image, tag, digest in IMAGES:
        components.append(
            {
                "bom-ref": f"pkg:docker/{image}@{tag}",
                "name": image,
                "properties": [
                    {"name": "pcara:image_digest", "value": digest},
                    {"name": "pcara:image_tag", "value": tag},
                ],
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
