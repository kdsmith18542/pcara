#!/usr/bin/env python3
"""Deterministic small/medium/large scan benchmark with regression thresholds.

Generates synthetic, valid Python/TypeScript, proto, header and OpenAPI files
under `target/bench-corpus/`, runs the release `pcara` binary on each tier, and
checks wall time and peak RSS budgets. The generated repositories are only data
for the passive scanner; no generated code is executed.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

# (python modules, typescript modules, proto files, json documents)
TIERS = {
    "small": (10, 10, 2, 4),
    "medium": (90, 90, 10, 20),
    "large": (450, 450, 50, 80),
}

# Deliberately generous CI budgets: about 3-5x the observed local runs while
# still catching accidental quadratic scans or runaway memory.
THRESHOLDS = {
    "small": {"max_seconds": 5.0, "max_rss_mb": 128.0},
    "medium": {"max_seconds": 15.0, "max_rss_mb": 256.0},
    "large": {"max_seconds": 45.0, "max_rss_mb": 512.0},
}


def python_module(index: int) -> str:
    previous = (index - 1) % 1000
    return (
        "from .mod_{prev} import helper_{prev}\n\n"
        "class Service_{i}:\n"
        "    def run_{i}(self, value: int) -> int:\n"
        "        total = helper_{prev}(value) + {i}\n"
        "        return total * 2\n\n"
        "def helper_{i}(value: int) -> int:\n"
        "    return value + {i}\n"
    ).format(i=index, prev=previous)


def typescript_module(index: int) -> str:
    previous = (index - 1) % 1000
    return (
        'import {{ helper_{prev} }} from "./mod_{prev}";\n\n'
        "export interface Model_{i} {{ id: number; name: string; }}\n\n"
        "export class Service_{i} {{\n"
        "  run(value: number): number {{\n"
        "    const total = helper_{prev}(value) + {i};\n"
        "    return total * 2;\n"
        "  }}\n"
        "}}\n\n"
        "export function helper_{i}(value: number): number {{\n"
        "  return value + {i};\n"
        "}}\n"
    ).format(i=index, prev=previous)


def proto_file(index: int) -> str:
    return (
        'syntax = "proto3";\n'
        f"package bench.v{index + 1};\n"
        f"service BenchService{index} {{\n"
        f"  rpc GetItem{index}(ItemRequest) returns (ItemReply);\n"
        "}\n"
        "message ItemRequest { string id = 1; }\n"
        "message ItemReply { string id = 1; }\n"
    )


def openapi_file(index: int) -> str:
    return json.dumps(
        {
            "openapi": "3.0.3",
            "info": {"title": f"Bench API {index}", "version": "1.0.0"},
            "paths": {
                f"/api/v1/bench/{index}/items": {
                    "get": {"operationId": f"listBenchItems{index}"},
                    "post": {"operationId": f"createBenchItem{index}"},
                }
            },
        },
        indent=2,
        sort_keys=True,
    ) + "\n"


def generate_corpus(root: Path, name: str, spec: tuple[int, int, int, int]) -> None:
    py_count, ts_count, proto_count, json_count = spec
    if root.exists():
        shutil.rmtree(root)
    (root / "python" / "pkg").mkdir(parents=True)
    (root / "typescript" / "src").mkdir(parents=True)
    (root / "contracts").mkdir(parents=True)
    (root / "python" / "pkg" / "__init__.py").write_text("")
    for index in range(py_count):
        (root / "python" / "pkg" / f"mod_{index}.py").write_text(
            python_module(index)
        )
    (root / "typescript" / "src" / "index.ts").write_text(
        'export * from "./mod_0";\n'
    )
    for index in range(ts_count):
        (root / "typescript" / "src" / f"mod_{index}.ts").write_text(
            typescript_module(index)
        )
    for index in range(proto_count):
        (root / "contracts" / f"service_{index}.proto").write_text(proto_file(index))
    for index in range(json_count):
        (root / "contracts" / f"openapi_{index}.json").write_text(
            openapi_file(index)
        )


WRAPPER = r"""
import json, resource, subprocess, sys
proc = subprocess.run(sys.argv[1:], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
usage = resource.getrusage(resource.RUSAGE_CHILDREN)
print(json.dumps({
    "returncode": proc.returncode,
    "maxrss_kb": usage.ru_maxrss,
    "stderr": proc.stderr[-2000:],
}))
"""


def run_tier(pcara: Path, corpus_root: Path, output_root: Path, name: str) -> dict:
    tier_dir = corpus_root / name
    generate_corpus(tier_dir, name, TIERS[name])
    out = output_root / name
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    command = [
        sys.executable,
        "-c",
        WRAPPER,
        str(pcara),
        "scan",
        str(tier_dir),
        "--output",
        str(out),
        "--force",
        "--no-cache",
        "--json",
    ]
    started = time.perf_counter()
    proc = subprocess.run(command, capture_output=True, text=True, check=False)
    elapsed = time.perf_counter() - started
    if proc.returncode != 0:
        raise RuntimeError(f"benchmark wrapper failed: {proc.stderr}")
    payload = json.loads(proc.stdout)
    if payload["returncode"] != 0:
        raise RuntimeError(
            f"pcara scan failed for {name}: {payload['returncode']} {payload['stderr']}"
        )
    snapshot = json.loads((out / "snapshot.json").read_text())
    rss_mb = payload["maxrss_kb"] / 1024.0
    thresholds = THRESHOLDS[name]
    return {
        "tier": name,
        "files": len(snapshot["files"]),
        "symbols": len(snapshot["symbols"]),
        "imports": len(snapshot["imports"]),
        "references": len(snapshot["references"]),
        "seconds": round(elapsed, 3),
        "max_rss_mb": round(rss_mb, 2),
        "max_seconds": thresholds["max_seconds"],
        "max_rss_mb_budget": thresholds["max_rss_mb"],
        "passed": elapsed <= thresholds["max_seconds"]
        and rss_mb <= thresholds["max_rss_mb"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcara", default="target/release/pcara", type=Path)
    parser.add_argument("--corpus-root", default="target/bench-corpus", type=Path)
    parser.add_argument("--output-root", default="target/bench-output", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if not args.pcara.exists():
        print(f"pcara binary not found: {args.pcara}", file=sys.stderr)
        return 2
    pcara = args.pcara.resolve()
    corpus_root = args.corpus_root.resolve()
    output_root = args.output_root.resolve()
    os.environ.setdefault("PYTHONHASHSEED", "0")
    results = [
        run_tier(pcara, corpus_root, output_root, name)
        for name in ("small", "medium", "large")
    ]
    if args.json:
        print(json.dumps(results, indent=2, sort_keys=True))
    else:
        for result in results:
            print(
                f"{result['tier']:6s} files={result['files']:4d} symbols={result['symbols']:6d} "
                f"seconds={result['seconds']:.3f}/{result['max_seconds']:.1f} "
                f"rss_mb={result['max_rss_mb']:.1f}/{result['max_rss_mb_budget']:.0f} "
                f"{'PASS' if result['passed'] else 'FAIL'}"
            )
    return 0 if all(result["passed"] for result in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
