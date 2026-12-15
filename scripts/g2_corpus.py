#!/usr/bin/env python3
"""Reproduce the PCARA gate G2 real-repository bridge corpus.

The open-source repositories below are pinned to audited commits. The
expected bridge sets are manually reviewed ground truth from those commits
(FastAPI backend route decorators <-> generated openapi-ts SDK calls, protobuf
RPC declarations <-> frontend gRPC gateway calls and non-Python server
implementations, and a real C header <-> ctypesgen Python wrapper). The script
clones the pinned commits if needed, runs the local `pcara` binary, and reports
precision/recall for confirmed bridges without executing repository code.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

CORPORA = [
    {
        "name": "fastapi-template",
        "url": "https://github.com/fastapi/full-stack-fastapi-template.git",
        "commit": "a79cf1cd4c4b3884b24a9361844726736ae423fb",
        "kind": "http",
        "expected_candidates": 22,
        "expected": [
            ("POST", "/api/v1/login/access-token"),
            ("POST", "/api/v1/login/test-token"),
            ("POST", "/api/v1/password-recovery/{email}"),
            ("POST", "/api/v1/reset-password/"),
            ("POST", "/api/v1/password-recovery-html-content/{email}"),
            ("GET", "/api/v1/users/"),
            ("POST", "/api/v1/users/"),
            ("DELETE", "/api/v1/users/me"),
            ("GET", "/api/v1/users/me"),
            ("PATCH", "/api/v1/users/me"),
            ("PATCH", "/api/v1/users/me/password"),
            ("POST", "/api/v1/users/signup"),
            ("DELETE", "/api/v1/users/{user_id}"),
            ("GET", "/api/v1/users/{user_id}"),
            ("PATCH", "/api/v1/users/{user_id}"),
            ("POST", "/api/v1/utils/test-email/"),
            ("GET", "/api/v1/utils/health-check/"),
            ("GET", "/api/v1/items/"),
            ("POST", "/api/v1/items/"),
            ("DELETE", "/api/v1/items/{id}"),
            ("GET", "/api/v1/items/{id}"),
            ("PUT", "/api/v1/items/{id}"),
            ("POST", "/api/v1/private/users/"),
        ],
    },
    {
        "name": "otel-demo",
        "url": "https://github.com/open-telemetry/opentelemetry-demo.git",
        "commit": "59dae1269a8d2665b94159d25332ca7a67d00a3e",
        "kind": "grpc",
        "expected_candidates": 0,
        "expected": [
            ("oteldemo", "CartService", "AddItem"),
            ("oteldemo", "CartService", "GetCart"),
            ("oteldemo", "CartService", "EmptyCart"),
            ("oteldemo", "RecommendationService", "ListRecommendations"),
            ("oteldemo", "ProductCatalogService", "ListProducts"),
            ("oteldemo", "ProductCatalogService", "GetProduct"),
            ("oteldemo", "CurrencyService", "GetSupportedCurrencies"),
            ("oteldemo", "CurrencyService", "Convert"),
            ("oteldemo", "CheckoutService", "PlaceOrder"),
            ("oteldemo", "AdService", "GetAds"),
            ("oteldemo", "PaymentService", "Charge"),
            ("oteldemo", "ProductCatalogService", "SearchProducts"),
        ],
    },
    {
        "name": "ctypesgen-demo",
        "url": "https://github.com/ctypesgen/ctypesgen.git",
        "commit": "a90952dd6056a47455e788d97968744b46af5684",
        "kind": "ffi",
        "expected_candidates": 0,
        "expected": [
            ("trivial_add",),
        ],
    },
]


def normalize_path(path: str) -> str:
    path = re.sub(r"\{[^}]+\}", "{param}", path.strip())
    if len(path) > 1 and path.endswith("/"):
        path = path[:-1]
    return path


def ensure_checkout(corpus_dir: Path, spec: dict) -> Path:
    checkout = corpus_dir / spec["name"]
    if not checkout.exists():
        checkout.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["git", "clone", "--no-checkout", spec["url"], str(checkout)],
            check=True,
        )
    if not (checkout / ".git").exists():
        raise RuntimeError(f"{checkout} is not a git checkout")
    head = subprocess.run(
        ["git", "-C", str(checkout), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if head != spec["commit"]:
        subprocess.run(
            ["git", "-C", str(checkout), "fetch", "--depth", "1", "origin", spec["commit"]],
            check=True,
        )
    subprocess.run(
        ["git", "-C", str(checkout), "checkout", "--quiet", "--detach", spec["commit"]],
        check=True,
    )
    head = subprocess.run(
        ["git", "-C", str(checkout), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if head != spec["commit"]:
        raise RuntimeError(f"{spec['name']} HEAD {head} != pinned {spec['commit']}")
    return checkout


def expected_key(kind: str, edge: tuple[str, ...]) -> tuple[str, ...]:
    if kind == "http":
        return (edge[0].upper(), normalize_path(edge[1]))
    if kind == "ffi":
        return (edge[0].lower(),)
    return tuple(part.lower() for part in edge)


def bridge_key(kind: str, bridge: dict) -> tuple[str, ...]:
    if kind == "http":
        return (bridge["source"]["method"].upper(), normalize_path(bridge["source"]["target"]))
    if kind == "ffi":
        return (bridge["source"]["target"].lower(),)
    facts = bridge["evidence"][0]["facts"]
    return (
        facts["grpc_package"].lower(),
        facts["grpc_service"].lower(),
        facts["grpc_method"].lower(),
    )


def evaluate(pcara: Path, corpus_dir: Path, output_dir: Path, spec: dict) -> dict:
    checkout = ensure_checkout(corpus_dir, spec)
    out = output_dir / spec["name"]
    if out.exists():
        for path in sorted(out.rglob("*"), reverse=True):
            if path.is_file():
                path.unlink()
            elif path.is_dir():
                path.rmdir()
    out.mkdir(parents=True, exist_ok=True)
    scan = subprocess.run(
        [
            str(pcara),
            "scan",
            str(checkout),
            "--output",
            str(out),
            "--allow-partial",
            "--force",
            "--json",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if scan.returncode != 0:
        raise RuntimeError(
            f"pcara scan failed for {spec['name']} (exit {scan.returncode}): {scan.stderr}"
        )
    validate = subprocess.run(
        [str(pcara), "validate", str(out)],
        check=False,
        capture_output=True,
        text=True,
    )
    if validate.returncode != 0:
        raise RuntimeError(f"pcara validate failed: {validate.stdout}{validate.stderr}")
    snapshot = json.loads((out / "snapshot.json").read_text())
    bridges = [b for b in snapshot.get("bridges", []) if b["kind"] == spec["kind"]]
    confirmed = [b for b in bridges if b["state"] == "confirmed"]
    candidates = [b for b in bridges if b["state"] == "candidate"]
    expected = {expected_key(spec["kind"], edge) for edge in spec["expected"]}
    actual = {bridge_key(spec["kind"], bridge) for bridge in confirmed}
    true_positive = len(expected & actual)
    precision = true_positive / len(actual) if actual else 0.0
    recall = true_positive / len(expected) if expected else 0.0
    missing = sorted(expected - actual)
    extra = sorted(actual - expected)
    candidate_ok = len(candidates) == spec["expected_candidates"]
    if spec["kind"] == "http":
        server_paths = {normalize_path(edge[1]) for edge in expected}
        candidate_ok = candidate_ok and all(
            normalize_path(c["source"]["target"]) in server_paths
            and (c["source"]["method"], normalize_path(c["source"]["target"]))
            != (c["target"]["method"], normalize_path(c["target"]["target"]))
            for c in candidates
        )
    return {
        "name": spec["name"],
        "url": spec["url"],
        "commit": spec["commit"],
        "kind": spec["kind"],
        "snapshot_id": snapshot["snapshot_id"],
        "files": len(snapshot["files"]),
        "symbols": len(snapshot["symbols"]),
        "confirmed": len(confirmed),
        "candidates": len(candidates),
        "expected_confirmed": len(expected),
        "true_positive": true_positive,
        "missing": [list(item) for item in missing],
        "extra": [list(item) for item in extra],
        "precision": precision,
        "recall": recall,
        "candidate_checks_passed": candidate_ok,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcara", default="target/release/pcara", type=Path)
    parser.add_argument("--corpus-dir", default="target/g2-corpus", type=Path)
    parser.add_argument("--output-dir", default="target/g2-output", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if not args.pcara.exists():
        print(f"pcara binary not found: {args.pcara}", file=sys.stderr)
        return 2
    results = [
        evaluate(args.pcara.resolve(), args.corpus_dir.resolve(), args.output_dir.resolve(), spec)
        for spec in CORPORA
    ]
    if args.json:
        print(json.dumps(results, indent=2, sort_keys=True))
    else:
        for result in results:
            print(
                f"{result['name']} @ {result['commit']}: "
                f"confirmed={result['confirmed']} expected={result['expected_confirmed']} "
                f"precision={result['precision']:.3f} recall={result['recall']:.3f} "
                f"candidates={result['candidates']} "
                f"candidate_checks={'ok' if result['candidate_checks_passed'] else 'FAIL'}"
            )
            if result["missing"] or result["extra"]:
                print("  missing:", result["missing"])
                print("  extra:", result["extra"])
    ok = all(
        result["precision"] == 1.0
        and result["recall"] == 1.0
        and result["candidate_checks_passed"]
        for result in results
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
