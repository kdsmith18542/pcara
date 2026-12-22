#!/usr/bin/env python3
"""Offline tests for the CryptoSec benchmark manifest and scoring.

Needs no network and no pcara binary: it checks the committed manifest and the
scoring logic on synthetic findings.
"""

from __future__ import annotations

import copy
import importlib.util
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "cryptosec_benchmark.py"
spec = importlib.util.spec_from_file_location("cryptosec_benchmark", SCRIPT)
bench = importlib.util.module_from_spec(spec)
assert spec.loader is not None
sys.modules["cryptosec_benchmark"] = bench
spec.loader.exec_module(bench)


def finding(rule: str, file: str, algorithm: str | None = None) -> dict:
    evidence = {"facts": {"algorithm": algorithm}} if algorithm else {"facts": {}}
    return {
        "rule_id": rule,
        "locations": [{"file_path": file}],
        "evidence": [evidence],
    }


class ManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = bench.load_manifest()

    def test_committed_manifest_is_valid(self) -> None:
        self.assertEqual(bench.manifest_errors(self.manifest), [])

    def test_corpus_covers_each_code_type(self) -> None:
        kinds = {project["kind"] for project in self.manifest["projects"]}
        self.assertEqual(kinds, {"node", "consensus-client", "wallet", "contracts", "consensus-spec"})

    def test_every_project_is_pinned_by_tag_and_full_commit(self) -> None:
        for project in self.manifest["projects"]:
            self.assertRegex(project["commit"], r"^[0-9a-f]{40}$", project["name"])
            self.assertTrue(project["tag"], project["name"])

    def test_rejects_short_commit_unsafe_path_and_unknown_class(self) -> None:
        broken = copy.deepcopy(self.manifest)
        project = broken["projects"][0]
        project["commit"] = "e8db87e"
        project["known_issues"][0]["files"] = ["../outside.rs"]
        project["known_issues"][1]["class"] = "made-up"
        project["known_issues"][2]["severity"] = "urgent"
        errors = "\n".join(bench.manifest_errors(broken))
        self.assertIn("40-character", errors)
        self.assertIn("unsafe path", errors)
        self.assertIn("class must be one of", errors)
        self.assertIn("severity must be one of", errors)

    def test_rejects_duplicates_and_missing_inventory(self) -> None:
        broken = copy.deepcopy(self.manifest)
        broken["projects"].append(copy.deepcopy(broken["projects"][0]))
        broken["projects"][1]["crypto_inventory"] = []
        errors = "\n".join(bench.manifest_errors(broken))
        self.assertIn("duplicate project name", errors)
        self.assertIn("crypto_inventory must not be empty", errors)


class ScoringTests(unittest.TestCase):
    project = {
        "name": "demo",
        "tag": "v1",
        "commit": "0" * 40,
        "known_issues": [
            {"id": "A", "severity": "high", "class": "resource-exhaustion", "files": ["src/a.rs"]},
            {"id": "B", "severity": "low", "class": "signature-verification", "files": ["src/b.rs"]},
        ],
        "crypto_inventory": [
            {"algorithm": "Ed25519", "match": ["ed25519"]},
            {"algorithm": "BLS", "match": ["bls12-381"]},
        ],
    }

    def test_file_hits_count_any_rule_and_class_hits_need_a_targeted_rule(self) -> None:
        findings = [
            finding("RUST-PANIC-001", "src/a.rs"),
            finding("PQC-INV-001", "Cargo.toml", "Ed25519"),
        ]
        result = bench.score(self.project, findings)
        self.assertEqual(result["issues_found_in_file"], 1)
        self.assertEqual(result["issues_found_by_class_rule"], 0)
        self.assertEqual(result["issue_recall"], 0.5)
        self.assertEqual(result["inventory_found"], 1)
        self.assertEqual(result["inventory_algorithms_reported"], ["Ed25519"])
        self.assertEqual(result["findings_by_rule"], {"PQC-INV-001": 1, "RUST-PANIC-001": 1})

        original = bench.RULES_BY_CLASS["resource-exhaustion"]
        try:
            bench.RULES_BY_CLASS["resource-exhaustion"] = ("RUST-PANIC-001",)
            targeted = bench.score(self.project, findings)
        finally:
            bench.RULES_BY_CLASS["resource-exhaustion"] = original
        self.assertEqual(targeted["issues_found_by_class_rule"], 1)

    def test_targeted_findings_outside_their_class_files_are_unmatched_alarms(self) -> None:
        original = bench.RULES_BY_CLASS["resource-exhaustion"]
        try:
            bench.RULES_BY_CLASS["resource-exhaustion"] = ("RUST-PANIC-001",)
            result = bench.score(
                self.project,
                [
                    finding("RUST-PANIC-001", self.project["known_issues"][0]["files"][0]),
                    finding("RUST-PANIC-001", "src/elsewhere.rs"),
                    finding("PQC-INV-001", "src/elsewhere.rs", "Ed25519"),
                ],
            )
        finally:
            bench.RULES_BY_CLASS["resource-exhaustion"] = original
        self.assertEqual(result["unmatched_alarms"], 1)
        self.assertEqual(result["unmatched"], [{"rule_id": "RUST-PANIC-001", "files": ["src/elsewhere.rs"]}])

    def test_inventory_matches_case_insensitively_on_pqc_findings_only(self) -> None:
        findings = [
            finding("PQC-INV-001", "Cargo.toml", "BLS signatures on BLS12-381"),
            finding("RUST-PANIC-001", "src/x.rs", "Ed25519"),
        ]
        result = bench.score(self.project, findings)
        found = {item["algorithm"]: item["found"] for item in result["inventory"]}
        self.assertEqual(found, {"Ed25519": False, "BLS": True})

    def test_project_without_published_issues_has_no_recall(self) -> None:
        project = dict(self.project, known_issues=[])
        result = bench.score(project, [])
        self.assertIsNone(result["issue_recall"])
        self.assertIsNone(result["class_recall"])


if __name__ == "__main__":
    unittest.main()
