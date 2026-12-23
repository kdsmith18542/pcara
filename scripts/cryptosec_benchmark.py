#!/usr/bin/env python3
"""Run the CryptoSec benchmark corpus.

`benchmarks/cryptosec/corpus.json` pins five public crypto projects (a Zcash
node, an Ethereum consensus client, a Bitcoin wallet library, a Solidity
contract library and the Ethereum consensus specification) to releases that
have published security fixes after them. For each project it lists:

* the advisories that affect the pinned release, with the source files they
  name (file-level ground truth), and
* the quantum-vulnerable public-key primitives the project uses (inventory
  ground truth for the post-quantum inventory rule).

This script fetches each pinned commit (shallow, by commit hash) into
`target/cryptosec-bench/`, checks that the ground-truth files and evidence
exist at that commit, runs `pcara check` on the checkout, and scores:

* **file hits**: a known issue counts when at least one finding of any rule is
  located in one of its files. This is deliberately generous and mostly
  coincidence today: a panic or arithmetic finding in a large file is not
  the advisory's bug.
* **class hits**: the stricter measure. A known issue counts only when a
  finding in one of its files comes from a rule that targets the issue's bug
  class (`RULES_BY_CLASS`).
* **unmatched alarms**: findings from those targeted rules that do not land in
  a file of a known issue of a class the rule targets. They are false alarms
  or bugs nobody has published, and need a person to tell which.
* **inventory recall**: an expected primitive counts as found when a
  post-quantum inventory finding names a matching algorithm.

It never executes repository code: it runs only `git` to fetch and check out
the pinned commits, then the local `pcara` binary, which reads source.
`--offline` checks the manifest without network access or a `pcara` binary.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "benchmarks" / "cryptosec" / "corpus.json"
PQC_RULE = "PQC-INV-001"
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SEVERITIES = {"critical", "high", "moderate", "low", "unrated"}
PROJECT_FIELDS = {
    "name",
    "kind",
    "languages",
    "repository",
    "tag",
    "commit",
    "license",
    "advisories_page",
    "known_issues",
    "crypto_inventory",
}
ISSUE_FIELDS = {
    "id",
    "title",
    "severity",
    "fixed_in",
    "source",
    "files",
    "location_version",
    "location_source",
    "class",
}
INVENTORY_FIELDS = {"algorithm", "family", "match", "evidence_file", "evidence_token"}
# Exposure tiers from ADR-0029, most exposed first, and the coarse group each
# belongs to (high: consensus, wallet, long-lived; medium: P2P; low: the rest).
EXPOSURE_TIERS = (
    "consensus-or-validator",
    "transaction-or-wallet",
    "long-lived-published",
    "p2p-handshake",
    "session",
    "unclassified",
    "dev-or-build-only",
)
EXPOSURE_GROUP = {
    tier: "high" if rank < 3 else "medium" if rank == 3 else "low"
    for rank, tier in enumerate(EXPOSURE_TIERS)
}
# Rules that target each bug class in the corpus. A rule is added here only
# when it is written to find that class, so class hits measure real detection.
RULES_BY_CLASS: dict[str, tuple[str, ...]] = {
    "access-control": ("SOL-CALLDATA-001",),
    "consensus-logic": (),
    "data-authenticity": ("RUST-UNVERIFIED-001",),
    "denial-of-service": ("RUST-UNBOUNDED-001",),
    "error-handling": (),
    "front-running": (),
    "input-validation": ("SOL-ARRAYS-001",),
    "proof-verification": (),
    "proxy": (),
    "resource-exhaustion": ("RUST-UNBOUNDED-001",),
    "signature-verification": ("SOL-SIG-001", "RUST-UNVERIFIED-001"),
    "uncontrolled-recursion": (),
}


def load_manifest(path: Path = MANIFEST) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def manifest_errors(manifest: dict) -> list[str]:
    """Return every structural problem in the manifest (empty when valid)."""
    errors: list[str] = []
    if manifest.get("manifest_version") != "1.0.0":
        errors.append("manifest_version must be 1.0.0")
    projects = manifest.get("projects")
    if not isinstance(projects, list) or not projects:
        return errors + ["projects must be a non-empty list"]
    names = set()
    for project in projects:
        name = project.get("name", "<unnamed>")
        if name in names:
            errors.append(f"{name}: duplicate project name")
        names.add(name)
        missing = PROJECT_FIELDS - project.keys()
        extra = project.keys() - PROJECT_FIELDS
        if missing:
            errors.append(f"{name}: missing fields {sorted(missing)}")
        if extra:
            errors.append(f"{name}: unexpected fields {sorted(extra)}")
        if not COMMIT_RE.match(str(project.get("commit", ""))):
            errors.append(f"{name}: commit must be a full 40-character lowercase hash")
        for field in ("repository", "advisories_page"):
            if not str(project.get(field, "")).startswith("https://github.com/"):
                errors.append(f"{name}: {field} must be a https://github.com/ URL")
        if not project.get("crypto_inventory"):
            errors.append(f"{name}: crypto_inventory must not be empty")
        ids = set()
        for issue in project.get("known_issues", []):
            issue_id = issue.get("id", "<no id>")
            if issue_id in ids:
                errors.append(f"{name}: duplicate issue {issue_id}")
            ids.add(issue_id)
            missing = ISSUE_FIELDS - issue.keys()
            if missing:
                errors.append(f"{name} {issue_id}: missing fields {sorted(missing)}")
            if issue.get("severity") not in SEVERITIES:
                errors.append(f"{name} {issue_id}: severity must be one of {sorted(SEVERITIES)}")
            if not issue.get("files"):
                errors.append(f"{name} {issue_id}: files must not be empty")
            for file in issue.get("files", []):
                if file.startswith("/") or ".." in file.split("/"):
                    errors.append(f"{name} {issue_id}: unsafe path {file}")
            if issue.get("class") not in RULES_BY_CLASS:
                errors.append(f"{name} {issue_id}: class must be one of {sorted(RULES_BY_CLASS)}")
            if not str(issue.get("source", "")).startswith("https://"):
                errors.append(f"{name} {issue_id}: source must be an https URL")
        for item in project.get("crypto_inventory", []):
            missing = INVENTORY_FIELDS - item.keys()
            if missing:
                errors.append(f"{name} {item.get('algorithm')}: missing fields {sorted(missing)}")
            if not item.get("match"):
                errors.append(f"{name} {item.get('algorithm')}: match must not be empty")
            if "exposure" in item and item["exposure"] not in EXPOSURE_TIERS:
                errors.append(
                    f"{name} {item.get('algorithm')}: exposure must be one of {list(EXPOSURE_TIERS)}"
                )
            evidence = str(item.get("evidence_file", ""))
            if evidence.startswith("/") or ".." in evidence.split("/"):
                errors.append(f"{name} {item.get('algorithm')}: unsafe path {evidence}")
    return errors


def git(*args: str, cwd: Path) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout.strip()


def ensure_checkout(corpus_dir: Path, project: dict) -> Path:
    """Fetch the pinned commit (shallow) and check it out detached."""
    checkout = corpus_dir / project["name"]
    checkout.mkdir(parents=True, exist_ok=True)
    if not (checkout / ".git").exists():
        git("init", "--quiet", cwd=checkout)
        git("remote", "add", "origin", project["repository"], cwd=checkout)
    elif git("remote", "get-url", "origin", cwd=checkout) != project["repository"]:
        raise RuntimeError(f"{checkout} has a different origin; remove it and re-run")
    commit = project["commit"]
    try:
        current = git("rev-parse", "HEAD", cwd=checkout)
    except subprocess.CalledProcessError:
        current = ""
    if current != commit:
        git("fetch", "--quiet", "--depth", "1", "origin", commit, cwd=checkout)
        git("checkout", "--quiet", "--detach", commit, cwd=checkout)
    head = git("rev-parse", "HEAD", cwd=checkout)
    if head != commit:
        raise RuntimeError(f"{project['name']} HEAD {head} != pinned {commit}")
    return checkout


def ground_truth_errors(checkout: Path, project: dict) -> list[str]:
    """Check that every ground-truth file and inventory token exists at the pin."""
    errors = []
    for issue in project["known_issues"]:
        for file in issue["files"]:
            if not (checkout / file).is_file():
                errors.append(f"{issue['id']}: {file} is not in the pinned tree")
    for item in project["crypto_inventory"]:
        path = checkout / item["evidence_file"]
        if not path.is_file():
            errors.append(f"{item['algorithm']}: {item['evidence_file']} is not in the pinned tree")
        elif item["evidence_token"] not in path.read_text(encoding="utf-8", errors="replace"):
            errors.append(
                f"{item['algorithm']}: {item['evidence_file']} does not mention "
                f"{item['evidence_token']}"
            )
    return errors


def finding_files(finding: dict) -> set[str]:
    return {
        location["file_path"]
        for location in finding.get("locations", [])
        if location.get("file_path")
    }


def inventory_algorithms(findings: list[dict]) -> list[str]:
    algorithms = set()
    for finding in findings:
        if finding.get("rule_id") != PQC_RULE:
            continue
        for evidence in finding.get("evidence", []):
            algorithm = evidence.get("facts", {}).get("algorithm")
            if algorithm:
                algorithms.add(algorithm)
    return sorted(algorithms)


def reported_exposure(findings: list[dict], tokens: list[str]) -> str | None:
    """The most exposed tier pcara gave any inventory finding that matches."""
    best = None
    for finding in findings:
        if finding.get("rule_id") != PQC_RULE:
            continue
        for evidence in finding.get("evidence", []):
            facts = evidence.get("facts", {})
            algorithm = str(facts.get("algorithm", "")).lower()
            tier = facts.get("exposure")
            if tier in EXPOSURE_TIERS and any(t.lower() in algorithm for t in tokens):
                if best is None or EXPOSURE_TIERS.index(tier) < EXPOSURE_TIERS.index(best):
                    best = tier
    return best


def score(project: dict, findings: list[dict]) -> dict:
    """Score findings against the project's ground truth (pure function)."""
    by_file: dict[str, list[str]] = {}
    for finding in findings:
        for file in finding_files(finding):
            by_file.setdefault(file, []).append(finding.get("rule_id", "?"))
    issues = []
    for issue in project["known_issues"]:
        rules = sorted({rule for file in issue["files"] for rule in by_file.get(file, [])})
        targeted = RULES_BY_CLASS.get(issue["class"], ())
        issues.append(
            {
                "id": issue["id"],
                "severity": issue["severity"],
                "class": issue["class"],
                "found_in_file": bool(rules),
                "found_by_class_rule": any(rule in targeted for rule in rules),
                "rules": rules,
            }
        )
    unmatched = []
    for finding in findings:
        rule = finding.get("rule_id", "?")
        classes = {name for name, rules in RULES_BY_CLASS.items() if rule in rules}
        if not classes:
            continue
        expected = {
            file
            for issue in project["known_issues"]
            if issue["class"] in classes
            for file in issue["files"]
        }
        files = finding_files(finding)
        if not files & expected:
            unmatched.append({"rule_id": rule, "files": sorted(files)})
    algorithms = inventory_algorithms(findings)
    lowered = [algorithm.lower() for algorithm in algorithms]
    inventory = []
    for item in project["crypto_inventory"]:
        found = any(token.lower() in algorithm for token in item["match"] for algorithm in lowered)
        entry = {"algorithm": item["algorithm"], "found": found}
        if "exposure" in item:
            reported = reported_exposure(findings, item["match"])
            entry["exposure_expected"] = item["exposure"]
            entry["exposure_reported"] = reported
            entry["exposure_exact"] = reported == item["exposure"]
            entry["exposure_group"] = (
                reported is not None and EXPOSURE_GROUP[reported] == EXPOSURE_GROUP[item["exposure"]]
            )
        inventory.append(entry)
    issues_found = sum(issue["found_in_file"] for issue in issues)
    class_found = sum(issue["found_by_class_rule"] for issue in issues)
    inventory_found = sum(item["found"] for item in inventory)
    ranked = [item for item in inventory if "exposure_expected" in item]
    rule_counts: dict[str, int] = {}
    for finding in findings:
        rule = finding.get("rule_id", "?")
        rule_counts[rule] = rule_counts.get(rule, 0) + 1
    return {
        "name": project["name"],
        "tag": project["tag"],
        "commit": project["commit"],
        "findings": len(findings),
        "findings_by_rule": dict(sorted(rule_counts.items())),
        "known_issues": len(issues),
        "issues_found_in_file": issues_found,
        "issue_recall": issues_found / len(issues) if issues else None,
        "issues_found_by_class_rule": class_found,
        "class_recall": class_found / len(issues) if issues else None,
        "unmatched_alarms": len(unmatched),
        "unmatched": unmatched,
        "issues": issues,
        "inventory_expected": len(inventory),
        "inventory_found": inventory_found,
        "inventory_recall": inventory_found / len(inventory) if inventory else None,
        "inventory": inventory,
        "exposure_expected": len(ranked),
        "exposure_exact": sum(item["exposure_exact"] for item in ranked),
        "exposure_group": sum(item["exposure_group"] for item in ranked),
        "inventory_algorithms_reported": algorithms,
    }


def run_project(pcara: Path, corpus_dir: Path, output_dir: Path, project: dict) -> dict:
    checkout = ensure_checkout(corpus_dir, project)
    problems = ground_truth_errors(checkout, project)
    if problems:
        raise RuntimeError(f"{project['name']} ground truth does not match the pin: {problems}")
    out = output_dir / project["name"]
    result = subprocess.run(
        [
            str(pcara),
            "check",
            str(checkout),
            "--output",
            str(out),
            "--allow-partial",
            "--force",
            "--no-cache",
            "--json",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    # Exit 3 means findings met a --fail-on threshold; none is set here.
    if result.returncode != 0:
        raise RuntimeError(
            f"pcara check failed for {project['name']} (exit {result.returncode}): "
            f"{result.stderr.strip()}"
        )
    summary = json.loads(result.stdout)
    findings = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    scored = score(project, findings)
    scored["files"] = summary.get("files")
    scored["analyzed_files"] = summary.get("analyzed_files")
    scored["partial"] = summary.get("partial")
    return scored


def print_text(results: list[dict]) -> None:
    for result in results:
        recall = result["issue_recall"]
        issue_text = (
            f"issues: file hits {result['issues_found_in_file']}/{result['known_issues']}, "
            f"class hits {result['issues_found_by_class_rule']}/{result['known_issues']}"
            if recall is not None
            else "issues: none published"
        )
        issue_text += f", unmatched alarms {result['unmatched_alarms']}"
        print(
            f"{result['name']} @ {result['tag']}: findings={result['findings']} {issue_text} "
            f"inventory {result['inventory_found']}/{result['inventory_expected']}"
            + (
                f", exposure exact {result['exposure_exact']}/{result['exposure_expected']}"
                f" group {result['exposure_group']}/{result['exposure_expected']}"
                if result["exposure_expected"]
                else ""
            )
        )
        for issue in result["issues"]:
            mark = (
                "class"
                if issue["found_by_class_rule"]
                else "file" if issue["found_in_file"] else "missed"
            )
            rules = f" ({', '.join(issue['rules'])})" if issue["rules"] else ""
            print(f"  {mark:6} {issue['id']} [{issue['severity']}, {issue['class']}]{rules}")
        for item in result["inventory"]:
            exposure = (
                f" (exposure {item['exposure_reported'] or 'none'}, expected {item['exposure_expected']})"
                if "exposure_expected" in item
                else ""
            )
            print(
                f"  {'found' if item['found'] else 'missed':6} inventory: {item['algorithm']}{exposure}"
            )
        for alarm in result["unmatched"]:
            print(f"  alarm  {alarm['rule_id']} in {', '.join(alarm['files'])}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--pcara", default="target/release/pcara", type=Path)
    parser.add_argument("--manifest", default=MANIFEST, type=Path)
    parser.add_argument("--corpus-dir", default="target/cryptosec-bench", type=Path)
    parser.add_argument("--output-dir", default="target/cryptosec-bench-out", type=Path)
    parser.add_argument("--project", action="append", help="run only this project (repeatable)")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="only check the manifest; no network, no pcara binary",
    )
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    manifest = load_manifest(args.manifest)
    errors = manifest_errors(manifest)
    if errors:
        for error in errors:
            print(f"manifest: {error}", file=sys.stderr)
        return 2
    projects = manifest["projects"]
    if args.project:
        unknown = set(args.project) - {project["name"] for project in projects}
        if unknown:
            print(f"unknown project(s): {sorted(unknown)}", file=sys.stderr)
            return 2
        projects = [project for project in projects if project["name"] in args.project]
    if args.offline:
        issues = sum(len(project["known_issues"]) for project in projects)
        print(f"manifest ok: {len(projects)} projects, {issues} known issues")
        return 0
    if not args.pcara.exists():
        print(f"pcara binary not found: {args.pcara}", file=sys.stderr)
        return 2
    results = [
        run_project(
            args.pcara.resolve(), args.corpus_dir.resolve(), args.output_dir.resolve(), project
        )
        for project in projects
    ]
    if args.json:
        print(json.dumps(results, indent=2, sort_keys=True))
    else:
        print_text(results)
    # The benchmark measures; it does not gate. Low recall is the expected
    # starting point and is reported rather than failed.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
