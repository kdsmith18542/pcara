"""Policy and packaging tests for release/ops follow-ups (stdlib + PyYAML)."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DIGEST_RE = re.compile(r"^[^@\s]+:[^@\s]+@sha256:[0-9a-f]{64}$")
EXPECTED_TARGETS = {
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
}


def test_compose_and_all_dockerfiles_pin_image_digests():
    compose = yaml.safe_load((ROOT / "docker-compose.dev.yml").read_text(encoding="utf-8"))
    for name, service in compose["services"].items():
        image = service.get("image")
        if image:
            assert DIGEST_RE.match(image), f"{name} image not digest-pinned: {image}"
            assert ":latest@" not in image, name

    dockerfiles = sorted(
        path
        for path in ROOT.rglob("Dockerfile*")
        if "target" not in path.parts and ".git" not in path.parts
    )
    assert dockerfiles, "no Dockerfiles found"
    for path in dockerfiles:
        from_lines = [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip().startswith("FROM ")
        ]
        assert len(from_lines) == 1, path
        image = from_lines[0].split()[1]
        assert DIGEST_RE.match(image), f"{path} image not digest-pinned: {image}"
        assert ":latest@" not in image, path

    sbom = json.loads(
        (ROOT / "services" / "v1-sbom.cdx.json").read_text(encoding="utf-8")
    )
    sbom_digests = {
        prop["value"]
        for component in sbom["components"]
        for prop in component.get("properties", [])
        if prop.get("name") == "pcara:image_digest"
    }
    for path in [ROOT / "docker-compose.dev.yml", *dockerfiles]:
        for match in re.finditer(r"(?:image:\s*|FROM\s+)(\S+@sha256:[0-9a-f]{64})", path.read_text(encoding="utf-8")):
            digest = match.group(1).split("@", 1)[1]
            assert digest in sbom_digests, f"{digest} missing from v1 SBOM ({path})"


def test_release_workflow_builds_all_platforms_and_publishes_checksums():
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    )
    jobs = workflow["jobs"]
    assert "test" in jobs and "build" in jobs and "release" in jobs
    assert jobs["build"]["needs"] == "test"
    include = jobs["build"]["strategy"]["matrix"]["include"]
    targets = {entry["target"] for entry in include}
    assert targets == EXPECTED_TARGETS
    for entry in include:
        assert entry["os"], entry
        if entry["target"] == "x86_64-pc-windows-msvc":
            assert entry["ext"] == ".exe"
        else:
            assert entry.get("ext", "") == ""
    build_text = json.dumps(jobs["build"])
    assert "cargo build --release --locked --target" in build_text
    assert "scripts/package_release.py" in build_text
    assert "actions/upload-artifact@v4" in build_text
    release_text = json.dumps(jobs["release"])
    assert "actions/download-artifact@v4" in release_text
    assert "SHA256SUMS" in release_text
    assert "softprops/action-gh-release@v2" in release_text


def test_ci_coverage_job_enforces_thresholds_and_uploads_lcov():
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    coverage = workflow["jobs"]["coverage"]
    thresholds = coverage["env"]
    assert set(thresholds) >= {
        "COVERAGE_MIN_FUNCTIONS",
        "COVERAGE_MIN_LINES",
        "COVERAGE_MIN_REGIONS",
    }
    assert int(thresholds["COVERAGE_MIN_FUNCTIONS"]) >= 80
    assert int(thresholds["COVERAGE_MIN_LINES"]) >= 80
    assert int(thresholds["COVERAGE_MIN_REGIONS"]) >= 75
    runs = "\n".join(step.get("run", "") for step in coverage["steps"])
    assert "--fail-under-functions" in runs
    assert "--fail-under-lines" in runs
    assert "--fail-under-regions" in runs
    assert "--lcov" in runs and "lcov.info" in runs
    upload = next(
        step for step in coverage["steps"] if step.get("uses") == "actions/upload-artifact@v4"
    )
    assert upload["with"]["path"] == "lcov.info"
    assert "release-policy" in workflow["jobs"]


def _run_package(binary: Path, target: str, tag: str, output_dir: Path) -> tuple[Path, Path]:
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "package_release.py"),
            "--binary",
            str(binary),
            "--target",
            target,
            "--tag",
            tag,
            "--output-dir",
            str(output_dir),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    assert len(lines) == 2, result.stdout
    return Path(lines[0]), Path(lines[1])


def test_package_release_tar_gz_layout_and_checksum():
    with tempfile.TemporaryDirectory() as temp:
        temp_path = Path(temp)
        binary = temp_path / "pcara"
        binary.write_bytes(b"#!/bin/sh\necho pcara\n")
        binary.chmod(0o755)
        archive, checksum = _run_package(
            binary,
            "x86_64-unknown-linux-gnu",
            "v9.9.9",
            temp_path / "dist",
        )
        root = "pcara-v9.9.9-x86_64-unknown-linux-gnu"
        assert archive.name == f"{root}.tar.gz"
        assert checksum.read_text(encoding="utf-8") == (
            f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n"
        )
        with tarfile.open(archive, "r:gz") as bundle:
            names = bundle.getnames()
            assert f"{root}/pcara" in names
            assert f"{root}/schemas/registry.json" in names
            assert f"{root}/schemas/finding.schema.json" in names
            assert f"{root}/schemas/project-snapshot.schema.json" in names
            for required in ("LICENSE", "NOTICE", "THIRD_PARTY.md", "sbom.cdx.json", "CHANGELOG.md", "README.md"):
                assert f"{root}/{required}" in names
            binary_info = bundle.getmember(f"{root}/pcara")
            assert binary_info.mode & 0o111
            assert bundle.extractfile(f"{root}/pcara").read() == binary.read_bytes()
            assert bundle.extractfile(f"{root}/schemas/registry.json").read() == (
                ROOT / "schemas" / "registry.json"
            ).read_bytes()


def test_package_release_windows_zip_layout_and_checksum():
    with tempfile.TemporaryDirectory() as temp:
        temp_path = Path(temp)
        binary = temp_path / "pcara.exe"
        binary.write_bytes(b"MZ fake windows binary")
        archive, checksum = _run_package(
            binary,
            "x86_64-pc-windows-msvc",
            "v9.9.9",
            temp_path / "dist",
        )
        root = "pcara-v9.9.9-x86_64-pc-windows-msvc"
        assert archive.name == f"{root}.zip"
        assert checksum.read_text(encoding="utf-8") == (
            f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n"
        )
        with zipfile.ZipFile(archive) as bundle:
            names = set(bundle.namelist())
            assert f"{root}/pcara.exe" in names
            assert f"{root}/schemas/registry.json" in names
            assert f"{root}/LICENSE" in names
            assert bundle.read(f"{root}/pcara.exe") == binary.read_bytes()


def test_package_release_rejects_invalid_inputs():
    with tempfile.TemporaryDirectory() as temp:
        temp_path = Path(temp)
        binary = temp_path / "pcara"
        binary.write_bytes(b"binary")
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "package_release.py"),
                "--binary",
                str(binary),
                "--target",
                "x86_64-unknown-linux-gnu",
                "--tag",
                "../bad",
                "--output-dir",
                str(temp_path / "dist"),
            ],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 1
        assert "invalid release tag" in result.stderr
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "package_release.py"),
                "--binary",
                str(temp_path / "missing"),
                "--target",
                "x86_64-unknown-linux-gnu",
                "--tag",
                "v9.9.9",
                "--output-dir",
                str(temp_path / "dist"),
            ],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 1
        assert "release binary not found" in result.stderr


if __name__ == "__main__":
    for name in sorted(globals()):
        if name.startswith("test_") and callable(globals()[name]):
            globals()[name]()
    print("release/ops policy and packaging checks passed")
