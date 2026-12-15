#!/usr/bin/env python3
"""Package a PCARA release binary with schemas, notices, SBOM and checksum.

The archive layout is consistent across platforms:

    pcara-<tag>-<target>/
      pcara (or pcara.exe)
      schemas/...
      LICENSE
      NOTICE
      THIRD_PARTY.md
      sbom.cdx.json
      CHANGELOG.md
      README.md

Windows targets produce a `.zip` archive (preserving the executable name);
other targets produce a reproducible `.tar.gz`. A matching `.sha256` file is
written next to the archive.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import re
import stat
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST_FILES = (
    "LICENSE",
    "NOTICE",
    "THIRD_PARTY.md",
    "sbom.cdx.json",
    "CHANGELOG.md",
    "README.md",
)
TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def binary_name(target: str) -> str:
    return "pcara.exe" if "windows" in target else "pcara"


def archive_suffix(target: str) -> str:
    return ".zip" if "windows" in target else ".tar.gz"


def collect_files(binary: Path, target: str) -> list[tuple[Path, bytes, int]]:
    if not binary.is_file():
        raise FileNotFoundError(f"release binary not found: {binary}")
    files: list[tuple[Path, bytes, int]] = [
        (Path(binary_name(target)), binary.read_bytes(), 0o755)
    ]
    for name in DIST_FILES:
        path = ROOT / name
        if not path.is_file():
            raise FileNotFoundError(f"required release file not found: {path}")
        files.append((Path(name), path.read_bytes(), 0o644))
    schema_root = ROOT / "schemas"
    schema_files = sorted(path for path in schema_root.rglob("*") if path.is_file())
    if not schema_files:
        raise FileNotFoundError(f"no published schemas found under {schema_root}")
    for path in schema_files:
        files.append(
            (Path("schemas") / path.relative_to(schema_root), path.read_bytes(), 0o644)
        )
    return files


def write_tar_gz(archive: Path, root_name: str, files: list[tuple[Path, bytes, int]]) -> None:
    with archive.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
                for relative, data, mode in files:
                    info = tarfile.TarInfo(f"{root_name}/{relative.as_posix()}")
                    info.size = len(data)
                    info.mode = mode
                    info.mtime = 0
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    tar.addfile(info, io.BytesIO(data))


def write_zip(archive: Path, root_name: str, files: list[tuple[Path, bytes, int]]) -> None:
    with zipfile.ZipFile(
        archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as bundle:
        for relative, data, mode in files:
            info = zipfile.ZipInfo(
                f"{root_name}/{relative.as_posix()}", date_time=(1980, 1, 1, 0, 0, 0)
            )
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (stat.S_IFREG | mode) << 16
            bundle.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def package_release(
    binary: Path, target: str, tag: str, output_dir: Path
) -> tuple[Path, Path]:
    if not TAG_RE.match(tag):
        raise ValueError(f"invalid release tag: {tag!r}")
    if not TARGET_RE.match(target):
        raise ValueError(f"invalid target triple: {target!r}")
    output_dir.mkdir(parents=True, exist_ok=True)
    root_name = f"pcara-{tag}-{target}"
    archive = output_dir / f"{root_name}{archive_suffix(target)}"
    files = collect_files(binary, target)
    if "windows" in target:
        write_zip(archive, root_name, files)
    else:
        write_tar_gz(archive, root_name, files)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    checksum = output_dir / f"{archive.name}.sha256"
    checksum.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
    return archive, checksum


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--target", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("dist"))
    args = parser.parse_args()
    try:
        archive, checksum = package_release(
            args.binary, args.target, args.tag, args.output_dir
        )
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(archive)
    print(checksum)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
