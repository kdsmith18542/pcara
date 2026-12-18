"""Safe HTTPS-only repository cloning for the legacy v1 workers.

The helper enforces an explicit host allow-list, rejects embedded credentials
and non-HTTPS schemes, clones with depth 1 into a unique per-job work directory,
applies time/size/file-count limits, terminates clone process trees on timeout
(killpg on POSIX; taskkill /F /T on Windows) and redacts credentials from all
error text that may be logged or persisted.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_ALLOWED_HOSTS = ("github.com", "gitlab.com", "bitbucket.org")
DEFAULT_TIMEOUT_SECONDS = 120.0
DEFAULT_MAX_SIZE_MB = 200.0
DEFAULT_MAX_FILES = 50_000

_USERINFO_RE = re.compile(r"(?P<scheme>https?://)(?P<userinfo>[^/@\s]+)@")
_QUERY_SECRET_RE = re.compile(
    r"(?P<prefix>[?&](?:token|access_token|private_token|key|password|auth|secret)=)"
    r"[^&\s]+",
    re.IGNORECASE,
)


class CloneError(RuntimeError):
    """Raised when a repository URL or clone fails policy or resource limits."""


def allowed_hosts() -> frozenset[str]:
    raw = os.getenv("PCARA_CLONE_ALLOWED_HOSTS", "")
    if raw.strip():
        hosts = {item.strip().lower() for item in raw.split(",") if item.strip()}
    else:
        hosts = {host.lower() for host in DEFAULT_ALLOWED_HOSTS}
    # Never allow loopback or IP-literal hosts through configuration.
    return frozenset(host for host in hosts if not _is_ip_literal(host) and host != "localhost")


def redact_text(text: object) -> str:
    value = "" if text is None else str(text)
    value = _USERINFO_RE.sub(r"\g<scheme>***@", value)
    value = _QUERY_SECRET_RE.sub(r"\g<prefix>***", value)
    return value


def _is_ip_literal(host: str) -> bool:
    stripped = host.strip("[]")
    if ":" in stripped:
        return True
    parts = stripped.split(".")
    return len(parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def validate_clone_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise CloneError("repository URL must be a non-empty HTTPS URL")
    candidate = url.strip()
    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:
        raise CloneError("repository URL is malformed") from exc
    if parsed.scheme.lower() != "https":
        raise CloneError("only https:// repository URLs are allowed")
    if parsed.username is not None or parsed.password is not None:
        raise CloneError("embedded credentials are not allowed in repository URLs")
    if parsed.query or parsed.fragment:
        raise CloneError("query strings and fragments are not allowed in repository URLs")
    host = (parsed.hostname or "").lower()
    if not host or host == "localhost" or _is_ip_literal(host):
        raise CloneError("repository host is not allowed")
    if host not in allowed_hosts():
        raise CloneError(f"repository host '{redact_text(host)}' is not in the HTTPS allow-list")
    try:
        port = parsed.port
    except ValueError as exc:
        raise CloneError("repository URL has an invalid port") from exc
    if port not in (None, 443):
        raise CloneError("only the default HTTPS port is allowed")
    path = parsed.path or ""
    segments = [segment for segment in path.split("/") if segment]
    if len(segments) < 2 or any(segment in (".", "..") for segment in segments):
        raise CloneError("repository URL must include an owner and repository path")
    normalized_path = "/" + "/".join(segments)
    if not normalized_path.endswith(".git"):
        normalized_path += ".git"
    return f"https://{host}{normalized_path}"


def _kill_process_tree(process: subprocess.Popen) -> None:
    """Force-terminate a clone process group on POSIX or the process tree on Windows."""
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(process.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        except OSError:
            pass
        try:
            process.kill()
        except OSError:
            pass
        return
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _directory_usage(root: Path, max_files: int, max_bytes: int) -> tuple[int, int]:
    total_size = 0
    total_files = 0
    for current, directories, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in directories:
            entry = current_path / name
            if entry.is_symlink():
                raise CloneError("cloned repository contains symbolic links")
            total_size += entry.lstat().st_size
        for name in files:
            entry = current_path / name
            if entry.is_symlink():
                raise CloneError("cloned repository contains symbolic links")
            total_files += 1
            total_size += entry.lstat().st_size
            if total_files > max_files:
                raise CloneError(
                    f"repository exceeds file-count limit ({total_files} > {max_files})"
                )
            if total_size > max_bytes:
                raise CloneError(
                    f"repository exceeds size limit ({total_size} > {max_bytes} bytes)"
                )
    return total_size, total_files


def _cleanup(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)


def clone_repository(
    repository_url: str,
    job_id: object,
    base_dir: str | Path = "/tmp/repos",
    *,
    timeout_seconds: float | None = None,
    max_size_mb: float | None = None,
    max_files: int | None = None,
    git_binary: str = "git",
) -> str:
    """Clone an allow-listed HTTPS repository into a unique per-job directory."""

    url = validate_clone_url(repository_url)
    timeout = float(
        timeout_seconds
        if timeout_seconds is not None
        else os.getenv("PCARA_CLONE_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS)
    )
    size_mb = float(
        max_size_mb
        if max_size_mb is not None
        else os.getenv("PCARA_CLONE_MAX_SIZE_MB", DEFAULT_MAX_SIZE_MB)
    )
    file_limit = int(
        max_files
        if max_files is not None
        else os.getenv("PCARA_CLONE_MAX_FILES", DEFAULT_MAX_FILES)
    )
    if timeout <= 0 or size_mb <= 0 or file_limit <= 0:
        raise CloneError("clone limits must be positive")

    base = Path(base_dir)
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    safe_job = re.sub(r"[^A-Za-z0-9_.-]", "_", str(job_id))[:64] or "job"
    work_dir = Path(tempfile.mkdtemp(prefix=f"job_{safe_job}_", dir=str(base)))
    destination = work_dir / "repo"

    env = {
        "PATH": os.getenv("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(work_dir),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/bin/false",
        "SSH_ASKPASS": "/bin/false",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_ALLOW_PROTOCOL": "https",
    }
    command = [
        git_binary,
        "-c",
        "protocol.file.allow=never",
        "-c",
        "protocol.ssh.allow=never",
        "-c",
        "http.followRedirects=false",
        "clone",
        "--depth",
        "1",
        "--single-branch",
        "--no-tags",
        "--quiet",
        "--",
        url,
        str(destination),
    ]
    process = None
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            start_new_session=os.name != "nt",
        )
        try:
            _, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_process_tree(process)
            process.communicate()
            raise CloneError(f"repository clone timed out after {timeout:g}s")
        if process.returncode != 0:
            lines = (stderr or "").strip().splitlines()
            detail = redact_text(lines[-1] if lines else "git clone failed")
            raise CloneError(f"repository clone failed: {detail}")
        max_bytes = int(size_mb * 1024 * 1024)
        _directory_usage(destination, file_limit, max_bytes)
        return str(destination)
    except Exception:
        _cleanup(work_dir)
        raise
    finally:
        if process is not None and process.poll() is None:
            _kill_process_tree(process)


def cleanup_repository(repo_path: str | Path | None, base_dir: str | Path = "/tmp/repos") -> None:
    """Remove a per-job clone work directory while refusing to escape the base dir."""
    if not repo_path:
        return
    path = Path(repo_path).resolve()
    base = Path(base_dir).resolve()
    if path.parent.parent == base and path.name == "repo":
        path = path.parent
    if path == base or base not in path.parents:
        return
    shutil.rmtree(path, ignore_errors=True)
