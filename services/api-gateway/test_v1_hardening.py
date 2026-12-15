"""Static policy tests for legacy v1 dev hardening and migrations (stdlib + PyYAML)."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "docker-compose.dev.yml"
SERVICES = ROOT / "services"

APP_SERVICES = (
    "api-gateway",
    "python-analyzer",
    "csharp-analyzer",
    "javascript-analyzer",
    "polyglot-analyzer",
    "frontend",
)
WORKER_DOCKERFILES = (
    "api-gateway/Dockerfile.dev",
    "analyzers/python/Dockerfile.dev",
    "analyzers/csharp/Dockerfile.dev",
    "analyzers/javascript/Dockerfile.dev",
    "polyglot-analyzer/Dockerfile.dev",
)


def tag_and_digest_pinned(image):
    return bool(
        re.match(r"^[^@\s]+:[^@\s]+@sha256:[0-9a-f]{64}$", image)
        and ":latest@" not in image
    )


def test_compose_legacy_profile_loopback_and_no_socket():
    text = COMPOSE.read_text(encoding="utf-8")
    assert "docker.sock" not in text
    data = yaml.safe_load(text)
    services = data["services"]
    assert len(services) == 9
    for name, service in services.items():
        assert service.get("profiles") == ["legacy"], name
        for port in service.get("ports", []):
            assert str(port).startswith("127.0.0.1:"), f"{name} port {port} is not loopback-only"
    for name, service in services.items():
        image = service.get("image")
        if image:
            assert tag_and_digest_pinned(image), f"{name} image is not digest-pinned: {image}"
    limits = {
        name: service.get("deploy", {}).get("resources", {}).get("limits", {})
        for name, service in services.items()
    }
    for name, limit in limits.items():
        assert limit.get("cpus"), f"{name} missing CPU limit"
        assert limit.get("memory"), f"{name} missing memory limit"


def test_compose_redis_auth_readonly_nonroot_and_limits():
    data = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    services = data["services"]
    assert "--requirepass" in services["redis"]["command"]
    assert "REDIS_PASSWORD" in services["redis"]["environment"]
    for name in (
        "api-gateway",
        "python-analyzer",
        "csharp-analyzer",
        "javascript-analyzer",
        "polyglot-analyzer",
    ):
        service = services[name]
        redis_url = service["environment"]["REDIS_URL"]
        assert redis_url.startswith("redis://:") and "@redis:6379" in redis_url, name
    assert "JWT_SECRET" in services["api-gateway"]["environment"]
    assert services["api-gateway"]["environment"]["JWT_SECRET"] == "${JWT_SECRET:-}"
    for name in APP_SERVICES:
        service = services[name]
        assert service.get("read_only") is True, f"{name} should run with read-only root"
        assert "/tmp" in service.get("tmpfs", []), f"{name} needs tmpfs /tmp"
        assert "no-new-privileges:true" in service.get("security_opt", []), name
        source_mounts = [
            volume
            for volume in service.get("volumes", [])
            if volume.startswith("./") or volume.startswith("../")
        ]
        assert source_mounts, f"{name} should bind-mount source for legacy dev"
        assert all(volume.endswith(":ro") for volume in source_mounts), source_mounts
        if name.endswith("-analyzer"):
            assert "repo_clones:/tmp/repos" in service.get("volumes", []), name
    api = services["api-gateway"]
    assert api["build"]["context"] == "./services"
    assert api["build"]["dockerfile"] == "api-gateway/Dockerfile.dev"
    for name in ("python-analyzer", "csharp-analyzer", "javascript-analyzer", "polyglot-analyzer"):
        assert services[name]["build"]["context"] == "./services"


def test_dockerfiles_pin_images_run_nonroot_and_mount_common():
    for relative in WORKER_DOCKERFILES:
        text = (SERVICES / relative).read_text(encoding="utf-8")
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        from_lines = [line for line in lines if line.startswith("FROM ")]
        assert len(from_lines) == 1, relative
        image = from_lines[0].split()[1]
        assert tag_and_digest_pinned(image), f"{relative} image not digest-pinned: {image}"
        assert re.search(r"python:3\.11\.\d+-slim|dotnet/sdk:8\.0\.\d+", image), image
        assert "USER appuser" in lines, relative
        assert "COPY common /app/common" in lines, relative
        assert "useradd" in text, relative
    frontend = (ROOT / "frontend" / "Dockerfile.dev").read_text(encoding="utf-8")
    frontend_image = next(
        line.split()[1]
        for line in frontend.splitlines()
        if line.strip().startswith("FROM ")
    )
    assert frontend_image.startswith("node:18.20-alpine@sha256:")
    assert tag_and_digest_pinned(frontend_image)
    assert "USER node" in frontend


def test_legacy_analyzers_are_passive_no_build_tool_execution():
    for path in list((SERVICES / "analyzers").glob("*/*_analyzer.py")) + [
        SERVICES / "polyglot-analyzer" / "polyglot_analyzer.py"
    ]:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        imported = {
            alias.name.split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        } | {
            node.module.split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module
        }
        assert "subprocess" not in imported, f"{path} still imports subprocess"
        for command in ("dotnet build", "npx tsc", "go build", "go vet", "mvn compile", "gradle compileJava"):
            assert f'"{command}' not in source and f"'{command}" not in source, f"{path} invokes {command}"


def test_requirements_trimmed_pinned_and_no_gpl_plotting_packages():
    forbidden = {
        "pylint",
        "astroid",
        "matplotlib",
        "plotly",
        "pandas",
        "GitPython",
        "safety",
        "lxml",
        "requests",
        "networkx",
    }
    worker_requirements = [
        SERVICES / "analyzers" / lang / "requirements.txt"
        for lang in ("python", "javascript", "csharp", "go", "java")
    ]
    for path in worker_requirements:
        lines = [line.strip() for line in path.read_text().splitlines() if line.strip() and not line.startswith("#")]
        assert lines, path
        for line in lines:
            assert re.match(r"^[A-Za-z0-9_.-]+==[0-9][A-Za-z0-9_.-]*$", line), f"unpinned: {path}: {line}"
            assert line.split("==")[0] not in forbidden, f"{path} contains {line}"
    polyglot = (SERVICES / "polyglot-analyzer" / "requirements.txt").read_text()
    assert "networkx==3.6.1" in polyglot
    assert "pandas" not in polyglot
    api_requirements = (SERVICES / "api-gateway" / "requirements.txt").read_text()
    for removed in ("python-jose", "passlib", "celery", "httpx", "pydantic-settings"):
        assert removed not in api_requirements, removed
    for name in ("fastapi", "sqlalchemy", "alembic", "bcrypt", "PyJWT"):
        assert name.lower() in api_requirements.lower(), name


def test_v1_lockfiles_and_sbom_are_published():
    for directory in (
        SERVICES / "api-gateway",
        SERVICES / "polyglot-analyzer",
        *[SERVICES / "analyzers" / lang for lang in ("python", "javascript", "csharp", "go", "java")],
    ):
        lock = directory / "requirements.lock"
        assert lock.exists(), lock
        text = lock.read_text(encoding="utf-8")
        assert "==8.2.1" in text
        assert "--hash=sha256:" in text
        dockerfile = directory / "Dockerfile.dev"
        if dockerfile.exists() and directory.name in {"api-gateway", "python", "javascript", "csharp", "polyglot-analyzer"}:
            build = dockerfile.read_text(encoding="utf-8")
            assert "requirements.lock" in build
            assert "--require-hashes" in build
    sbom = SERVICES / "v1-sbom.cdx.json"
    assert sbom.exists()
    import json

    document = json.loads(sbom.read_text(encoding="utf-8"))
    names = {component["name"] for component in document["components"]}
    assert {"fastapi", "sqlalchemy", "redis", "pyjwt", "bcrypt", "networkx"} <= names
    assert document["bomFormat"] == "CycloneDX"
    assert len(document["components"]) >= 30


def test_alembic_migrations_own_schema_and_indexes():
    api = SERVICES / "api-gateway"
    main = (api / "main.py").read_text(encoding="utf-8")
    assert "init_database()" not in main
    assert "create_all" not in main
    database = (api / "database.py").read_text(encoding="utf-8")
    assert "create_all" not in database
    init_db = (api / "init_db.py").read_text(encoding="utf-8")
    assert "create_all" not in init_db
    assert "command.upgrade" in init_db
    assert (api / "alembic.ini").exists()
    assert (api / "migrations" / "env.py").exists()
    versions = sorted((api / "migrations" / "versions").glob("*.py"))
    assert len(versions) >= 1
    migration_source = "\n".join(path.read_text(encoding="utf-8") for path in versions)
    for table in (
        "users",
        "repositories",
        "analysis_jobs",
        "analysis_results",
        "dependencies",
        "polyglot_dependencies",
    ):
        assert f'op.create_table(\n        "{table}"' in migration_source, table
    for index in (
        "ix_repositories_user_id",
        "ix_analysis_jobs_repository_id",
        "ix_analysis_jobs_status",
        "ix_analysis_results_job_id",
        "ix_dependencies_job_id",
        "ix_polyglot_dependencies_job_id",
    ):
        assert index in migration_source, index
    # No old-style import-time table creation in init_db.
    init_ast = ast.parse(init_db)
    assert not any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "create_all"
        for node in ast.walk(init_ast)
    )


def test_shared_worker_wiring_uses_per_language_queues_and_safe_clone():
    for path in [
        SERVICES / "analyzers" / "python" / "worker.py",
        SERVICES / "analyzers" / "javascript" / "worker.py",
        SERVICES / "analyzers" / "csharp" / "worker.py",
        SERVICES / "polyglot-analyzer" / "worker.py",
    ]:
        source = path.read_text(encoding="utf-8")
        ast.parse(source, filename=str(path))
        assert "run_consumer" in source, path
        assert "complete_component" in source, path
        assert "clone_repository" in source, path
        assert "analysis_queue" not in source or "queue_name" in source, path
        assert "does not require" not in source, f"{path} still drops jobs from the wrong worker"
        assert "from git import Repo" not in source, f"{path} bypasses the safe clone helper"
        assert "subprocess" not in source, f"{path} imports subprocess"


if __name__ == "__main__":
    for name in sorted(globals()):
        if name.startswith("test_") and callable(globals()[name]):
            globals()[name]()
    print("legacy v1 hardening/migration policy checks passed")
