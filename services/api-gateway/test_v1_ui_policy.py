"""Static, dependency-free checks for the legacy v1 UI/config policy."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FRONTEND = ROOT / "frontend" / "src"


def read(path):
    return path.read_text(encoding="utf-8")


def test_api_default_port_matches_legacy_compose():
    api = read(FRONTEND / "services" / "api.js")
    assert "http://localhost:8081" in api
    compose = read(ROOT / "docker-compose.dev.yml")
    assert '"127.0.0.1:8081:8080"' in compose


def test_frontend_has_no_mock_fallbacks_or_unsupported_languages():
    repositories = read(FRONTEND / "pages" / "Repositories.js")
    analysis = read(FRONTEND / "pages" / "Analysis.js")
    dashboard = read(FRONTEND / "pages" / "Dashboard.js")
    assert "Mock data" not in repositories
    assert "Mock data" not in analysis
    for removed in ("value: 'java'", "value: 'go'", "value: 'rust'"):
        assert removed not in repositories
    assert "status: 'completed',\n        progress: 100" not in analysis
    assert "my-python-project" not in dashboard
    assert "files_analyzed: 25" not in analysis


def test_legacy_rag_fails_closed_and_smoke_polls_completion():
    main = read(ROOT / "services" / "api-gateway" / "main.py")
    assert "RAGService()" not in main
    assert "SERVICE_UNAVAILABLE" in main
    assert "RAG is disabled" in main
    requirements = read(ROOT / "services" / "api-gateway" / "requirements.txt")
    for removed in ("google-generativeai", "sentence-transformers", "chromadb"):
        assert removed not in requirements
    smoke = read(ROOT / "test-setup.py")
    assert "def test_analysis_completion" in smoke
    assert "did not complete" in smoke


if __name__ == "__main__":
    for name in list(globals()):
        if name.startswith("test_") and callable(globals()[name]):
            globals()[name]()
    print("legacy UI/config policy checks passed")
