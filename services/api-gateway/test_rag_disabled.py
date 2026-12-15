"""Dependency-free check that legacy v1 RAG fails closed and loads no models."""

import asyncio
import importlib.util
import sys
from pathlib import Path

RAG_PATH = Path(__file__).with_name("rag.py")


def load_rag():
    sys.modules.pop("rag", None)
    spec = importlib.util.spec_from_file_location("rag", RAG_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RagDisabledTests:
    def test_rag_is_disabled_and_raises_without_heavy_dependencies(self):
        rag = load_rag()
        service = rag.RAGService()
        assert service.enabled is False
        try:
            asyncio.run(service.query("anything"))
        except rag.RAGDisabledError as error:
            assert "disabled" in str(error).lower()
        else:
            raise AssertionError("disabled RAG query must raise")
        for forbidden in (
            "chromadb",
            "sentence_transformers",
            "google.generativeai",
        ):
            assert forbidden not in sys.modules, f"unexpected import: {forbidden}"


if __name__ == "__main__":
    test = RagDisabledTests()
    test.test_rag_is_disabled_and_raises_without_heavy_dependencies()
    print("legacy RAG disabled checks passed")
