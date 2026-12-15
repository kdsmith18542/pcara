"""Legacy RAG service — disabled by default.

The v1 implementation previously loaded a local embedding model and called a
hard-coded Gemini model on every request without a provider abstraction,
egress policy or request record. That behavior is intentionally removed from
the legacy compatibility path. No model dependency is imported here and no
source or query data leaves the process. AI access must go through the
provider/egress layer defined by ADR-008 and docs/06 §11.1 in Phase 3.
"""


class RAGDisabledError(RuntimeError):
    """Raised when a caller attempts to use the disabled legacy RAG service."""


class RAGService:
    enabled = False

    def __init__(self):
        self.enabled = False

    async def query(self, query: str, repository=None, user_id: int = None) -> str:
        raise RAGDisabledError(
            "RAG is disabled in the legacy v1 stack: no provider/egress policy "
            "is configured and no source data is sent externally."
        )

    def add_document(self, content: str, metadata: dict, collection_name: str = "public_docs"):
        raise RAGDisabledError("RAG is disabled in the legacy v1 stack.")

    def add_code_analysis_result(
        self,
        repository_id: int,
        analysis_result: dict,
        file_path: str,
        language: str,
    ):
        raise RAGDisabledError("RAG is disabled in the legacy v1 stack.")
