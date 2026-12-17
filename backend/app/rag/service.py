"""RAG document ingestion, chunking, Voyage AI embedding, and grounded Q&A service."""

import io
import logging
from pathlib import Path
from typing import Any

from pypdf import PdfReader

from app.core.config import get_settings
from app.llm.claude_service import (
    ClaudeAssistantService,
    ClaudeConfigurationError,
    ClaudeRateLimitError,
    ClaudeUpstreamError,
)
from app.rag.embeddings import VoyageEmbeddingProvider
from app.rag.vector_store import KnowledgeVectorStore
from app.schemas.rag import (
    KnowledgeDocumentResponse,
    RagQueryResponse,
    RetrievedPassage,
)

logger: logging.Logger = logging.getLogger(__name__)

MAX_KB_DOCUMENT_BYTES: int = 10 * 1024 * 1024  # 10 MB
SUPPORTED_KB_EXTENSIONS: frozenset[str] = frozenset({"pdf", "txt", "md"})

_RAG_SYSTEM_PROMPT: str = (
    "You are a defensive Cybersecurity Knowledge Base Assistant. "
    "Answer the user's question ONLY using the approved knowledge-base passages provided. "
    "Cite sources inline using [Document Title, Chunk N]. "
    "If the provided passages do not contain enough information to answer, explicitly say so "
    "and do not invent or extrapolate unsupported claims."
)


class RagDocumentError(ValueError):
    """Raised when an uploaded knowledge base document is invalid or unreadable."""


def extract_document_text(content: bytes, filename: str) -> tuple[str, str]:
    """Safely extract text from an approved PDF, TXT, or MD document."""
    if not content or not content.strip():
        raise RagDocumentError("Uploaded document is empty.")
    if len(content) > MAX_KB_DOCUMENT_BYTES:
        raise RagDocumentError("Uploaded document exceeds the 10 MB size limit.")

    ext = Path(filename.strip()).suffix.lower().lstrip(".")
    if ext not in SUPPORTED_KB_EXTENSIONS:
        raise RagDocumentError(
            "Unsupported document format. Allowed formats: .pdf, .txt, .md."
        )

    if ext == "pdf":
        try:
            reader = PdfReader(io.BytesIO(content))
            pages = [page.extract_text() or "" for page in reader.pages]
        except Exception:
            raise RagDocumentError("Malformed or unreadable PDF document.") from None
        text = "\n\n".join(p.strip() for p in pages if p.strip())
    else:
        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise RagDocumentError(
                "Invalid text encoding; document must be UTF-8 encoded."
            ) from None

    cleaned = text.strip()
    if not cleaned:
        raise RagDocumentError("No readable text could be extracted from the document.")
    return cleaned, ext


def chunk_text(
    text: str,
    *,
    chunk_size: int = 800,
    chunk_overlap: int = 150,
) -> list[str]:
    """Split text into deterministic overlapping chunks preserving word boundaries."""
    normalized = " ".join(text.split())
    if not normalized:
        return []
    if len(normalized) <= chunk_size:
        return [normalized]

    step = max(1, chunk_size - min(chunk_overlap, chunk_size // 2))
    chunks: list[str] = []
    start = 0
    while start < len(normalized):
        end = min(len(normalized), start + chunk_size)
        if end < len(normalized):
            last_space = normalized.rfind(" ", start, end)
            if last_space > start + (chunk_size // 2):
                end = last_space
        piece = normalized[start:end].strip()
        if piece:
            chunks.append(piece)
        if end >= len(normalized):
            break
        start = max(start + 1, end - chunk_overlap)
    return chunks


class RagKnowledgeService:
    """Manages approved document ingestion, Voyage AI embeddings, and Atlas Vector Search."""

    def __init__(
        self,
        *,
        vector_store: KnowledgeVectorStore | None = None,
        embedding_provider: VoyageEmbeddingProvider | None = None,
        claude_service: ClaudeAssistantService | None = None,
    ) -> None:
        self._vector_store: KnowledgeVectorStore = (
            vector_store if vector_store is not None else KnowledgeVectorStore()
        )
        self._embeddings: VoyageEmbeddingProvider = (
            embedding_provider
            if embedding_provider is not None
            else VoyageEmbeddingProvider()
        )
        self._claude: ClaudeAssistantService = (
            claude_service if claude_service is not None else ClaudeAssistantService()
        )

    def ingest_document(
        self,
        *,
        content: bytes,
        filename: str,
        title: str | None = None,
        category: str = "general",
        uploaded_by: str,
    ) -> KnowledgeDocumentResponse:
        """Extract text, chunk, generate Voyage AI embeddings, and store in MongoDB."""
        current_settings = get_settings()
        text, ext = extract_document_text(content, filename)
        chunks = chunk_text(
            text,
            chunk_size=current_settings.rag_chunk_size,
            chunk_overlap=current_settings.rag_chunk_overlap,
        )
        if not chunks:
            raise RagDocumentError("Document produced zero text chunks.")

        vectors = self._embeddings.embed_texts(chunks, input_type="document")
        resolved_title = (title or "").strip() or Path(filename).stem

        return self._vector_store.store_document_and_chunks(
            title=resolved_title,
            filename=Path(filename).name,
            file_type=ext,
            category=category.strip() or "general",
            chunks=chunks,
            embeddings=vectors,
            embedding_model=current_settings.voyage_embedding_model,
            uploaded_by=uploaded_by,
        )

    def list_documents(self) -> list[KnowledgeDocumentResponse]:
        """List stored approved knowledge base documents."""
        return self._vector_store.list_documents()

    def delete_document(self, document_id: str) -> bool:
        """Delete a document and its embedded chunks."""
        return self._vector_store.delete_document(document_id)

    def retrieve(
        self,
        *,
        question: str,
        top_k: int = 4,
        min_score: float = 0.35,
        category: str | None = None,
    ) -> list[RetrievedPassage]:
        """Embed a query via Voyage AI and filter Atlas Vector Search passages by score."""
        query_vector = self._embeddings.embed_query(question.strip())
        raw_passages = self._vector_store.semantic_search(
            query_vector=query_vector,
            top_k=top_k,
            category=category,
        )
        return [p for p in raw_passages if p.score >= min_score]

    def query(
        self,
        *,
        question: str,
        top_k: int = 4,
        min_score: float = 0.35,
        category: str | None = None,
        include_ai_answer: bool = True,
    ) -> RagQueryResponse:
        """Answer a cybersecurity question strictly grounded in retrieved passages."""
        current_settings = get_settings()
        passages = self.retrieve(
            question=question,
            top_k=top_k,
            min_score=min_score,
            category=category,
        )

        if not passages:
            return RagQueryResponse(
                question=question,
                grounded=False,
                answer=None,
                sources=[],
                note=(
                    "No relevant approved knowledge-base passages met the similarity threshold; "
                    "cannot provide a grounded answer without supporting context."
                ),
                vector_index_name=current_settings.rag_vector_index_name,
            )

        if not include_ai_answer:
            return RagQueryResponse(
                question=question,
                grounded=True,
                answer=None,
                sources=passages,
                vector_index_name=current_settings.rag_vector_index_name,
            )

        context_blocks = [
            f"[{p.title}, Chunk {p.chunk_index}] (score={p.score:.3f}):\n{p.content}"
            for p in passages
        ]
        user_prompt = (
            f"Question: {question.strip()}\n\n"
            "Approved Knowledge Base Passages:\n\n"
            + "\n\n---\n\n".join(context_blocks)
        )

        try:
            answer, model_used = self._claude._call_claude(
                [{"role": "user", "content": user_prompt}],
                system_prompt=_RAG_SYSTEM_PROMPT,
            )
            return RagQueryResponse(
                question=question,
                grounded=True,
                answer=answer,
                model=model_used,
                sources=passages,
                vector_index_name=current_settings.rag_vector_index_name,
            )
        except (ClaudeConfigurationError, ClaudeRateLimitError, ClaudeUpstreamError) as exc:
            # Return retrieved cited passages cleanly while surfacing exact AI availability note.
            return RagQueryResponse(
                question=question,
                grounded=True,
                answer=None,
                sources=passages,
                note=f"Passages retrieved, but AI synthesis was unavailable: {exc}",
                vector_index_name=current_settings.rag_vector_index_name,
            )
