"""RAG Knowledge Base package (Voyage AI embeddings + MongoDB Atlas Vector Search)."""

from app.rag.embeddings import (
    VoyageConfigurationError,
    VoyageEmbeddingError,
    VoyageEmbeddingProvider,
    VoyageUpstreamError,
)
from app.rag.service import (
    MAX_KB_DOCUMENT_BYTES,
    RagDocumentError,
    RagKnowledgeService,
    chunk_text,
    extract_document_text,
)
from app.rag.vector_store import (
    KnowledgeVectorStore,
    VectorSearchIndexError,
    VectorStoreError,
)

__all__ = [
    "KnowledgeVectorStore",
    "MAX_KB_DOCUMENT_BYTES",
    "RagDocumentError",
    "RagKnowledgeService",
    "VectorSearchIndexError",
    "VectorStoreError",
    "VoyageConfigurationError",
    "VoyageEmbeddingError",
    "VoyageEmbeddingProvider",
    "VoyageUpstreamError",
    "chunk_text",
    "extract_document_text",
]
