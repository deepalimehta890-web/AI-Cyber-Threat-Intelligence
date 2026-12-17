"""Voyage AI embedding client for RAG document indexing and semantic queries."""

import logging
from typing import Any

import voyageai

from app.core.config import get_settings

logger: logging.Logger = logging.getLogger(__name__)


class VoyageEmbeddingError(RuntimeError):
    """Base error for Voyage AI embedding generation."""


class VoyageConfigurationError(VoyageEmbeddingError):
    """Raised when VOYAGE_API_KEY is missing or invalid."""


class VoyageUpstreamError(VoyageEmbeddingError):
    """Raised when Voyage AI API calls fail."""


class VoyageEmbeddingProvider:
    """Generates vector embeddings using the official Voyage AI SDK."""

    def __init__(self, *, client: Any | None = None) -> None:
        self._client: Any | None = client

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        current_settings = get_settings()
        try:
            api_key = current_settings.get_voyage_api_key()
        except ValueError as exc:
            raise VoyageConfigurationError(str(exc)) from None
        return voyageai.Client(api_key=api_key)

    def embed_texts(
        self,
        texts: list[str],
        *,
        input_type: str = "document",
    ) -> list[list[float]]:
        """Generate Voyage AI embeddings for a list of non-empty texts."""
        if not texts:
            return []

        current_settings = get_settings()
        client = self._get_client()
        model_name = current_settings.voyage_embedding_model

        try:
            # Batch in groups of 64 to respect Voyage AI request limits.
            vectors: list[list[float]] = []
            for start in range(0, len(texts), 64):
                batch = texts[start : start + 64]
                result = client.embed(
                    batch,
                    model=model_name,
                    input_type=input_type,
                )
                embeddings = getattr(result, "embeddings", None)
                if not isinstance(embeddings, list) or len(embeddings) != len(batch):
                    raise VoyageUpstreamError(
                        "Voyage AI returned an unexpected embedding payload."
                    )
                vectors.extend([[float(v) for v in vec] for vec in embeddings])
            return vectors
        except VoyageEmbeddingError:
            raise
        except Exception as exc:
            exc_name = type(exc).__name__
            logger.error("Voyage AI embedding failure (%s).", exc_name)
            if "auth" in exc_name.lower() or "401" in str(exc):
                raise VoyageConfigurationError(
                    "Voyage AI authentication failed. Verify VOYAGE_API_KEY configuration."
                ) from None
            raise VoyageUpstreamError(
                "Voyage AI embedding service is temporarily unavailable."
            ) from None

    def embed_query(self, query: str) -> list[float]:
        """Generate a Voyage AI query embedding for semantic retrieval."""
        vectors = self.embed_texts([query], input_type="query")
        return vectors[0]
