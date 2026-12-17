"""MongoDB Atlas Vector Search repository for knowledge documents and chunks."""

from datetime import datetime, timezone
import logging
from typing import Any

from bson import ObjectId
from pymongo import DESCENDING
from pymongo.collection import Collection
from pymongo.database import Database
from pymongo.errors import OperationFailure, PyMongoError

from app.core.config import get_settings
from app.database.mongodb import MongoDBConnectionError, get_database
from app.schemas.rag import KnowledgeDocumentResponse, RetrievedPassage

logger: logging.Logger = logging.getLogger(__name__)

KNOWLEDGE_DOCUMENTS_COLLECTION: str = "knowledge_documents"
KNOWLEDGE_CHUNKS_COLLECTION: str = "knowledge_chunks"


class VectorStoreError(RuntimeError):
    """Base error for RAG MongoDB storage and vector search."""


class VectorSearchIndexError(VectorStoreError):
    """Raised when MongoDB Atlas Vector Search index is missing or misconfigured."""


class KnowledgeVectorStore:
    """Stores knowledge documents/chunks and queries MongoDB Atlas Vector Search."""

    def __init__(self, database: Database[dict[str, Any]] | None = None) -> None:
        self._database: Database[dict[str, Any]] | None = database

    def _get_db(self) -> Database[dict[str, Any]]:
        try:
            return self._database if self._database is not None else get_database()
        except MongoDBConnectionError:
            raise VectorStoreError("MongoDB database is unavailable.") from None

    @property
    def _docs_collection(self) -> Collection[dict[str, Any]]:
        return self._get_db()[KNOWLEDGE_DOCUMENTS_COLLECTION]

    @property
    def _chunks_collection(self) -> Collection[dict[str, Any]]:
        return self._get_db()[KNOWLEDGE_CHUNKS_COLLECTION]

    @staticmethod
    def _to_doc_response(doc: dict[str, Any]) -> KnowledgeDocumentResponse:
        created = doc["created_at"]
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        return KnowledgeDocumentResponse.model_validate(
            {
                "id": str(doc["_id"]),
                "title": doc["title"],
                "filename": doc["filename"],
                "file_type": doc["file_type"],
                "category": doc["category"],
                "chunk_count": doc["chunk_count"],
                "embedding_model": doc["embedding_model"],
                "uploaded_by": doc["uploaded_by"],
                "created_at": created,
            }
        )

    def store_document_and_chunks(
        self,
        *,
        title: str,
        filename: str,
        file_type: str,
        category: str,
        chunks: list[str],
        embeddings: list[list[float]],
        embedding_model: str,
        uploaded_by: str,
    ) -> KnowledgeDocumentResponse:
        """Persist document metadata and embedded chunks into MongoDB."""
        now = datetime.now(timezone.utc)
        doc_payload: dict[str, Any] = {
            "title": title,
            "filename": filename,
            "file_type": file_type,
            "category": category,
            "chunk_count": len(chunks),
            "embedding_model": embedding_model,
            "uploaded_by": uploaded_by,
            "created_at": now,
        }

        try:
            doc_res = self._docs_collection.insert_one(doc_payload)
            document_id = str(doc_res.inserted_id)

            chunk_docs = [
                {
                    "document_id": document_id,
                    "title": title,
                    "filename": filename,
                    "category": category,
                    "chunk_index": idx,
                    "content": chunk_text,
                    "embedding": embedding,
                    "created_at": now,
                }
                for idx, (chunk_text, embedding) in enumerate(zip(chunks, embeddings))
            ]
            if chunk_docs:
                self._chunks_collection.insert_many(chunk_docs, ordered=True)

            doc_payload["_id"] = doc_res.inserted_id
            return self._to_doc_response(doc_payload)
        except PyMongoError as exc:
            logger.error("Failed to store knowledge document (%s).", type(exc).__name__)
            raise VectorStoreError("Failed to store knowledge base document.") from None

    def list_documents(self, *, limit: int = 100) -> list[KnowledgeDocumentResponse]:
        """List uploaded knowledge base documents."""
        try:
            cursor = (
                self._docs_collection.find({})
                .sort("created_at", DESCENDING)
                .limit(limit)
            )
            return [self._to_doc_response(doc) for doc in cursor]
        except PyMongoError as exc:
            logger.error("Failed to list knowledge documents (%s).", type(exc).__name__)
            raise VectorStoreError("Failed to list knowledge documents.") from None

    def delete_document(self, document_id: str) -> bool:
        """Delete a knowledge document and all of its embedded chunks."""
        cleaned = document_id.strip()
        if not cleaned or not ObjectId.is_valid(cleaned):
            return False
        try:
            res = self._docs_collection.delete_one({"_id": ObjectId(cleaned)})
            self._chunks_collection.delete_many({"document_id": cleaned})
            return res.deleted_count > 0
        except PyMongoError as exc:
            logger.error("Failed to delete knowledge document (%s).", type(exc).__name__)
            raise VectorStoreError("Failed to delete knowledge document.") from None

    def semantic_search(
        self,
        *,
        query_vector: list[float],
        top_k: int = 4,
        category: str | None = None,
    ) -> list[RetrievedPassage]:
        """Execute MongoDB Atlas `$vectorSearch` over `knowledge_chunks`."""
        current_settings = get_settings()
        index_name = current_settings.rag_vector_index_name

        vector_stage: dict[str, Any] = {
            "$vectorSearch": {
                "index": index_name,
                "path": "embedding",
                "queryVector": query_vector,
                "numCandidates": max(top_k * 10, 40),
                "limit": top_k,
            }
        }
        if category and category.strip():
            vector_stage["$vectorSearch"]["filter"] = {"category": category.strip()}

        pipeline: list[dict[str, Any]] = [
            vector_stage,
            {
                "$project": {
                    "_id": 0,
                    "document_id": 1,
                    "title": 1,
                    "filename": 1,
                    "category": 1,
                    "chunk_index": 1,
                    "content": 1,
                    "score": {"$meta": "vectorSearchScore"},
                }
            },
        ]

        try:
            results = list(self._chunks_collection.aggregate(pipeline))
        except OperationFailure:
            logger.error(
                "MongoDB Atlas Vector Search failed for index '%s'.",
                index_name,
            )
            raise VectorSearchIndexError(
                f"MongoDB Atlas Vector Search index '{index_name}' is unavailable or not configured. "
                "Create the Atlas Vector Search index as documented in docs/atlas_vector_search.md."
            ) from None
        except PyMongoError as exc:
            logger.error("Vector search query failed (%s).", type(exc).__name__)
            raise VectorStoreError("Semantic search query failed.") from None

        passages: list[RetrievedPassage] = []
        for row in results:
            passages.append(
                RetrievedPassage(
                    document_id=str(row.get("document_id", "")),
                    title=str(row.get("title", "Untitled")),
                    filename=str(row.get("filename", "")),
                    category=str(row.get("category", "general")),
                    chunk_index=int(row.get("chunk_index", 0)),
                    score=round(float(row.get("score", 0.0)), 4),
                    content=str(row.get("content", "")),
                )
            )
        return passages
