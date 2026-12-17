"""Pydantic v2 schemas for the RAG Knowledge Base and Atlas Vector Search."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class KnowledgeDocumentResponse(BaseModel):
    """Metadata for an approved cybersecurity reference document."""

    model_config = ConfigDict(from_attributes=True, extra="ignore")

    id: str
    title: str
    filename: str
    file_type: str
    category: str
    chunk_count: int
    embedding_model: str
    uploaded_by: str
    created_at: datetime


class RetrievedPassage(BaseModel):
    """Single retrieved knowledge chunk with similarity score and citation metadata."""

    model_config = ConfigDict(extra="forbid")

    document_id: str
    title: str
    filename: str
    category: str
    chunk_index: int
    score: float
    content: str


class RagQueryRequest(BaseModel):
    """Query payload for semantic retrieval and grounded cybersecurity Q&A."""

    model_config = ConfigDict(extra="forbid")

    question: str = Field(..., min_length=2, max_length=2000)
    top_k: int = Field(default=4, ge=1, le=10)
    min_score: float = Field(default=0.35, ge=0.0, le=1.0)
    category: str | None = Field(default=None, max_length=80)
    include_ai_answer: bool = True


class RagQueryResponse(BaseModel):
    """Grounded RAG response with retrieved source references and optional Claude answer."""

    model_config = ConfigDict(extra="forbid")

    question: str
    grounded: bool
    answer: str | None = None
    model: str | None = None
    sources: list[RetrievedPassage] = Field(default_factory=list)
    note: str | None = None
    vector_index_name: str
    metadata: dict[str, Any] = Field(default_factory=dict)
