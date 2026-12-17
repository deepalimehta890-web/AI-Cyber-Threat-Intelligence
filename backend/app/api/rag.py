"""RAG Knowledge Base management and semantic Q&A API endpoints."""

from typing import Annotated, Any

from bson import ObjectId
from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    UploadFile,
    status,
)
from pymongo.database import Database

from app.core.dependencies import (
    require_admin,
    require_analyst,
    require_authenticated_user,
)
from app.database.mongodb import MongoDBConnectionError, get_database
from app.rag.embeddings import (
    VoyageConfigurationError,
    VoyageEmbeddingProvider,
    VoyageUpstreamError,
)
from app.rag.service import (
    MAX_KB_DOCUMENT_BYTES,
    RagDocumentError,
    RagKnowledgeService,
)
from app.rag.vector_store import (
    KnowledgeVectorStore,
    VectorSearchIndexError,
    VectorStoreError,
)
from app.schemas.rag import (
    KnowledgeDocumentResponse,
    RagQueryRequest,
    RagQueryResponse,
)
from app.schemas.user import UserResponse

router: APIRouter = APIRouter(
    prefix="/api/v1/rag",
    tags=["RAG Knowledge Base"],
)


def get_rag_db() -> Database[dict[str, Any]]:
    """Resolve active MongoDB database or raise HTTP 503 if unavailable."""
    try:
        return get_database()
    except MongoDBConnectionError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Knowledge base storage is temporarily unavailable.",
        ) from None


def get_rag_service(
    database: Annotated[Database[dict[str, Any]], Depends(get_rag_db)],
) -> RagKnowledgeService:
    """Provide a RagKnowledgeService backed by MongoDB and Voyage AI."""
    return RagKnowledgeService(
        vector_store=KnowledgeVectorStore(database=database),
        embedding_provider=VoyageEmbeddingProvider(),
    )


@router.post(
    "/documents",
    response_model=KnowledgeDocumentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload and index an approved PDF or text security document",
)
async def upload_knowledge_document(
    current_user: Annotated[UserResponse, Depends(require_analyst)],
    service: Annotated[RagKnowledgeService, Depends(get_rag_service)],
    file: UploadFile = File(..., description="Approved .pdf, .txt, or .md document."),
    title: str | None = Form(default=None),
    category: str = Form(default="general"),
) -> KnowledgeDocumentResponse:
    """Extract text, chunk, embed with Voyage AI, and store in MongoDB."""
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            part = await file.read(1024 * 1024)
            if not part:
                break
            total += len(part)
            if total > MAX_KB_DOCUMENT_BYTES:
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail="Uploaded document exceeds the 10 MB size limit.",
                )
            chunks.append(part)

        return service.ingest_document(
            content=b"".join(chunks),
            filename=file.filename or "document.txt",
            title=title,
            category=category,
            uploaded_by=current_user.email,
        )
    except HTTPException:
        raise
    except RagDocumentError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from None
    except VoyageConfigurationError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from None
    except VoyageUpstreamError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from None
    except VectorStoreError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from None
    finally:
        await file.close()


@router.get(
    "/documents",
    response_model=list[KnowledgeDocumentResponse],
    status_code=status.HTTP_200_OK,
    summary="List indexed knowledge base documents",
)
def list_knowledge_documents(
    _current_user: Annotated[UserResponse, Depends(require_authenticated_user)],
    service: Annotated[RagKnowledgeService, Depends(get_rag_service)],
) -> list[KnowledgeDocumentResponse]:
    """List approved documents stored in the RAG knowledge base."""
    try:
        return service.list_documents()
    except VectorStoreError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from None


def _validate_document_id(document_id: str) -> str:
    """Validate MongoDB ObjectId string format or raise HTTP 400."""
    cleaned: str = document_id.strip()
    if not cleaned or not ObjectId.is_valid(cleaned):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid document ID format.",
        )
    return cleaned


@router.delete(
    "/documents/{document_id}",
    status_code=status.HTTP_200_OK,
    summary="Remove a document and its embeddings (Admin only)",
)
def delete_knowledge_document(
    document_id: str,
    _admin_user: Annotated[UserResponse, Depends(require_admin)],
    service: Annotated[RagKnowledgeService, Depends(get_rag_service)],
) -> dict[str, str]:
    """Delete an indexed knowledge document and its chunks."""
    validated_id = _validate_document_id(document_id)
    try:
        deleted = service.delete_document(validated_id)
    except VectorStoreError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from None

    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Knowledge document not found.",
        )
    return {"status": "deleted", "document_id": validated_id}


@router.post(
    "/query",
    response_model=RagQueryResponse,
    status_code=status.HTTP_200_OK,
    summary="Query the RAG knowledge base with semantic retrieval and citations",
)
def query_knowledge_base(
    payload: RagQueryRequest,
    _current_user: Annotated[UserResponse, Depends(require_authenticated_user)],
    service: Annotated[RagKnowledgeService, Depends(get_rag_service)],
) -> RagQueryResponse:
    """Embed query via Voyage AI, retrieve Atlas Vector Search chunks, and answer safely."""
    try:
        return service.query(
            question=payload.question,
            top_k=payload.top_k,
            min_score=payload.min_score,
            category=payload.category,
            include_ai_answer=payload.include_ai_answer,
        )
    except VoyageConfigurationError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from None
    except VoyageUpstreamError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from None
    except VectorSearchIndexError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from None
    except VectorStoreError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from None
