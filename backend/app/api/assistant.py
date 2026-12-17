"""Claude AI Security Assistant API endpoints."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, status
from pymongo.database import Database

from app.core.dependencies import require_analyst, require_authenticated_user
from app.database.mongodb import MongoDBConnectionError, get_database
from app.llm.claude_service import (
    ClaudeAssistantService,
    ClaudeConfigurationError,
    ClaudeDatabaseError,
    ClaudeRateLimitError,
    ClaudeUpstreamError,
)
from app.schemas.assistant import (
    AssistantChatRequest,
    AssistantChatResponse,
    AssistantExplainLogsRequest,
    ConversationDetailResponse,
    ConversationSummary,
)
from app.schemas.user import UserResponse

router: APIRouter = APIRouter(
    prefix="/api/v1/assistant",
    tags=["AI Assistant"],
)


def get_assistant_db() -> Database[dict[str, Any]]:
    """Resolve active MongoDB database or raise HTTP 503 if unavailable."""
    try:
        return get_database()
    except MongoDBConnectionError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Assistant database is temporarily unavailable.",
        ) from None


def get_assistant_service(
    database: Annotated[Database[dict[str, Any]], Depends(get_assistant_db)],
) -> ClaudeAssistantService:
    """Provide a ClaudeAssistantService bound to the active MongoDB database."""
    return ClaudeAssistantService(database=database)


def _handle_claude_errors(exc: Exception) -> HTTPException:
    if isinstance(exc, ClaudeConfigurationError):
        return HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        )
    if isinstance(exc, ClaudeRateLimitError):
        return HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
        )
    if isinstance(exc, ClaudeDatabaseError):
        return HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        )
    if isinstance(exc, ClaudeUpstreamError):
        return HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        )
    return HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="Unable to process assistant request.",
    )


@router.post(
    "/chat",
    response_model=AssistantChatResponse,
    status_code=status.HTTP_200_OK,
    summary="Chat with Claude AI Security Assistant",
)
def chat_with_assistant(
    payload: AssistantChatRequest,
    current_user: Annotated[UserResponse, Depends(require_authenticated_user)],
    service: Annotated[ClaudeAssistantService, Depends(get_assistant_service)],
) -> AssistantChatResponse:
    """Answer defensive cybersecurity questions with optional threat/log context."""
    try:
        return service.chat(
            user_id=current_user.id,
            message=payload.message,
            conversation_id=payload.conversation_id,
            threat_id=payload.threat_id,
            log_ids=payload.log_ids,
        )
    except (
        ClaudeConfigurationError,
        ClaudeRateLimitError,
        ClaudeDatabaseError,
        ClaudeUpstreamError,
    ) as exc:
        raise _handle_claude_errors(exc) from None


@router.post(
    "/explain-threat/{threat_id}",
    response_model=AssistantChatResponse,
    status_code=status.HTTP_200_OK,
    summary="Explain a detected threat event using Claude AI",
)
def explain_threat(
    threat_id: str,
    current_user: Annotated[UserResponse, Depends(require_analyst)],
    service: Annotated[ClaudeAssistantService, Depends(get_assistant_service)],
    conversation_id: str | None = None,
) -> AssistantChatResponse:
    """Analyze a specific threat event and return evidence-grounded explanations."""
    try:
        return service.explain_threat(
            user_id=current_user.id,
            threat_id=threat_id,
            conversation_id=conversation_id,
        )
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat event not found.",
        ) from None
    except (
        ClaudeConfigurationError,
        ClaudeRateLimitError,
        ClaudeDatabaseError,
        ClaudeUpstreamError,
    ) as exc:
        raise _handle_claude_errors(exc) from None


@router.post(
    "/explain-logs",
    response_model=AssistantChatResponse,
    status_code=status.HTTP_200_OK,
    summary="Explain suspicious patterns across selected security logs",
)
def explain_logs(
    payload: AssistantExplainLogsRequest,
    current_user: Annotated[UserResponse, Depends(require_analyst)],
    service: Annotated[ClaudeAssistantService, Depends(get_assistant_service)],
) -> AssistantChatResponse:
    """Explain selected security log records using Claude AI."""
    try:
        return service.explain_logs(
            user_id=current_user.id,
            log_ids=payload.log_ids,
            question=payload.question,
            conversation_id=payload.conversation_id,
        )
    except (
        ClaudeConfigurationError,
        ClaudeRateLimitError,
        ClaudeDatabaseError,
        ClaudeUpstreamError,
    ) as exc:
        raise _handle_claude_errors(exc) from None


@router.get(
    "/conversations",
    response_model=list[ConversationSummary],
    status_code=status.HTTP_200_OK,
    summary="List user conversation history",
)
def list_conversations(
    current_user: Annotated[UserResponse, Depends(require_authenticated_user)],
    service: Annotated[ClaudeAssistantService, Depends(get_assistant_service)],
) -> list[ConversationSummary]:
    """List recent AI Security Assistant conversations for the current user."""
    try:
        return service.list_conversations(current_user.id)
    except ClaudeDatabaseError as exc:
        raise _handle_claude_errors(exc) from None


@router.get(
    "/conversations/{conversation_id}",
    response_model=ConversationDetailResponse,
    status_code=status.HTTP_200_OK,
    summary="Get full conversation history by ID",
)
def get_conversation(
    conversation_id: str,
    current_user: Annotated[UserResponse, Depends(require_authenticated_user)],
    service: Annotated[ClaudeAssistantService, Depends(get_assistant_service)],
) -> ConversationDetailResponse:
    """Retrieve a single conversation history owned by the authenticated user."""
    try:
        conversation = service.get_conversation(current_user.id, conversation_id)
    except ClaudeDatabaseError as exc:
        raise _handle_claude_errors(exc) from None

    if conversation is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Conversation not found.",
        )
    return conversation
