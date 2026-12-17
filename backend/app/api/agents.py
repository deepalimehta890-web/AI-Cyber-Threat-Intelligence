"""AI Investigation Agent API endpoints."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, status
from pymongo.database import Database

from app.agents.investigation_agent import (
    InvestigationAgentService,
    InvestigationDatabaseError,
    InvestigationTargetNotFoundError,
)
from app.core.dependencies import require_analyst, require_authenticated_user
from app.database.mongodb import MongoDBConnectionError, get_database
from app.llm.claude_service import (
    ClaudeConfigurationError,
    ClaudeRateLimitError,
    ClaudeUpstreamError,
)
from app.schemas.agent import InvestigationReportResponse, InvestigationRequest
from app.schemas.user import UserResponse

router: APIRouter = APIRouter(
    prefix="/api/v1/agents",
    tags=["AI Investigation Agent"],
)


def get_agent_db() -> Database[dict[str, Any]]:
    """Resolve active MongoDB database or raise HTTP 503 if unavailable."""
    try:
        return get_database()
    except MongoDBConnectionError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Investigation service is temporarily unavailable.",
        ) from None


def get_investigation_service(
    database: Annotated[Database[dict[str, Any]], Depends(get_agent_db)],
) -> InvestigationAgentService:
    """Provide an InvestigationAgentService bound to the active MongoDB database."""
    return InvestigationAgentService(database=database)


@router.post(
    "/investigate",
    response_model=InvestigationReportResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Run a controlled LangChain + Claude investigation on a threat or incident",
)
def run_investigation(
    payload: InvestigationRequest,
    current_user: Annotated[UserResponse, Depends(require_analyst)],
    service: Annotated[InvestigationAgentService, Depends(get_investigation_service)],
) -> InvestigationReportResponse:
    """Execute read-only evidence gathering and synthesis for a threat or incident."""
    try:
        return service.investigate(
            target_type=payload.target_type,
            target_id=payload.target_id,
            initiated_by=current_user.email,
            analyst_instructions=payload.analyst_instructions,
        )
    except InvestigationTargetNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from None
    except ClaudeConfigurationError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from None
    except ClaudeRateLimitError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
        ) from None
    except ClaudeUpstreamError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from None
    except InvestigationDatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from None


@router.get(
    "/investigations",
    response_model=list[InvestigationReportResponse],
    status_code=status.HTTP_200_OK,
    summary="List historical AI investigation reports",
)
def list_investigations(
    _current_user: Annotated[UserResponse, Depends(require_authenticated_user)],
    service: Annotated[InvestigationAgentService, Depends(get_investigation_service)],
) -> list[InvestigationReportResponse]:
    """Retrieve stored AI investigation reports."""
    try:
        return service.list_investigations()
    except InvestigationDatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from None


@router.get(
    "/investigations/{investigation_id}",
    response_model=InvestigationReportResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve a specific AI investigation report",
)
def get_investigation(
    investigation_id: str,
    _current_user: Annotated[UserResponse, Depends(require_authenticated_user)],
    service: Annotated[InvestigationAgentService, Depends(get_investigation_service)],
) -> InvestigationReportResponse:
    """Fetch an AI investigation report by UUID."""
    try:
        report = service.get_investigation(investigation_id)
    except InvestigationDatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from None

    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Investigation report not found.",
        )
    return report
