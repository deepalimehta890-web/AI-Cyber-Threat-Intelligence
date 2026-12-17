"""Incident management and PDF report generation API endpoints."""

import math
from typing import Annotated, Any

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pymongo.database import Database

from app.agents.investigation_agent import InvestigationAgentService
from app.core.dependencies import require_analyst, require_authenticated_user
from app.database.log_repository import SecurityLogRepository
from app.database.mongodb import MongoDBConnectionError, get_database
from app.database.threat_repository import ThreatRepository
from app.incidents.repository import IncidentRepository, IncidentRepositoryError
from app.reports.pdf_generator import generate_incident_pdf_report
from app.schemas.incident import (
    IncidentCreateRequest,
    IncidentFromThreatRequest,
    IncidentListResponse,
    IncidentNoteCreateRequest,
    IncidentPriority,
    IncidentResponse,
    IncidentSeverity,
    IncidentStatus,
    IncidentUpdateRequest,
)
from app.schemas.user import UserResponse

router: APIRouter = APIRouter(
    prefix="/api/v1/incidents",
    tags=["Incidents"],
)


def get_incidents_db() -> Database[dict[str, Any]]:
    """Resolve active MongoDB database or raise HTTP 503 if unavailable."""
    try:
        return get_database()
    except MongoDBConnectionError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Incident service is temporarily unavailable.",
        ) from None


def get_incident_repository(
    database: Annotated[Database[dict[str, Any]], Depends(get_incidents_db)],
) -> IncidentRepository:
    """Provide an IncidentRepository bound to the active MongoDB database."""
    return IncidentRepository(database=database)


def _validate_object_id(value: str, label: str = "incident") -> str:
    cleaned = value.strip()
    if not cleaned or not ObjectId.is_valid(cleaned):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid {label} ID format.",
        )
    return cleaned


@router.post(
    "",
    response_model=IncidentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Manually create a security incident",
)
def create_incident(
    payload: IncidentCreateRequest,
    current_user: Annotated[UserResponse, Depends(require_analyst)],
    repository: Annotated[IncidentRepository, Depends(get_incident_repository)],
) -> IncidentResponse:
    """Create a new managed security incident."""
    try:
        return repository.create_incident(payload, created_by=current_user.email)
    except IncidentRepositoryError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Incident service is temporarily unavailable.",
        ) from None


@router.post(
    "/from-threat/{threat_id}",
    response_model=IncidentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create an incident from a detected threat event",
)
def create_incident_from_threat(
    threat_id: str,
    current_user: Annotated[UserResponse, Depends(require_analyst)],
    database: Annotated[Database[dict[str, Any]], Depends(get_incidents_db)],
    payload: IncidentFromThreatRequest | None = None,
) -> IncidentResponse:
    """Promote a detected threat event into a tracked incident."""
    validated_tid = _validate_object_id(threat_id, "threat")
    threat = ThreatRepository(database=database).get_by_id(validated_tid)
    if threat is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat event not found.",
        )

    req = payload or IncidentFromThreatRequest()
    try:
        return IncidentRepository(database=database).create_from_threat(
            threat,
            created_by=current_user.email,
            title_override=req.title,
            priority_override=req.priority,
            owner_email=req.owner_email,
            note=req.note,
        )
    except IncidentRepositoryError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Incident service is temporarily unavailable.",
        ) from None


@router.get(
    "",
    response_model=IncidentListResponse,
    status_code=status.HTTP_200_OK,
    summary="List security incidents with filtering and pagination",
)
def list_incidents(
    _current_user: Annotated[UserResponse, Depends(require_authenticated_user)],
    repository: Annotated[IncidentRepository, Depends(get_incident_repository)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    status_filter: IncidentStatus | None = Query(default=None, alias="status"),
    severity: IncidentSeverity | None = Query(default=None),
    priority: IncidentPriority | None = Query(default=None),
    search: str | None = Query(default=None, max_length=120),
) -> IncidentListResponse:
    """Return paginated security incidents."""
    try:
        items, total = repository.list_incidents(
            page=page,
            page_size=page_size,
            status=status_filter,
            severity=severity,
            priority=priority,
            search=search,
        )
    except IncidentRepositoryError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Incident service is temporarily unavailable.",
        ) from None

    total_pages = math.ceil(total / page_size) if total > 0 else 0
    return IncidentListResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get(
    "/{incident_id}",
    response_model=IncidentResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve full incident details, notes, timeline, and audit history",
)
def get_incident(
    incident_id: str,
    _current_user: Annotated[UserResponse, Depends(require_authenticated_user)],
    repository: Annotated[IncidentRepository, Depends(get_incident_repository)],
) -> IncidentResponse:
    """Fetch a single incident by ID."""
    validated_id = _validate_object_id(incident_id)
    try:
        incident = repository.get_by_id(validated_id)
    except IncidentRepositoryError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Incident service is temporarily unavailable.",
        ) from None

    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )
    return incident


@router.patch(
    "/{incident_id}",
    response_model=IncidentResponse,
    status_code=status.HTTP_200_OK,
    summary="Update incident status, severity, priority, ownership, or resolution",
)
def update_incident(
    incident_id: str,
    payload: IncidentUpdateRequest,
    current_user: Annotated[UserResponse, Depends(require_analyst)],
    repository: Annotated[IncidentRepository, Depends(get_incident_repository)],
) -> IncidentResponse:
    """Update or close an incident and append audit history."""
    validated_id = _validate_object_id(incident_id)
    try:
        updated = repository.update_incident(
            validated_id, payload, actor=current_user.email
        )
    except IncidentRepositoryError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Incident service is temporarily unavailable.",
        ) from None

    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )
    return updated


@router.post(
    "/{incident_id}/notes",
    response_model=IncidentResponse,
    status_code=status.HTTP_200_OK,
    summary="Add an analyst note to an incident",
)
def add_incident_note(
    incident_id: str,
    payload: IncidentNoteCreateRequest,
    current_user: Annotated[UserResponse, Depends(require_analyst)],
    repository: Annotated[IncidentRepository, Depends(get_incident_repository)],
) -> IncidentResponse:
    """Append an analyst note and record it in the incident timeline."""
    validated_id = _validate_object_id(incident_id)
    try:
        updated = repository.add_note(
            validated_id, content=payload.content, actor=current_user.email
        )
    except IncidentRepositoryError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Incident service is temporarily unavailable.",
        ) from None

    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )
    return updated


@router.get(
    "/{incident_id}/report.pdf",
    status_code=status.HTTP_200_OK,
    summary="Download formatted PDF report for an incident",
    responses={
        status.HTTP_200_OK: {
            "content": {"application/pdf": {}},
            "description": "Downloadable PDF incident report.",
        }
    },
)
def download_incident_pdf_report(
    incident_id: str,
    _current_user: Annotated[UserResponse, Depends(require_authenticated_user)],
    database: Annotated[Database[dict[str, Any]], Depends(get_incidents_db)],
) -> Response:
    """Generate and return a downloadable PDF incident report."""
    validated_id = _validate_object_id(incident_id)
    incident = IncidentRepository(database=database).get_by_id(validated_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )

    threat_repo = ThreatRepository(database=database)
    threats = [
        t
        for tid in incident.related_threat_ids
        if (t := threat_repo.get_by_id(tid)) is not None
    ]
    logs = SecurityLogRepository(database=database).get_logs_by_ids(
        incident.related_log_ids
    )
    agent_service = InvestigationAgentService(database=database)
    investigations = []
    for inv_id in incident.investigation_ids:
        inv = agent_service.get_investigation(inv_id)
        if inv is not None:
            investigations.append(
                {
                    "investigation_id": inv.investigation_id,
                    "created_at": inv.created_at,
                    "summary": inv.summary,
                    "findings": inv.observed_evidence,
                    "recommended_actions": [
                        a.model_dump() for a in inv.recommended_actions
                    ],
                }
            )

    pdf_bytes = generate_incident_pdf_report(
        incident,
        threats=threats,
        logs=logs,
        investigations=investigations,
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="incident-{validated_id}.pdf"'
        },
    )
