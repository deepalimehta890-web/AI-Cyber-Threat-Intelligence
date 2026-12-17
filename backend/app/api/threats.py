"""Threat management and detection execution API endpoints."""

import logging
import math
from typing import Annotated, Any

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pymongo.database import Database

from app.core.dependencies import require_analyst, require_authenticated_user
from app.database.log_repository import LogStorageError, SecurityLogRepository
from app.database.mongodb import MongoDBConnectionError, get_database
from app.database.threat_repository import ThreatRepository, ThreatRepositoryError
from app.detection.engine import ThreatDetectionEngine
from app.schemas.threat import (
    DetectionMethod,
    DetectionRunRequest,
    DetectionRunResult,
    SyntheticEvaluationReport,
    ThreatDetailResponse,
    ThreatEventResponse,
    ThreatListResponse,
    ThreatSeverity,
    ThreatStatisticsResponse,
    ThreatStatus,
    ThreatStatusUpdateRequest,
)
from app.schemas.user import UserResponse

logger: logging.Logger = logging.getLogger(__name__)

router: APIRouter = APIRouter(
    prefix="/api/v1/threats",
    tags=["Threats"],
)


def get_threat_db() -> Database[dict[str, Any]]:
    """Resolve active MongoDB database or raise HTTP 503 if unavailable."""
    try:
        return get_database()
    except MongoDBConnectionError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Threat service is temporarily unavailable.",
        ) from None


def get_threat_repository(
    database: Annotated[Database[dict[str, Any]], Depends(get_threat_db)],
) -> ThreatRepository:
    """Provide a ThreatRepository bound to the active MongoDB database."""
    return ThreatRepository(database=database)


def get_threat_log_repository(
    database: Annotated[Database[dict[str, Any]], Depends(get_threat_db)],
) -> SecurityLogRepository:
    """Provide a SecurityLogRepository bound to the active MongoDB database."""
    return SecurityLogRepository(database=database)


def get_detection_engine(
    log_repository: Annotated[SecurityLogRepository, Depends(get_threat_log_repository)],
    threat_repository: Annotated[ThreatRepository, Depends(get_threat_repository)],
) -> ThreatDetectionEngine:
    """Provide the coordinated ThreatDetectionEngine."""
    return ThreatDetectionEngine(
        log_repository=log_repository,
        threat_repository=threat_repository,
    )


def _validate_threat_id(threat_id: str) -> str:
    cleaned = threat_id.strip()
    if not cleaned or not ObjectId.is_valid(cleaned):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid threat ID format.",
        )
    return cleaned


@router.get(
    "",
    response_model=ThreatListResponse,
    status_code=status.HTTP_200_OK,
    summary="List detected threat events with filtering and pagination",
)
def list_threats(
    _current_user: Annotated[UserResponse, Depends(require_authenticated_user)],
    threat_repository: Annotated[ThreatRepository, Depends(get_threat_repository)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    severity: ThreatSeverity | None = Query(default=None),
    status_filter: ThreatStatus | None = Query(default=None, alias="status"),
    threat_type: str | None = Query(default=None),
    detection_method: DetectionMethod | None = Query(default=None),
    search: str | None = Query(default=None, max_length=120),
) -> ThreatListResponse:
    """Return paginated and filtered threat events."""
    try:
        items, total = threat_repository.list_threats(
            page=page,
            page_size=page_size,
            severity=severity,
            status=status_filter,
            threat_type=threat_type,
            detection_method=detection_method,
            search=search,
        )
    except ThreatRepositoryError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Threat service is temporarily unavailable.",
        ) from None

    total_pages = math.ceil(total / page_size) if total > 0 else 0
    return ThreatListResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get(
    "/stats",
    response_model=ThreatStatisticsResponse,
    status_code=status.HTTP_200_OK,
    summary="Get threat statistics by severity, status, type, and method",
)
def get_threat_statistics(
    _current_user: Annotated[UserResponse, Depends(require_authenticated_user)],
    threat_repository: Annotated[ThreatRepository, Depends(get_threat_repository)],
) -> ThreatStatisticsResponse:
    """Return aggregated threat statistics."""
    try:
        return threat_repository.get_statistics()
    except ThreatRepositoryError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Threat service is temporarily unavailable.",
        ) from None


@router.post(
    "/detect",
    response_model=DetectionRunResult,
    status_code=status.HTTP_200_OK,
    summary="Trigger rule-based and ML threat detection on stored logs",
)
def trigger_detection(
    current_user: Annotated[UserResponse, Depends(require_analyst)],
    engine: Annotated[ThreatDetectionEngine, Depends(get_detection_engine)],
    payload: DetectionRunRequest | None = None,
) -> DetectionRunResult:
    """Execute threat detection across stored security logs and persist new threats."""
    try:
        return engine.run_detection(payload, actor=current_user.email)
    except (ThreatRepositoryError, LogStorageError):
        logger.error("Threat detection aborted due to database error.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Threat detection service is temporarily unavailable.",
        ) from None


@router.post(
    "/ml/evaluate",
    response_model=SyntheticEvaluationReport,
    status_code=status.HTTP_200_OK,
    summary="Evaluate Isolation Forest anomaly detector on labelled synthetic data",
)
def evaluate_ml_detector(
    _current_user: Annotated[UserResponse, Depends(require_analyst)],
    engine: Annotated[ThreatDetectionEngine, Depends(get_detection_engine)],
) -> SyntheticEvaluationReport:
    """Run deterministic labelled synthetic dataset evaluation for Isolation Forest."""
    try:
        return engine.evaluate_ml_synthetic()
    except Exception as exc:
        logger.error("ML synthetic evaluation failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to complete synthetic ML model evaluation.",
        ) from None


@router.get(
    "/{threat_id}",
    response_model=ThreatDetailResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve threat event details, history, and related logs",
)
def get_threat_details(
    threat_id: str,
    _current_user: Annotated[UserResponse, Depends(require_authenticated_user)],
    threat_repository: Annotated[ThreatRepository, Depends(get_threat_repository)],
    log_repository: Annotated[SecurityLogRepository, Depends(get_threat_log_repository)],
) -> ThreatDetailResponse:
    """Return full threat details along with resolved related security logs."""
    validated_id = _validate_threat_id(threat_id)
    try:
        threat = threat_repository.get_by_id(validated_id)
        if threat is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Threat event not found.",
            )
        related_logs = log_repository.get_logs_by_ids(threat.related_log_ids)
    except HTTPException:
        raise
    except (ThreatRepositoryError, LogStorageError):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Threat service is temporarily unavailable.",
        ) from None

    return ThreatDetailResponse(threat=threat, related_logs=related_logs)


@router.patch(
    "/{threat_id}/status",
    response_model=ThreatEventResponse,
    status_code=status.HTTP_200_OK,
    summary="Update threat event workflow status",
)
def update_threat_status(
    threat_id: str,
    payload: ThreatStatusUpdateRequest,
    current_user: Annotated[UserResponse, Depends(require_analyst)],
    threat_repository: Annotated[ThreatRepository, Depends(get_threat_repository)],
) -> ThreatEventResponse:
    """Update a threat's status and append an audit trail entry."""
    validated_id = _validate_threat_id(threat_id)
    try:
        updated = threat_repository.update_status(
            validated_id,
            payload.status,
            actor=current_user.email,
            note=payload.note,
        )
    except ThreatRepositoryError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Threat service is temporarily unavailable.",
        ) from None

    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat event not found.",
        )
    return updated
