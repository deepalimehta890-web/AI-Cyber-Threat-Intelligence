"""Data intelligence and Plotly-compatible security analytics API endpoints."""

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pymongo.database import Database

from app.analytics.engine import AnalyticsEngine
from app.core.dependencies import require_authenticated_user
from app.database.log_repository import LogStorageError, SecurityLogRepository
from app.database.mongodb import MongoDBConnectionError, get_database
from app.database.threat_repository import ThreatRepository, ThreatRepositoryError
from app.schemas.analytics import AnalyticsOverviewResponse, TimeBucketInterval
from app.schemas.user import UserResponse

router: APIRouter = APIRouter(
    prefix="/api/v1/analytics",
    tags=["Analytics"],
)


def get_analytics_db() -> Database[dict[str, Any]]:
    """Resolve active MongoDB database or raise HTTP 503 if unavailable."""
    try:
        return get_database()
    except MongoDBConnectionError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Analytics service is temporarily unavailable.",
        ) from None


def get_analytics_engine(
    database: Annotated[Database[dict[str, Any]], Depends(get_analytics_db)],
) -> AnalyticsEngine:
    """Provide an AnalyticsEngine backed by MongoDB log and threat repositories."""
    return AnalyticsEngine(
        log_repository=SecurityLogRepository(database=database),
        threat_repository=ThreatRepository(database=database),
    )


@router.get(
    "/overview",
    response_model=AnalyticsOverviewResponse,
    status_code=status.HTTP_200_OK,
    summary="Compute real-time security analytics and Plotly chart payloads",
)
def get_analytics_overview(
    _current_user: Annotated[UserResponse, Depends(require_authenticated_user)],
    engine: Annotated[AnalyticsEngine, Depends(get_analytics_engine)],
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    interval: TimeBucketInterval = Query(default=TimeBucketInterval.HOUR),
    limit: int = Query(default=5000, ge=10, le=20000),
) -> AnalyticsOverviewResponse:
    """Aggregate actual stored security logs and threat events into analytics."""
    try:
        return engine.build_overview(
            start_time=start_time,
            end_time=end_time,
            interval=interval,
            limit=limit,
        )
    except (LogStorageError, ThreatRepositoryError):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Analytics service is temporarily unavailable.",
        ) from None
