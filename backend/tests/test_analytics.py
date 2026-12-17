"""Tests for Module 3 (Data Intelligence and Analytics)."""

from datetime import datetime, timedelta, timezone
from typing import Iterator
from unittest.mock import MagicMock, patch

from bson import ObjectId
from fastapi.testclient import TestClient
import pytest

from app.analytics.engine import AnalyticsEngine
from app.api.analytics import get_analytics_db
from app.core.dependencies import require_authenticated_user
from app.database.mongodb import mongodb_manager
from app.main import app
from app.schemas.analytics import TimeBucketInterval
from app.schemas.log import LogSeverity, SecurityLogResponse
from app.schemas.threat import (
    DetectionMethod,
    ThreatEventResponse,
    ThreatSeverity,
    ThreatStatus,
)
from app.schemas.user import UserResponse, UserRole


@pytest.fixture(autouse=True)
def clear_overrides() -> Iterator[None]:
    app.dependency_overrides.clear()
    yield
    app.dependency_overrides.clear()


def test_analytics_engine_computes_real_metrics_and_plotly_charts() -> None:
    """AnalyticsEngine computes accurate Pandas/NumPy metrics and Plotly payloads."""
    now = datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc)
    logs = [
        SecurityLogResponse(
            id=str(ObjectId()),
            timestamp=now,
            ingested_at=now,
            source="ssh",
            event_type="auth_failure",
            severity=LogSeverity.HIGH,
            source_ip="203.0.113.10",
            username="root",
            action="login",
            status="401",
            message="Failed login",
            raw_event={"i": 1},
        ),
        SecurityLogResponse(
            id=str(ObjectId()),
            timestamp=now + timedelta(minutes=10),
            ingested_at=now,
            source="ssh",
            event_type="auth_success",
            severity=LogSeverity.INFO,
            source_ip="10.0.0.5",
            username="alice",
            action="login",
            status="200",
            message="Successful login",
            raw_event={"i": 2},
        ),
        SecurityLogResponse(
            id=str(ObjectId()),
            timestamp=now + timedelta(hours=1),
            ingested_at=now,
            source="waf",
            event_type="sql_probe",
            severity=LogSeverity.CRITICAL,
            source_ip="203.0.113.10",
            username="root",
            action="http_get",
            status="403",
            message="SQL injection blocked",
            raw_event={"i": 3},
        ),
    ]
    threats = [
        ThreatEventResponse(
            id=str(ObjectId()),
            fingerprint="fp1",
            title="Brute Force",
            threat_type="brute_force_login",
            detection_method=DetectionMethod.RULE_BASED,
            severity=ThreatSeverity.HIGH,
            status=ThreatStatus.OPEN,
            risk_score=80,
            confidence=0.9,
            source_ip="203.0.113.10",
            description="Brute force",
            window_start=now,
            window_end=now + timedelta(minutes=15),
            detected_at=now,
            last_seen=now,
        ),
        ThreatEventResponse(
            id=str(ObjectId()),
            fingerprint="fp2",
            title="ML Anomaly",
            threat_type="ml_anomaly",
            detection_method=DetectionMethod.ISOLATION_FOREST,
            severity=ThreatSeverity.CRITICAL,
            status=ThreatStatus.RESOLVED,
            risk_score=90,
            confidence=0.85,
            source_ip="203.0.113.10",
            description="Anomaly",
            window_start=now + timedelta(hours=1),
            window_end=now + timedelta(hours=1, minutes=15),
            detected_at=now + timedelta(hours=1),
            last_seen=now + timedelta(hours=1),
        ),
    ]

    log_repo = MagicMock()
    log_repo.fetch_recent_logs.return_value = logs
    threat_repo = MagicMock()
    threat_repo.fetch_recent_threats.return_value = threats

    overview = AnalyticsEngine(log_repo, threat_repo).build_overview(
        interval=TimeBucketInterval.HOUR
    )

    assert overview.total_security_events == 3
    assert overview.total_detected_threats == 2
    assert overview.open_threats == 1
    assert overview.average_threat_risk_score == 85.0
    assert overview.http_status_distribution == {"401": 1, "200": 1, "403": 1}
    assert overview.auth_failure_analysis.total_auth_events == 2
    assert overview.auth_failure_analysis.failed_auth_events == 1
    assert overview.auth_failure_analysis.failure_rate_percent == 50.0
    assert overview.top_suspicious_ips[0].source_ip == "203.0.113.10"
    assert overview.top_suspicious_ips[0].threat_count == 2
    assert overview.detection_method_distribution["rule_based"] == 1
    assert overview.detection_method_distribution["isolation_forest"] == 1
    assert set(overview.charts.keys()) >= {
        "event_trends",
        "threat_trends",
        "anomaly_trends",
        "severity_distribution",
        "event_categories",
        "http_status_distribution",
        "detection_methods",
        "top_suspicious_ips",
    }
    assert len(overview.charts["event_trends"].data[0]["x"]) == 2


def test_analytics_engine_returns_zeros_on_empty_database() -> None:
    """Empty collections return zero metrics rather than fabricated dashboard data."""
    log_repo = MagicMock()
    log_repo.fetch_recent_logs.return_value = []
    threat_repo = MagicMock()
    threat_repo.fetch_recent_threats.return_value = []

    overview = AnalyticsEngine(log_repo, threat_repo).build_overview()
    assert overview.total_security_events == 0
    assert overview.total_detected_threats == 0
    assert overview.open_threats == 0
    assert overview.average_threat_risk_score == 0.0
    assert overview.top_suspicious_ips == []


def test_analytics_overview_endpoint() -> None:
    """GET /api/v1/analytics/overview returns computed analytics for authenticated users."""
    mock_db = MagicMock()
    mock_coll = MagicMock()
    mock_coll.find.return_value.sort.return_value.limit.return_value = []
    mock_db.__getitem__.return_value = mock_coll

    viewer = UserResponse(
        id=str(ObjectId()),
        name="Viewer",
        email="viewer@example.com",
        role=UserRole.VIEWER,
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )
    app.dependency_overrides[get_analytics_db] = lambda: mock_db
    app.dependency_overrides[require_authenticated_user] = lambda: viewer

    with (
        patch.object(mongodb_manager, "connect", return_value=mock_db),
        patch("app.main.ensure_user_indexes"),
        patch("app.main.ensure_platform_indexes"),
        patch.object(mongodb_manager, "close"),
    ):
        client = TestClient(app)

    res = client.get("/api/v1/analytics/overview?interval=day")
    assert res.status_code == 200
    assert res.json()["interval"] == "day"
    assert res.json()["total_security_events"] == 0
