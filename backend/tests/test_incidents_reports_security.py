"""Tests for Module 7 (Incidents), Module 8 (PDF Reports), and Module 11 (Security/Quality)."""

from datetime import datetime, timedelta, timezone
from typing import Any, Iterator
from unittest.mock import MagicMock, patch

from bson import ObjectId
from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from app.api.incidents import get_incidents_db
from app.api.logs import get_log_database
from app.core.config import Settings
from app.core.dependencies import require_analyst, require_authenticated_user
from app.core.rate_limit import rate_limiter
from app.database.mongodb import mongodb_manager
from app.incidents.repository import INCIDENTS_COLLECTION_NAME, IncidentRepository
from app.main import app
from app.reports.pdf_generator import generate_incident_pdf_report
from app.schemas.incident import (
    IncidentCreateRequest,
    IncidentPriority,
    IncidentSeverity,
    IncidentStatus,
    IncidentUpdateRequest,
)
from app.schemas.log import LogSeverity, SecurityLogResponse
from app.schemas.threat import (
    DetectionMethod,
    ThreatEventResponse,
    ThreatSeverity,
    ThreatStatus,
)
from app.schemas.user import UserResponse, UserRole


@pytest.fixture(autouse=True)
def reset_state() -> Iterator[None]:
    app.dependency_overrides.clear()
    rate_limiter.clear()
    yield
    app.dependency_overrides.clear()
    rate_limiter.clear()


def _user(role: UserRole = UserRole.ANALYST) -> UserResponse:
    return UserResponse(
        id=str(ObjectId()),
        name="Sec Analyst",
        email=f"{role.value}@example.com",
        role=role,
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )


def test_incident_repository_lifecycle_from_threat_notes_and_audit() -> None:
    """IncidentRepository supports manual/threat creation, updates, notes, closure, and audit trail."""
    docs: list[dict[str, Any]] = []

    class FakeIncidentColl:
        def insert_one(self, doc: dict[str, Any]) -> MagicMock:
            doc["_id"] = ObjectId()
            docs.append(doc)
            return MagicMock(inserted_id=doc["_id"])

        def find_one(self, query: dict[str, Any]) -> dict[str, Any] | None:
            for d in docs:
                if "_id" in query and d["_id"] == query["_id"]:
                    return d
            return None

        def find_one_and_update(
            self, query: dict[str, Any], update: dict[str, Any], **_kwargs: Any
        ) -> dict[str, Any] | None:
            d = self.find_one(query)
            if d is None:
                return None
            for k, v in update.get("$set", {}).items():
                d[k] = v
            for k, v in update.get("$push", {}).items():
                d.setdefault(k, []).append(v)
            for k, v in update.get("$addToSet", {}).items():
                lst = d.setdefault(k, [])
                if v not in lst:
                    lst.append(v)
            return d

        def count_documents(self, _query: dict[str, Any]) -> int:
            return len(docs)

        def find(self, _query: dict[str, Any]) -> Any:
            class _C:
                def sort(self, *_a: Any) -> "_C":
                    return self

                def skip(self, _n: int) -> "_C":
                    return self

                def limit(self, _n: int) -> list[dict[str, Any]]:
                    return docs

            return _C()

    mock_db = MagicMock()
    mock_db.__getitem__.return_value = FakeIncidentColl()
    repo = IncidentRepository(database=mock_db)

    now = datetime.now(timezone.utc)
    threat = ThreatEventResponse(
        id=str(ObjectId()),
        fingerprint="fp-inc",
        title="SQL Injection Attempt",
        threat_type="sql_injection_indicator",
        detection_method=DetectionMethod.RULE_BASED,
        severity=ThreatSeverity.CRITICAL,
        status=ThreatStatus.OPEN,
        risk_score=92,
        confidence=0.95,
        source_ip="203.0.113.44",
        description="SQLi attempt detected on /login",
        reasons=["UNION SELECT detected"],
        related_log_ids=[str(ObjectId())],
        window_start=now,
        window_end=now + timedelta(minutes=15),
        detected_at=now,
        last_seen=now,
    )

    from_threat = repo.create_from_threat(
        threat,
        created_by="analyst@example.com",
        owner_email="responder@example.com",
        note="Escalated for containment review.",
    )
    assert from_threat.priority == IncidentPriority.P1
    assert from_threat.severity == IncidentSeverity.CRITICAL
    assert from_threat.related_threat_ids == [threat.id]
    assert len(from_threat.notes) == 1

    manual = repo.create_incident(
        IncidentCreateRequest(
            title="Manual Phishing Report",
            description="Reported suspicious internal email.",
            severity=IncidentSeverity.MEDIUM,
            priority=IncidentPriority.P3,
        ),
        created_by="analyst@example.com",
    )
    assert manual.status == IncidentStatus.OPEN

    closed = repo.update_incident(
        from_threat.id,
        IncidentUpdateRequest(
            status=IncidentStatus.CLOSED,
            resolution_summary="Blocked offending signature in WAF.",
        ),
        actor="analyst@example.com",
    )
    assert closed is not None
    assert closed.status == IncidentStatus.CLOSED
    assert closed.closed_at is not None
    assert len(closed.audit_history) >= 3
    assert len(closed.timeline) >= 3

    # owner_email enforces EmailStr validation while normalizing blank strings to None
    with pytest.raises(ValidationError):
        IncidentCreateRequest(
            title="Invalid Owner Incident",
            description="Testing invalid email validation.",
            owner_email="not-an-email",
        )
    with pytest.raises(ValidationError):
        IncidentUpdateRequest(owner_email="bad-owner")
    blank_owner = IncidentUpdateRequest(owner_email="   ")
    assert blank_owner.owner_email is None


def test_pdf_report_generation_valid_pdf_and_missing_data_safe() -> None:
    """generate_incident_pdf_report builds valid PDF bytes even when optional data is absent."""
    now = datetime.now(timezone.utc)
    repo_doc = {
        "_id": ObjectId(),
        "title": "Critical Intrusion",
        "description": "Investigated multi-signal alert.",
        "severity": "critical",
        "priority": "p1",
        "status": "contained",
        "owner_email": None,
        "created_by": "analyst@example.com",
        "related_threat_ids": [],
        "related_log_ids": [],
        "investigation_ids": [],
        "notes": [],
        "timeline": [],
        "audit_history": [],
        "resolution_summary": None,
        "created_at": now,
        "updated_at": now,
        "closed_at": None,
    }
    incident = IncidentRepository._to_response(repo_doc)

    # 1. With missing threats/logs/investigations
    minimal_pdf = generate_incident_pdf_report(incident)
    assert minimal_pdf.startswith(b"%PDF-")
    assert len(minimal_pdf) > 500

    # 2. With full threat, log, and investigation context
    threat = ThreatEventResponse(
        id=str(ObjectId()),
        fingerprint="fp-pdf",
        title="Brute Force",
        threat_type="brute_force_login",
        detection_method=DetectionMethod.RULE_BASED,
        severity=ThreatSeverity.HIGH,
        status=ThreatStatus.OPEN,
        risk_score=85,
        confidence=0.9,
        source_ip="198.51.100.99",
        description="Brute force",
        reasons=["6 failed logins"],
        window_start=now,
        window_end=now + timedelta(minutes=15),
        detected_at=now,
        last_seen=now,
    )
    log = SecurityLogResponse(
        id=str(ObjectId()),
        timestamp=now,
        ingested_at=now,
        source="ssh",
        event_type="auth_failure",
        severity=LogSeverity.HIGH,
        source_ip="198.51.100.99",
        message="Failed login",
        raw_event={"line": "raw"},
    )
    full_pdf = generate_incident_pdf_report(
        incident,
        threats=[threat],
        logs=[log],
        investigations=[
            {
                "investigation_id": "inv-1",
                "created_at": now,
                "summary": "Verified brute force activity.",
                "findings": ["6 failed logins from 198.51.100.99"],
                "recommended_actions": [{"action": "Enforce MFA"}],
            }
        ],
    )
    assert full_pdf.startswith(b"%PDF-")
    assert len(full_pdf) > len(minimal_pdf)


def test_incidents_api_pdf_download_logs_explorer_and_security_headers() -> None:
    """Verify incidents PDF endpoint, logs listing, readiness probe, and security/rate-limit middleware."""
    mock_db = MagicMock()
    inc_oid = ObjectId()
    now = datetime.now(timezone.utc)
    inc_doc = {
        "_id": inc_oid,
        "title": "API Incident",
        "description": "Incident description",
        "severity": "high",
        "priority": "p2",
        "status": "open",
        "owner_email": "analyst@example.com",
        "created_by": "analyst@example.com",
        "related_threat_ids": [],
        "related_log_ids": [],
        "investigation_ids": [],
        "notes": [],
        "timeline": [],
        "audit_history": [],
        "resolution_summary": None,
        "created_at": now,
        "updated_at": now,
        "closed_at": None,
    }

    inc_coll = MagicMock()
    inc_coll.find_one.return_value = inc_doc
    inc_coll.count_documents.return_value = 1
    inc_coll.find.return_value.sort.return_value.skip.return_value.limit.return_value = [inc_doc]

    log_coll = MagicMock()
    log_coll.count_documents.return_value = 0
    log_coll.find.return_value.sort.return_value.skip.return_value.limit.return_value = []

    def _get_coll(name: str) -> Any:
        if name == INCIDENTS_COLLECTION_NAME:
            return inc_coll
        return log_coll

    mock_db.__getitem__.side_effect = _get_coll
    analyst = _user(UserRole.ANALYST)
    app.dependency_overrides[get_incidents_db] = lambda: mock_db
    app.dependency_overrides[get_log_database] = lambda: mock_db
    app.dependency_overrides[require_analyst] = lambda: analyst
    app.dependency_overrides[require_authenticated_user] = lambda: analyst

    with (
        patch.object(mongodb_manager, "connect", return_value=mock_db),
        patch("app.main.ensure_user_indexes"),
        patch("app.main.ensure_platform_indexes"),
        patch.object(mongodb_manager, "close"),
    ):
        client = TestClient(app)

    pdf_res = client.get(f"/api/v1/incidents/{inc_oid}/report.pdf")
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"] == "application/pdf"
    assert pdf_res.content.startswith(b"%PDF-")
    assert pdf_res.headers.get("x-content-type-options") == "nosniff"
    assert pdf_res.headers.get("x-frame-options") == "DENY"
    assert pdf_res.headers.get("cache-control") == "no-store"

    logs_res = client.get("/api/v1/logs?page=1&page_size=10")
    assert logs_res.status_code == 200
    assert logs_res.json()["total"] == 0

    ready_res = client.get("/health/ready")
    assert ready_res.status_code == 200
    assert ready_res.json()["status"] == "degraded"


def test_rate_limiter_enforces_limit_with_429(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SecurityAndRateLimitMiddleware returns HTTP 429 when API request rate exceeds limit."""
    monkeypatch.setattr(
        "app.core.rate_limit.get_settings",
        lambda: Settings(
            _env_file=None,
            rate_limit_enabled=True,
            rate_limit_requests_per_minute=2,
            auth_rate_limit_requests_per_minute=2,
        ),
    )

    mock_db = MagicMock()
    mock_coll = MagicMock()
    mock_coll.count_documents.return_value = 0
    mock_coll.find.return_value.sort.return_value.skip.return_value.limit.return_value = []
    mock_db.__getitem__.return_value = mock_coll

    analyst = _user(UserRole.ANALYST)
    app.dependency_overrides[get_log_database] = lambda: mock_db
    app.dependency_overrides[require_authenticated_user] = lambda: analyst

    with (
        patch.object(mongodb_manager, "connect", return_value=mock_db),
        patch("app.main.ensure_user_indexes"),
        patch("app.main.ensure_platform_indexes"),
        patch.object(mongodb_manager, "close"),
    ):
        client = TestClient(app)

    assert client.get("/api/v1/logs").status_code == 200
    assert client.get("/api/v1/logs").status_code == 200
    blocked = client.get("/api/v1/logs")
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers
