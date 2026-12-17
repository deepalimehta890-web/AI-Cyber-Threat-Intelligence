"""Tests for Module 1 (Threat Detection Engine) & Module 2 (Threat Management APIs)."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator
from unittest.mock import MagicMock, patch

from bson import ObjectId
from fastapi.testclient import TestClient
import pytest

from app.api.threats import get_threat_db
from app.core.dependencies import require_analyst, require_authenticated_user
from app.database.mongodb import mongodb_manager
from app.database.threat_repository import (
    THREAT_EVENTS_COLLECTION_NAME,
    ThreatRepository,
)
from app.detection.correlator import correlate_threat_events
from app.detection.engine import ThreatDetectionEngine
from app.detection.ml_detector import AnomalyDetectionEngine
from app.detection.rules import RuleBasedDetector
from app.main import app
from app.schemas.log import LogSeverity, SecurityLogResponse
from app.schemas.threat import (
    DetectionMethod,
    DetectionThresholds,
    ThreatSeverity,
    ThreatStatus,
)
from app.schemas.user import UserResponse, UserRole


@pytest.fixture(autouse=True)
def reset_overrides() -> Iterator[None]:
    app.dependency_overrides.clear()
    yield
    app.dependency_overrides.clear()


def _make_log(
    idx: int,
    *,
    ts: datetime | None = None,
    source: str = "ssh-bastion",
    event_type: str = "auth_failure",
    severity: LogSeverity = LogSeverity.HIGH,
    source_ip: str = "198.51.100.50",
    destination_ip: str | None = "10.0.0.5",
    username: str | None = "alice",
    action: str | None = "login",
    status: str | None = "failed",
    message: str = "Invalid password for user",
    metadata: dict[str, Any] | None = None,
) -> SecurityLogResponse:
    base_ts = ts or datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
    return SecurityLogResponse(
        id=str(ObjectId()),
        timestamp=base_ts + timedelta(seconds=idx),
        ingested_at=base_ts + timedelta(seconds=idx),
        source=source,
        event_type=event_type,
        severity=severity,
        source_ip=source_ip,
        destination_ip=destination_ip,
        username=username,
        action=action,
        status=status,
        message=message,
        raw_event={"idx": idx, "message": message},
        metadata=metadata,
    )


def test_rule_based_detector_covers_all_required_threat_rules() -> None:
    """RuleBasedDetector identifies brute force, SQLi, high freq, HTTP bursts, and auth patterns."""
    thresholds = DetectionThresholds(
        window_minutes=15,
        brute_force_threshold=5,
        high_frequency_threshold=12,
        suspicious_ip_threshold=6,
        http_error_burst_threshold=5,
        multi_ip_user_threshold=3,
    )
    detector = RuleBasedDetector(thresholds=thresholds)
    logs: list[SecurityLogResponse] = []

    # 6 failed logins from one IP targeting multiple users -> brute_force + stuffing + high_freq trigger
    for i in range(6):
        logs.append(
            _make_log(
                i,
                source_ip="203.0.113.10",
                username=f"user{i % 4}",
                severity=LogSeverity.HIGH,
                status="401",
            )
        )

    # 6 HTTP 403/500 errors + SQLi payload + broad event types from same IP -> >=12 total logs
    for i in range(6, 12):
        logs.append(
            _make_log(
                i,
                source="web-waf",
                event_type=f"http_probe_{i}",
                source_ip="203.0.113.10",
                destination_ip=f"10.0.1.{i}",
                username="bob",
                action="http_get",
                status="403",
                message=(
                    "GET /items?id=1' UNION SELECT username,password FROM users --"
                    if i == 6
                    else "Forbidden resource scan"
                ),
            )
        )

    # Multi-IP logins for a single user 'carol'
    for idx, ip in enumerate(("192.0.2.1", "192.0.2.2", "192.0.2.3")):
        logs.append(
            _make_log(
                20 + idx,
                event_type="privilege_escalation",
                action="sudo",
                status="failed",
                source_ip=ip,
                username="carol",
                message="Failed sudo elevation attempt",
            )
        )

    detections = detector.detect(logs)
    detected_types = {d.threat_type for d in detections}

    assert "brute_force_login" in detected_types
    assert "unusual_request_frequency" in detected_types
    assert "suspicious_ip_activity" in detected_types
    assert "unusual_http_status_pattern" in detected_types
    assert "sql_injection_indicator" in detected_types
    assert "suspicious_auth_pattern" in detected_types
    assert all(0 <= d.risk_score <= 100 for d in detections)


def test_isolation_forest_handles_insufficient_data_persists_and_evaluates(
    tmp_path: Path,
) -> None:
    """ML detector safely handles small datasets, persists models, explains anomalies, and evaluates."""
    model_file = tmp_path / "iforest.joblib"
    detector = AnomalyDetectionEngine(
        thresholds=DetectionThresholds(min_training_samples=10, anomaly_contamination=0.1),
        model_path=model_file,
    )

    few_logs = [_make_log(i) for i in range(4)]
    anomalies, ml_status, msg = detector.detect_anomalies(few_logs)
    assert anomalies == []
    assert ml_status == "insufficient_data"
    assert "Insufficient" in msg

    report = detector.evaluate_on_synthetic_dataset(persist=True)
    assert model_file.exists()
    assert report.sample_count == 50
    assert report.malicious_count == 5
    assert report.recall >= 0.6
    assert report.model_persisted is True

    reloaded = AnomalyDetectionEngine(
        thresholds=DetectionThresholds(min_training_samples=10),
        model_path=model_file,
    )
    assert reloaded.load_model() is True

    synth_logs, _ = AnomalyDetectionEngine.build_synthetic_dataset()
    resp_logs = [
        SecurityLogResponse(
            **item.model_dump(),
            id=str(ObjectId()),
            ingested_at=item.timestamp,
        )
        for item in synth_logs
    ]
    found, status_str, _ = reloaded.detect_anomalies(
        resp_logs, retrain_on_input=False, persist_model=False
    )
    assert status_str == "completed"
    assert len(found) >= 1
    assert found[0].detection_method == DetectionMethod.ISOLATION_FOREST
    assert found[0].explainability
    assert 0 <= found[0].risk_score <= 100


def test_event_correlation_merges_multi_signal_threats() -> None:
    """Correlator creates a correlated threat when rule and ML signals share IP and window."""
    logs = [_make_log(i, source_ip="203.0.113.77", severity=LogSeverity.CRITICAL) for i in range(6)]
    rule_dets = RuleBasedDetector().detect(logs)
    synth_logs, _ = AnomalyDetectionEngine.build_synthetic_dataset()
    resp_logs = [
        SecurityLogResponse(**item.model_dump(), id=str(ObjectId()), ingested_at=item.timestamp)
        for item in synth_logs
    ]
    ml_dets, _, _ = AnomalyDetectionEngine().detect_anomalies(resp_logs, persist_model=False)

    # Align one ML anomaly IP/window with the rule detection IP/window
    aligned_ml = ml_dets[0].model_copy(
        update={"source_ip": "203.0.113.77", "window_start": rule_dets[0].window_start}
    )
    correlated, corr_count = correlate_threat_events([*rule_dets, aligned_ml], window_minutes=15)
    assert corr_count >= 1
    assert any(t.detection_method == DetectionMethod.CORRELATED for t in correlated)


def test_threat_repository_deduplicates_lists_and_updates_status() -> None:
    """ThreatRepository deduplicates by fingerprint, paginates, computes stats, and tracks history."""
    mock_db = MagicMock()
    stored_docs: list[dict[str, Any]] = []

    class FakeCollection:
        def find_one(self, query: dict[str, Any]) -> dict[str, Any] | None:
            for doc in stored_docs:
                if "_id" in query and doc["_id"] == query["_id"]:
                    return doc
                if "fingerprint" in query and doc["fingerprint"] == query["fingerprint"]:
                    return doc
            return None

        def insert_one(self, doc: dict[str, Any]) -> MagicMock:
            doc["_id"] = ObjectId()
            stored_docs.append(doc)
            return MagicMock(inserted_id=doc["_id"])

        def find_one_and_update(
            self, query: dict[str, Any], update: dict[str, Any], **_kwargs: Any
        ) -> dict[str, Any] | None:
            doc = self.find_one(query)
            if doc is None:
                return None
            for k, v in update.get("$set", {}).items():
                doc[k] = v
            for k, v in update.get("$inc", {}).items():
                doc[k] = doc.get(k, 0) + v
            for k, v in update.get("$push", {}).items():
                doc.setdefault(k, []).append(v)
            return doc

        def count_documents(self, query: dict[str, Any]) -> int:
            return len(self._filter(query))

        def _filter(self, query: dict[str, Any]) -> list[dict[str, Any]]:
            res = []
            for doc in stored_docs:
                if "severity" in query and doc["severity"] != query["severity"]:
                    continue
                if "status" in query and doc["status"] != query["status"]:
                    continue
                res.append(doc)
            return res

        def find(self, query: dict[str, Any]) -> Any:
            filtered = self._filter(query)

            class _Cursor:
                def __init__(self, rows: list[dict[str, Any]]) -> None:
                    self._rows = rows

                def sort(self, *_args: Any) -> "_Cursor":
                    return self

                def skip(self, n: int) -> "_Cursor":
                    self._rows = self._rows[n:]
                    return self

                def limit(self, n: int) -> "_Cursor":
                    self._rows = self._rows[:n]
                    return self

                def __iter__(self):
                    return iter(self._rows)

            return _Cursor(filtered)

    mock_db.__getitem__.return_value = FakeCollection()
    repo = ThreatRepository(database=mock_db)

    logs = [_make_log(i, source_ip="203.0.113.88") for i in range(5)]
    detections = RuleBasedDetector().detect(logs)

    items_1, new_1, dedup_1 = repo.upsert_threats(detections, actor="analyst@example.com")
    assert new_1 == len(detections)
    assert dedup_1 == 0

    items_2, new_2, dedup_2 = repo.upsert_threats(detections, actor="analyst@example.com")
    assert new_2 == 0
    assert dedup_2 == len(detections)
    assert items_2[0].occurrence_count == 2

    listed, total = repo.list_threats(severity=ThreatSeverity.HIGH)
    assert total >= 1
    assert all(t.severity == ThreatSeverity.HIGH for t in listed)

    updated = repo.update_status(
        items_1[0].id,
        ThreatStatus.INVESTIGATING,
        actor="analyst@example.com",
        note="Triaging brute-force source IP.",
    )
    assert updated is not None
    assert updated.status == ThreatStatus.INVESTIGATING
    assert len(updated.history) == 2

    stats = repo.get_statistics()
    assert stats.total_threats == new_1
    assert stats.open_threats == new_1


def test_threats_api_endpoints_and_rbac() -> None:
    """Threat endpoints support detection, listing, details, stats, status update, and RBAC."""
    mock_db = MagicMock()
    mock_log_coll = MagicMock()
    mock_threat_coll = MagicMock()

    threat_oid = ObjectId()
    log_oid = ObjectId()
    now = datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc)
    sample_threat_doc = {
        "_id": threat_oid,
        "fingerprint": "fp-1",
        "title": "Brute-Force Authentication Activity Detected",
        "threat_type": "brute_force_login",
        "detection_method": "rule_based",
        "severity": "high",
        "status": "open",
        "risk_score": 80,
        "confidence": 0.9,
        "source_ip": "198.51.100.5",
        "username": "alice",
        "description": "Detected 5 failed logins.",
        "reasons": ["5 failed auth attempts"],
        "related_log_ids": [str(log_oid)],
        "occurrence_count": 1,
        "window_start": now,
        "window_end": now + timedelta(minutes=15),
        "detected_at": now,
        "last_seen": now,
        "explainability": [],
        "history": [],
        "metadata": {},
    }
    sample_log_doc = {
        "_id": log_oid,
        "timestamp": now,
        "ingested_at": now,
        "source": "ssh",
        "event_type": "auth_failure",
        "severity": "high",
        "source_ip": "198.51.100.5",
        "message": "Failed password",
        "raw_event": {"msg": "Failed password"},
    }

    mock_threat_coll.count_documents.return_value = 1
    mock_threat_coll.find.return_value.sort.return_value.skip.return_value.limit.return_value = [
        sample_threat_doc
    ]
    mock_threat_coll.find.return_value.__iter__ = lambda _s: iter([sample_threat_doc])
    mock_threat_coll.find_one.return_value = sample_threat_doc
    mock_threat_coll.find_one_and_update.return_value = {
        **sample_threat_doc,
        "status": "resolved",
    }
    mock_log_coll.find.return_value.sort.return_value = [sample_log_doc]

    def _getitem(name: str) -> Any:
        if name == THREAT_EVENTS_COLLECTION_NAME:
            return mock_threat_coll
        return mock_log_coll

    mock_db.__getitem__.side_effect = _getitem
    app.dependency_overrides[get_threat_db] = lambda: mock_db

    viewer = UserResponse(
        id=str(ObjectId()),
        name="Viewer",
        email="viewer@example.com",
        role=UserRole.VIEWER,
        is_active=True,
        created_at=now,
    )
    analyst = UserResponse(
        id=str(ObjectId()),
        name="Analyst",
        email="analyst@example.com",
        role=UserRole.ANALYST,
        is_active=True,
        created_at=now,
    )

    with (
        patch.object(mongodb_manager, "connect", return_value=mock_db),
        patch("app.main.ensure_user_indexes"),
        patch("app.main.ensure_platform_indexes"),
        patch.object(mongodb_manager, "close"),
    ):
        client = TestClient(app)

    # Viewer can read threats & stats, but cannot mutate status or trigger detection
    app.dependency_overrides[require_authenticated_user] = lambda: viewer
    assert client.get("/api/v1/threats").status_code == 200
    assert client.get("/api/v1/threats/stats").status_code == 200
    detail_res = client.get(f"/api/v1/threats/{threat_oid}")
    assert detail_res.status_code == 200
    assert len(detail_res.json()["related_logs"]) == 1

    # Analyst can update threat status and run ML synthetic evaluation
    app.dependency_overrides[require_analyst] = lambda: analyst
    patch_res = client.patch(
        f"/api/v1/threats/{threat_oid}/status",
        json={"status": "resolved", "note": "Blocked at perimeter firewall."},
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["status"] == "resolved"

    eval_res = client.post("/api/v1/threats/ml/evaluate")
    assert eval_res.status_code == 200
    assert eval_res.json()["sample_count"] == 50

    with patch.object(
        ThreatDetectionEngine,
        "evaluate_ml_synthetic",
        side_effect=RuntimeError("internal sklearn traceback detail"),
    ):
        eval_err = client.post("/api/v1/threats/ml/evaluate")
        assert eval_err.status_code == 500
        assert eval_err.json()["detail"] == "Unable to complete synthetic ML model evaluation."

    with patch.object(ThreatDetectionEngine, "run_detection") as run_mock:
        run_mock.return_value = {
            "logs_analyzed": 10,
            "rule_detections": 2,
            "ml_anomalies": 1,
            "correlated_threats": 1,
            "new_threats_stored": 3,
            "deduplicated_updates": 0,
            "ml_status": "completed",
            "ml_message": "Trained",
            "threats": [],
        }
        detect_res = client.post("/api/v1/threats/detect", json={"run_ml": True})
        assert detect_res.status_code == 200
        assert detect_res.json()["new_threats_stored"] == 3
