"""Mocked API tests for the integrated Stage 8 security log ingestion endpoint."""

from datetime import datetime, timedelta, timezone
import json
import logging
from typing import Any, Iterator
from unittest.mock import MagicMock, patch

from bson import ObjectId
from fastapi.testclient import TestClient
import jwt
import pytest
from pymongo.errors import BulkWriteError, PyMongoError

from app.api.logs import get_log_database, get_log_ingestion_validator
from app.core.config import Settings
from app.core.dependencies import require_analyst
from app.database.log_repository import (
    SECURITY_LOGS_COLLECTION_NAME,
    LogStorageConnectionError,
)
from app.database.mongodb import MongoDBConnectionError, get_database, mongodb_manager
from app.ingestion.validation import LogIngestionValidator
from app.main import app
from app.schemas.user import UserResponse, UserRole

TEST_JWT_SECRET: str = "unit-test-only-logs-ingestion-api-secret-32-bytes"


@pytest.fixture(autouse=True)
def cleanup_dependency_overrides() -> Iterator[None]:
    """Ensure FastAPI dependency overrides are cleared after every test."""
    app.dependency_overrides.clear()
    yield
    app.dependency_overrides.clear()


def _analyst_user() -> UserResponse:
    """Create a sample authenticated analyst user for RBAC-protected upload tests."""
    return UserResponse(
        id=str(ObjectId()),
        name="Alice Analyst",
        email="alice@example.com",
        role=UserRole.ANALYST,
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )


def _create_mocked_client(
    *,
    override_auth: bool = True,
    validator: LogIngestionValidator | None = None,
) -> tuple[TestClient, MagicMock, MagicMock]:
    """Create a TestClient with mocked MongoDB dependencies."""
    mock_db = MagicMock()
    mock_collection = MagicMock()
    mock_db.__getitem__.return_value = mock_collection

    app.dependency_overrides[get_database] = lambda: mock_db
    app.dependency_overrides[get_log_database] = lambda: mock_db
    if override_auth:
        app.dependency_overrides[require_analyst] = _analyst_user
    if validator is not None:
        app.dependency_overrides[get_log_ingestion_validator] = lambda: validator

    with (
        patch.object(mongodb_manager, "connect", return_value=mock_db),
        patch("app.main.ensure_user_indexes"),
        patch.object(mongodb_manager, "close"),
    ):
        client = TestClient(app)

    return client, mock_db, mock_collection


def _make_token(user_id: str, role: str) -> str:
    """Create a signed access JWT for RBAC integration tests."""
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": user_id,
            "role": role,
            "iat": now,
            "exp": now + timedelta(minutes=30),
            "type": "access",
        },
        TEST_JWT_SECRET,
        algorithm="HS256",
    )


def test_upload_csv_success_single_pass_storage() -> None:
    """Valid CSV upload parses, normalizes, and bulk-stores once with 201 Created."""
    client, mock_db, mock_collection = _create_mocked_client()
    oids = [ObjectId(), ObjectId()]
    mock_collection.insert_many.return_value = MagicMock(inserted_ids=oids)

    csv_bytes = (
        "event_time,log_source,event_name,level,src_ip,user,details\n"
        '2026-12-17T10:00:00Z,ssh,failed_login,warning,192.0.2.10,alice,"Bad password, retry 1"\n'
        '2026-12-17T10:01:00Z,firewall,packet_drop,critical,198.51.100.8,,"Blocked inbound port scan"\n'
    ).encode("utf-8")

    response = client.post(
        "/api/v1/logs/upload",
        files={"file": ("events.csv", csv_bytes, "text/csv")},
    )

    assert response.status_code == 201
    data = response.json()
    assert data == {
        "status": "stored",
        "file_format": "csv",
        "records_received": 2,
        "valid_records": 2,
        "invalid_records": 0,
        "records_stored": 2,
        "inserted_ids": [str(oid) for oid in oids],
        "errors": [],
    }
    mock_db.__getitem__.assert_called_once_with(SECURITY_LOGS_COLLECTION_NAME)
    mock_collection.insert_many.assert_called_once()


def test_upload_json_success() -> None:
    """Valid JSON upload normalizes and stores records in security_logs."""
    client, _, mock_collection = _create_mocked_client()
    oid = ObjectId()
    mock_collection.insert_many.return_value = MagicMock(inserted_ids=[oid])

    json_bytes = json.dumps(
        [
            {
                "timestamp": "2026-12-17T12:00:00Z",
                "source": "aws-cloudtrail",
                "event_type": "ConsoleLogin",
                "severity": "high",
                "source_ip": "203.0.113.5",
                "message": "Suspicious root login attempt.",
            }
        ]
    ).encode("utf-8")

    response = client.post(
        "/api/v1/logs/upload",
        files={"file": ("cloudtrail.json", json_bytes, "application/json")},
    )

    assert response.status_code == 201
    data = response.json()
    assert data["status"] == "stored"
    assert data["file_format"] == "json"
    assert data["records_received"] == 1
    assert data["valid_records"] == 1
    assert data["invalid_records"] == 0
    assert data["records_stored"] == 1
    assert data["inserted_ids"] == [str(oid)]
    assert data["errors"] == []


def test_upload_rejects_unauthenticated_and_viewer_users(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Existing Stage 7 RBAC blocks unauthenticated (401) and viewer (403) callers."""
    monkeypatch.setattr(
        "app.core.security.get_settings",
        lambda: Settings(
            _env_file=None,
            jwt_secret_key=TEST_JWT_SECRET,
            jwt_algorithm="HS256",
            access_token_expire_minutes=30,
        ),
    )

    client, _, mock_collection = _create_mocked_client(override_auth=False)
    viewer_oid = ObjectId()
    mock_collection.find_one.return_value = {
        "_id": viewer_oid,
        "name": "Bob Viewer",
        "email": "bob@example.com",
        "email_normalized": "bob@example.com",
        "hashed_password": "$argon2id$unused",
        "role": "viewer",
        "is_active": True,
        "created_at": datetime.now(timezone.utc),
    }

    payload = {"file": ("events.json", b'{"a": 1}', "application/json")}

    unauth_res = client.post("/api/v1/logs/upload", files=payload)
    assert unauth_res.status_code == 401

    viewer_token = _make_token(str(viewer_oid), "viewer")
    viewer_res = client.post(
        "/api/v1/logs/upload",
        files=payload,
        headers={"Authorization": f"Bearer {viewer_token}"},
    )
    assert viewer_res.status_code == 403


def test_upload_rejects_empty_unsupported_and_spoofed_content_type() -> None:
    """Empty files (400) and unsupported extensions even with spoofed MIME (415) fail."""
    client, _, mock_collection = _create_mocked_client()

    empty_res = client.post(
        "/api/v1/logs/upload",
        files={"file": ("empty.csv", b"   \n", "text/csv")},
    )
    assert empty_res.status_code == 400

    # Spoofed text/csv Content-Type on an unsupported .exe/.txt file must be rejected.
    spoofed_res = client.post(
        "/api/v1/logs/upload",
        files={"file": ("payload.exe", b"timestamp,source\n", "text/csv")},
    )
    assert spoofed_res.status_code == 415

    mismatch_res = client.post(
        "/api/v1/logs/upload?file_format=json",
        files={"file": ("events.csv", b'{"a": 1}', "application/json")},
    )
    assert mismatch_res.status_code == 415
    mock_collection.insert_many.assert_not_called()


def test_upload_enforces_size_limit_and_record_limit() -> None:
    """Oversized files return 413 and excess record counts return 422 without truncation."""
    small_validator = LogIngestionValidator(
        max_file_size_bytes=128,
        max_records_per_upload=2,
    )
    client, _, mock_collection = _create_mocked_client(validator=small_validator)

    oversized_res = client.post(
        "/api/v1/logs/upload",
        files={"file": ("big.json", b"x" * 200, "application/json")},
    )
    assert oversized_res.status_code == 413

    three_records = json.dumps(
        [
            {
                "timestamp": "2026-12-17T10:00:00Z",
                "source": "s",
                "event_type": "e",
                "severity": "low",
                "source_ip": "10.0.0.1",
                "message": "m",
            }
        ]
        * 3
    ).encode("utf-8")
    over_limit_validator = LogIngestionValidator(
        max_file_size_bytes=1024 * 1024,
        max_records_per_upload=2,
    )
    app.dependency_overrides[get_log_ingestion_validator] = lambda: over_limit_validator

    record_limit_res = client.post(
        "/api/v1/logs/upload",
        files={"file": ("many.json", three_records, "application/json")},
    )
    assert record_limit_res.status_code == 422
    mock_collection.insert_many.assert_not_called()


def test_upload_rejects_malformed_files_without_leaking_content() -> None:
    """Malformed JSON/CSV/UTF-8 uploads return 400 and never leak raw log payloads."""
    client, _, mock_collection = _create_mocked_client()

    malformed_json = b'{"secret_token": "DO_NOT_ECHO_RAW_LOG",'
    res_json = client.post(
        "/api/v1/logs/upload",
        files={"file": ("broken.json", malformed_json, "application/json")},
    )
    assert res_json.status_code == 400
    assert "DO_NOT_ECHO_RAW_LOG" not in res_json.text

    bad_utf8 = b"\xff\xfe\xfd"
    res_utf8 = client.post(
        "/api/v1/logs/upload",
        files={"file": ("bad.csv", bad_utf8, "text/csv")},
    )
    assert res_utf8.status_code == 400
    mock_collection.insert_many.assert_not_called()


def test_upload_partial_and_all_invalid_batches() -> None:
    """Partial batches return 207 storing valid rows; all-invalid batches return 422."""
    client, _, mock_collection = _create_mocked_client()
    oid = ObjectId()
    mock_collection.insert_many.return_value = MagicMock(inserted_ids=[oid])

    partial_payload = json.dumps(
        [
            {
                "timestamp": "2026-12-17T10:00:00Z",
                "source": "firewall",
                "event_type": "deny",
                "severity": "medium",
                "source_ip": "192.0.2.20",
                "message": "Valid event",
            },
            {
                "timestamp": "2026-12-17T10:00:00",
                "source": "firewall",
                "event_type": "deny",
                "severity": "extreme",
                "source_ip": "invalid-ip",
                "message": "SENSITIVE_PARTIAL_RAW_LOG",
            },
        ]
    ).encode("utf-8")

    partial_res = client.post(
        "/api/v1/logs/upload",
        files={"file": ("partial.json", partial_payload, "application/json")},
    )
    assert partial_res.status_code == 207
    partial_data = partial_res.json()
    assert partial_data["status"] == "partial"
    assert partial_data["file_format"] == "json"
    assert partial_data["records_received"] == 2
    assert partial_data["valid_records"] == 1
    assert partial_data["invalid_records"] == 1
    assert partial_data["records_stored"] == 1
    assert partial_data["inserted_ids"] == [str(oid)]
    assert len(partial_data["errors"]) == 3
    assert "SENSITIVE_PARTIAL_RAW_LOG" not in partial_res.text
    mock_collection.insert_many.assert_called_once()

    mock_collection.insert_many.reset_mock()
    all_invalid_payload = json.dumps(
        [
            {
                "timestamp": "not-a-timestamp",
                "source": "",
                "event_type": "deny",
                "severity": "high",
                "source_ip": "10.0.0.1",
                "message": "SENSITIVE_INVALID_LOG",
            }
        ]
    ).encode("utf-8")

    invalid_res = client.post(
        "/api/v1/logs/upload",
        files={"file": ("invalid.json", all_invalid_payload, "application/json")},
    )
    assert invalid_res.status_code == 422
    invalid_data = invalid_res.json()
    assert invalid_data["status"] == "invalid"
    assert invalid_data["records_received"] == 1
    assert invalid_data["valid_records"] == 0
    assert invalid_data["invalid_records"] == 1
    assert invalid_data["records_stored"] == 0
    assert invalid_data["inserted_ids"] == []
    assert len(invalid_data["errors"]) >= 2
    assert "SENSITIVE_INVALID_LOG" not in invalid_res.text
    mock_collection.insert_many.assert_not_called()


def test_upload_handles_database_connection_and_insertion_failures_safely(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """DB connection failures return 503 and insertion failures return 500 without secrets."""
    client, _, mock_collection = _create_mocked_client()
    valid_json = json.dumps(
        {
            "timestamp": "2026-12-17T10:00:00Z",
            "source": "ssh",
            "event_type": "login",
            "severity": "info",
            "source_ip": "192.0.2.30",
            "message": "SENSITIVE_UPLOAD_MESSAGE",
        }
    ).encode("utf-8")

    # 1. Database unavailable during dependency resolution -> 503
    def _unavailable_db() -> Any:
        raise MongoDBConnectionError("mongodb+srv://user:SECRET_PW@cluster0.example/")

    app.dependency_overrides[get_log_database] = lambda: _unavailable_db()
    with patch("app.api.logs.get_database", side_effect=_unavailable_db):
        del app.dependency_overrides[get_log_database]
        conn_res = client.post(
            "/api/v1/logs/upload",
            files={"file": ("ok.json", valid_json, "application/json")},
        )
    assert conn_res.status_code == 503
    assert conn_res.json() == {
        "detail": "Log storage service is temporarily unavailable."
    }
    assert "SECRET_PW" not in conn_res.text

    # 2. LogStorageConnectionError raised during storage -> 503
    mock_db = MagicMock()
    app.dependency_overrides[get_log_database] = lambda: mock_db
    with patch(
        "app.api.logs.SecurityLogRepository.store_logs",
        side_effect=LogStorageConnectionError("MongoDB database is unavailable."),
    ):
        storage_conn_res = client.post(
            "/api/v1/logs/upload",
            files={"file": ("ok.json", valid_json, "application/json")},
        )
    assert storage_conn_res.status_code == 503
    assert storage_conn_res.json() == {
        "detail": "Log storage service is temporarily unavailable."
    }

    # 3. Insertion failure -> 500 without leaking raw logs, stack traces, or DB secrets
    app.dependency_overrides[get_log_database] = lambda: mock_db
    mock_db.__getitem__.return_value = mock_collection
    mock_collection.insert_many.side_effect = BulkWriteError(
        {
            "writeErrors": [
                {
                    "index": 0,
                    "code": 11000,
                    "errmsg": "mongodb+srv://dbuser:SECRET_DB_PASS@cluster0.example/",
                    "op": {"message": "SENSITIVE_UPLOAD_MESSAGE"},
                }
            ]
        }
    )

    with caplog.at_level(logging.ERROR):
        insert_err_res = client.post(
            "/api/v1/logs/upload",
            files={"file": ("ok.json", valid_json, "application/json")},
        )

    assert insert_err_res.status_code == 500
    assert insert_err_res.json() == {"detail": "Failed to store security logs."}
    for leaked in ("SECRET_DB_PASS", "SENSITIVE_UPLOAD_MESSAGE", "Traceback"):
        assert leaked not in insert_err_res.text
        assert leaked not in caplog.text

    # Also check generic PyMongoError
    mock_collection.insert_many.side_effect = PyMongoError("SECRET_DB_PASS")
    pymongo_err_res = client.post(
        "/api/v1/logs/upload",
        files={"file": ("ok.json", valid_json, "application/json")},
    )
    assert pymongo_err_res.status_code == 500
    assert "SECRET_DB_PASS" not in pymongo_err_res.text


def test_openapi_includes_log_upload_endpoint() -> None:
    """OpenAPI/Swagger schema exposes POST /api/v1/logs/upload and LogUploadResponse."""
    client, _, _ = _create_mocked_client()
    openapi_res = client.get("/openapi.json")
    assert openapi_res.status_code == 200

    schema = openapi_res.json()
    assert "/api/v1/logs/upload" in schema["paths"]
    assert "post" in schema["paths"]["/api/v1/logs/upload"]
    assert "LogUploadResponse" in schema["components"]["schemas"]
