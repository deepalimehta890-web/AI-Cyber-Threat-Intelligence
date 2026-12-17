"""Mocked unit tests for Stage 8 Step 5 MongoDB security log storage repository."""

from datetime import datetime, timezone
import logging
from typing import Any
from unittest.mock import MagicMock, patch

from bson import ObjectId
import pytest
from pymongo.errors import BulkWriteError, PyMongoError

from app.database.log_repository import (
    SECURITY_LOGS_COLLECTION_NAME,
    LogStorageConnectionError,
    LogStorageInsertError,
    LogStorageResult,
    LogStorageStatus,
    SecurityLogRepository,
)
from app.database.mongodb import MongoDBConnectionError
from app.schemas.log import NormalizedSecurityLog


def _build_mock_db() -> tuple[MagicMock, MagicMock]:
    """Create mocked Database and security_logs Collection objects."""
    mock_db = MagicMock()
    mock_collection = MagicMock()
    mock_db.__getitem__.return_value = mock_collection
    return mock_db, mock_collection


def _sample_normalized_log(
    index: int = 0,
    *,
    message: str = "Failed SSH login attempt.",
    raw_secret: str = "RAW_EVENT_TOKEN_VALUE",
) -> NormalizedSecurityLog:
    """Create a validated NormalizedSecurityLog instance for storage tests."""
    return NormalizedSecurityLog(
        timestamp=datetime(2026, 12, 17, 10, 30, index % 60, tzinfo=timezone.utc),
        source="ssh",
        event_type="auth_failure",
        severity="high",
        source_ip="192.0.2.15",
        destination_ip="10.0.0.5",
        username="alice",
        action="login",
        status="failed",
        message=message,
        raw_event={"raw_line": f"{raw_secret}_{index}"},
        metadata={"sensor": "bastion-01"},
    )


def test_store_single_record_success() -> None:
    """Storing a single NormalizedSecurityLog persists into security_logs cleanly."""
    mock_db, mock_collection = _build_mock_db()
    oid = ObjectId()
    mock_collection.insert_many.return_value = MagicMock(inserted_ids=[oid])

    repo = SecurityLogRepository(database=mock_db)
    log = _sample_normalized_log(0)

    result = repo.store_log(log)

    mock_db.__getitem__.assert_called_once_with(SECURITY_LOGS_COLLECTION_NAME)
    mock_collection.insert_many.assert_called_once()
    docs, kwargs = (
        mock_collection.insert_many.call_args.args[0],
        mock_collection.insert_many.call_args.kwargs,
    )
    assert kwargs == {"ordered": True}
    assert len(docs) == 1
    assert docs[0]["source"] == "ssh"
    assert docs[0]["severity"] == "high"
    assert isinstance(docs[0]["ingested_at"], datetime)
    assert docs[0]["ingested_at"].tzinfo == timezone.utc

    assert isinstance(result, LogStorageResult)
    assert result.status == LogStorageStatus.STORED
    assert result.collection == "security_logs"
    assert result.received_count == 1
    assert result.stored_count == 1
    assert result.inserted_ids == [str(oid)]


def test_store_multiple_records_bulk_success() -> None:
    """store_logs bulk-inserts multiple records and returns accurate counts and IDs."""
    mock_db, mock_collection = _build_mock_db()
    oids = [ObjectId(), ObjectId(), ObjectId()]
    mock_collection.insert_many.return_value = MagicMock(inserted_ids=oids)

    repo = SecurityLogRepository(database=mock_db)
    logs = [_sample_normalized_log(i) for i in range(3)]

    result = repo.store_logs(logs)

    mock_db.__getitem__.assert_called_once_with("security_logs")
    mock_collection.insert_many.assert_called_once()
    inserted_docs: list[dict[str, Any]] = mock_collection.insert_many.call_args.args[0]
    assert len(inserted_docs) == 3
    assert result.status == LogStorageStatus.STORED
    assert result.received_count == 3
    assert result.stored_count == 3
    assert result.inserted_ids == [str(oid) for oid in oids]


def test_store_empty_batch_returns_empty_status_without_db_call() -> None:
    """Empty log batches return EMPTY result with 0 counts without touching MongoDB."""
    mock_db, mock_collection = _build_mock_db()
    repo = SecurityLogRepository(database=mock_db)

    result = repo.store_logs([])

    mock_db.__getitem__.assert_not_called()
    mock_collection.insert_many.assert_not_called()
    assert result.status == LogStorageStatus.EMPTY
    assert result.collection == "security_logs"
    assert result.received_count == 0
    assert result.stored_count == 0
    assert result.inserted_ids == []


def test_store_logs_handles_mongodb_connection_failure(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Unavailable shared MongoDB manager raises safe LogStorageConnectionError."""
    repo = SecurityLogRepository()
    log = _sample_normalized_log(
        message="SENSITIVE_MSG_SHOULD_NOT_LEAK",
        raw_secret="TOP_SECRET_LOG_DATA",
    )

    with (
        caplog.at_level(logging.ERROR),
        patch(
            "app.database.log_repository.get_database",
            side_effect=MongoDBConnectionError(
                "MongoDB database is unavailable. Ensure the connection is initialized."
            ),
        ),
    ):
        with pytest.raises(LogStorageConnectionError, match="unavailable"):
            repo.store_logs([log])

    assert "SENSITIVE_MSG_SHOULD_NOT_LEAK" not in caplog.text
    assert "TOP_SECRET_LOG_DATA" not in caplog.text


def test_store_logs_handles_insertion_failures_without_leaking_sensitive_data(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BulkWriteError and PyMongoError raise safe errors without exposing raw logs or URIs."""
    mock_db, mock_collection = _build_mock_db()
    repo = SecurityLogRepository(database=mock_db)
    sensitive_msg = "SENSITIVE_USER_SECRET_PAYLOAD"
    sensitive_raw = "PRIVATE_API_KEY_RAW_LOG"
    fake_uri_secret = "mongodb+srv://dbuser:SUPER_SECRET_DB_PASSWORD@cluster0.example.net/"
    log = _sample_normalized_log(message=sensitive_msg, raw_secret=sensitive_raw)

    mock_collection.insert_many.side_effect = BulkWriteError(
        {
            "writeErrors": [
                {
                    "index": 0,
                    "code": 11000,
                    "errmsg": f"Write failed for {fake_uri_secret}",
                    "op": {"message": sensitive_msg, "raw": sensitive_raw},
                }
            ]
        }
    )

    with caplog.at_level(logging.ERROR):
        with pytest.raises(LogStorageInsertError) as bulk_exc:
            repo.store_logs([log])

    for leaked in (sensitive_msg, sensitive_raw, "SUPER_SECRET_DB_PASSWORD", fake_uri_secret):
        assert leaked not in str(bulk_exc.value)
        assert leaked not in caplog.text

    caplog.clear()
    mock_collection.insert_many.side_effect = PyMongoError(
        f"Socket error on {fake_uri_secret} while inserting {sensitive_raw}"
    )

    with caplog.at_level(logging.ERROR):
        with pytest.raises(LogStorageInsertError) as pymongo_exc:
            repo.store_logs([log])

    for leaked in (sensitive_msg, sensitive_raw, "SUPER_SECRET_DB_PASSWORD", fake_uri_secret):
        assert leaked not in str(pymongo_exc.value)
        assert leaked not in caplog.text


def test_store_logs_rejects_partial_insert_acknowledgement() -> None:
    """If MongoDB returns fewer inserted_ids than submitted, raise LogStorageInsertError."""
    mock_db, mock_collection = _build_mock_db()
    mock_collection.insert_many.return_value = MagicMock(inserted_ids=[ObjectId()])

    repo = SecurityLogRepository(database=mock_db)
    logs = [_sample_normalized_log(0), _sample_normalized_log(1)]

    with pytest.raises(LogStorageInsertError, match="did not confirm"):
        repo.store_logs(logs)


def test_store_logs_uses_shared_get_database_when_not_injected() -> None:
    """SecurityLogRepository resolves the shared active database via get_database()."""
    mock_db, mock_collection = _build_mock_db()
    oid = ObjectId()
    mock_collection.insert_many.return_value = MagicMock(inserted_ids=[oid])

    with patch("app.database.log_repository.get_database", return_value=mock_db) as get_db:
        repo = SecurityLogRepository()
        result = repo.store_logs([_sample_normalized_log(0)])

    get_db.assert_called_once()
    assert result.stored_count == 1
    assert result.inserted_ids == [str(oid)]
