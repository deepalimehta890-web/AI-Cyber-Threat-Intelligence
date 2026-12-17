"""Unit tests for Stage 7 Step 3 database dependency, indexes, and FastAPI lifecycle."""

import logging
from typing import Iterator
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
import pytest
from pymongo import ASCENDING
from pymongo.errors import OperationFailure

from app.database.mongodb import (
    USER_EMAIL_INDEX_NAME,
    USERS_COLLECTION_NAME,
    MongoDBConnectionError,
    ensure_user_indexes,
    get_database,
    mongodb_manager,
)
from app.main import app


@pytest.fixture(autouse=True)
def reset_shared_mongodb_manager() -> Iterator[None]:
    """Ensure the shared MongoDBManager starts and ends disconnected in every test."""
    mongodb_manager.close()
    yield
    mongodb_manager.close()


def test_get_database_returns_connected_database_without_new_client() -> None:
    """get_database() returns the active database from the shared manager."""
    mock_client = MagicMock()
    mock_db = MagicMock()

    with patch("app.database.mongodb.MongoClient") as client_cls:
        mongodb_manager._client = mock_client
        mongodb_manager._database = mock_db

        db = get_database()
        assert db is mock_db
        client_cls.assert_not_called()


def test_get_database_raises_safe_error_when_unavailable() -> None:
    """get_database() raises a clear, credential-free error when disconnected."""
    assert mongodb_manager.is_connected is False

    with pytest.raises(MongoDBConnectionError, match="unavailable"):
        get_database()


def test_ensure_user_indexes_creates_unique_email_normalized_index() -> None:
    """ensure_user_indexes() creates a unique ascending index on users.email_normalized."""
    mock_db = MagicMock()
    mock_collection = MagicMock()
    mock_db.__getitem__.return_value = mock_collection
    mock_collection.create_index.return_value = USER_EMAIL_INDEX_NAME

    index_name = ensure_user_indexes(mock_db)

    assert index_name == USER_EMAIL_INDEX_NAME
    mock_db.__getitem__.assert_called_once_with(USERS_COLLECTION_NAME)
    mock_collection.create_index.assert_called_once_with(
        [("email_normalized", ASCENDING)],
        unique=True,
        name=USER_EMAIL_INDEX_NAME,
    )


def test_ensure_user_indexes_sanitizes_pymongo_errors(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Index creation errors are logged safely without leaking credentials."""
    mock_db = MagicMock()
    mock_collection = MagicMock()
    mock_db.__getitem__.return_value = mock_collection
    mock_collection.create_index.side_effect = OperationFailure(
        "Index error on mongodb://admin:super_secret_pw@cluster0.example.com/"
    )

    with caplog.at_level(logging.ERROR):
        with pytest.raises(MongoDBConnectionError, match="user collection indexes"):
            ensure_user_indexes(mock_db)

    assert "super_secret_pw" not in caplog.text


def test_fastapi_lifespan_connects_creates_indexes_and_closes_on_shutdown() -> None:
    """App startup connects MongoDB and creates user indexes; shutdown closes cleanly."""
    mock_db = MagicMock()

    with (
        patch.object(mongodb_manager, "connect", return_value=mock_db) as connect_mock,
        patch("app.main.ensure_user_indexes") as ensure_indexes_mock,
        patch.object(mongodb_manager, "close") as close_mock,
    ):
        with TestClient(app) as client:
            connect_mock.assert_called_once()
            ensure_indexes_mock.assert_called_once_with(mock_db)
            close_mock.assert_not_called()

            root_res = client.get("/")
            assert root_res.status_code == 200
            assert root_res.json() == {
                "message": "AI Cyber Threat & Data Intelligence Platform",
                "status": "Backend is running",
                "version": "0.1.0",
            }

            health_res = client.get("/health")
            assert health_res.status_code == 200
            assert health_res.json() == {
                "status": "healthy",
                "service": "FastAPI Backend",
            }

        close_mock.assert_called_once()


def test_fastapi_lifespan_handles_startup_failure_safely(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Startup aborts cleanly and closes manager if MongoDB connection fails."""
    with (
        caplog.at_level(logging.ERROR),
        patch.object(
            mongodb_manager,
            "connect",
            side_effect=MongoDBConnectionError("Unable to reach MongoDB server."),
        ),
        patch("app.main.ensure_user_indexes") as ensure_indexes_mock,
        patch.object(mongodb_manager, "close") as close_mock,
    ):
        with pytest.raises(MongoDBConnectionError, match="Unable to reach MongoDB"):
            with TestClient(app):
                pass

        ensure_indexes_mock.assert_not_called()
        close_mock.assert_called_once()
        assert "Application startup aborted due to MongoDB error" in caplog.text
