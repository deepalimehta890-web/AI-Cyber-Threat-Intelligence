"""Mocked unit tests for Stage 7 Step 5 MongoDB UserRepository."""

from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock, patch

from bson import ObjectId
import pytest
from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from app.core.security import verify_password
from app.database.mongodb import USERS_COLLECTION_NAME
from app.database.user_repository import DuplicateEmailError, UserRepository
from app.schemas.user import UserRegisterRequest, UserResponse, UserRole


def _build_mock_db() -> tuple[MagicMock, MagicMock]:
    """Create mocked Database and users Collection objects."""
    mock_db = MagicMock()
    mock_collection = MagicMock()
    mock_db.__getitem__.return_value = mock_collection
    return mock_db, mock_collection


def test_create_user_hashes_password_normalizes_email_and_defaults_to_viewer() -> None:
    """create_user hashes password, stores normalized email, forces viewer role, and hides hash."""
    mock_db, mock_collection = _build_mock_db()
    inserted_id = ObjectId()
    mock_collection.insert_one.return_value = MagicMock(inserted_id=inserted_id)

    repo = UserRepository(database=mock_db)
    raw_password = "StrongAnalystPassword!2026"
    payload = UserRegisterRequest(
        name="  Alice Analyst  ",
        email="  Alice.Analyst@Example.COM ",
        password=raw_password,
    )

    created = repo.create_user(payload)

    mock_db.__getitem__.assert_called_with(USERS_COLLECTION_NAME)
    inserted_doc: dict[str, Any] = mock_collection.insert_one.call_args.args[0]
    assert inserted_doc["name"] == "Alice Analyst"
    assert inserted_doc["email"] == "alice.analyst@example.com"
    assert inserted_doc["email_normalized"] == "alice.analyst@example.com"
    assert inserted_doc["role"] == UserRole.VIEWER.value
    assert inserted_doc["is_active"] is True
    assert isinstance(inserted_doc["created_at"], datetime)
    assert inserted_doc["hashed_password"] != raw_password
    assert inserted_doc["hashed_password"].startswith("$argon2id$")
    assert verify_password(raw_password, inserted_doc["hashed_password"]) is True

    assert isinstance(created, UserResponse)
    assert created.id == str(inserted_id)
    assert created.email == "alice.analyst@example.com"
    assert created.role == UserRole.VIEWER
    assert "hashed_password" not in created.model_dump()


def test_create_user_rejects_duplicate_email() -> None:
    """DuplicateKeyError from MongoDB unique index raises DuplicateEmailError."""
    mock_db, mock_collection = _build_mock_db()
    mock_collection.insert_one.side_effect = DuplicateKeyError("duplicate key error")

    repo = UserRepository(database=mock_db)
    payload = UserRegisterRequest(
        name="Alice",
        email="alice@example.com",
        password="StrongPassword!2026",
    )

    with pytest.raises(DuplicateEmailError, match="already exists"):
        repo.create_user(payload)


def test_get_by_email_uses_normalized_email_and_hides_password_hash() -> None:
    """get_by_email normalizes the lookup email and returns UserResponse without hash."""
    mock_db, mock_collection = _build_mock_db()
    user_oid = ObjectId()
    mock_collection.find_one.return_value = {
        "_id": user_oid,
        "name": "Alice",
        "email": "alice@example.com",
        "email_normalized": "alice@example.com",
        "hashed_password": "$argon2id$secret-hash",
        "role": "analyst",
        "is_active": True,
        "created_at": datetime.now(timezone.utc),
    }

    repo = UserRepository(database=mock_db)
    found = repo.get_by_email("  ALICE@Example.COM  ")

    mock_collection.find_one.assert_called_once_with(
        {"email_normalized": "alice@example.com"}
    )
    assert isinstance(found, UserResponse)
    assert found.id == str(user_oid)
    assert found.role == UserRole.ANALYST
    assert "hashed_password" not in found.model_dump()


def test_get_by_id_retrieves_user_and_handles_invalid_object_id() -> None:
    """get_by_id converts valid ObjectId strings and safely returns None on invalid IDs."""
    mock_db, mock_collection = _build_mock_db()
    user_oid = ObjectId()
    mock_collection.find_one.return_value = {
        "_id": user_oid,
        "name": "Bob",
        "email": "bob@example.com",
        "email_normalized": "bob@example.com",
        "hashed_password": "$argon2id$secret-hash",
        "role": "viewer",
        "is_active": True,
        "created_at": datetime.now(timezone.utc),
    }

    repo = UserRepository(database=mock_db)

    assert repo.get_by_id("not-a-valid-object-id") is None
    assert repo.get_by_id("") is None
    mock_collection.find_one.assert_not_called()

    found = repo.get_by_id(str(user_oid))
    mock_collection.find_one.assert_called_once_with({"_id": user_oid})
    assert isinstance(found, UserResponse)
    assert found.id == str(user_oid)
    assert "hashed_password" not in found.model_dump()


def test_update_role_validates_and_updates_user_role() -> None:
    """update_role rejects invalid roles and updates valid ones via ObjectId."""
    mock_db, mock_collection = _build_mock_db()
    user_oid = ObjectId()
    mock_collection.find_one_and_update.return_value = {
        "_id": user_oid,
        "name": "Alice",
        "email": "alice@example.com",
        "email_normalized": "alice@example.com",
        "hashed_password": "$argon2id$secret-hash",
        "role": "analyst",
        "is_active": True,
        "created_at": datetime.now(timezone.utc),
    }

    repo = UserRepository(database=mock_db)

    with pytest.raises(ValueError):
        repo.update_role(str(user_oid), "superadmin")
    mock_collection.find_one_and_update.assert_not_called()

    assert repo.update_role("invalid-oid", UserRole.ADMIN) is None
    mock_collection.find_one_and_update.assert_not_called()

    updated = repo.update_role(str(user_oid), UserRole.ANALYST)
    mock_collection.find_one_and_update.assert_called_once_with(
        {"_id": user_oid},
        {"$set": {"role": "analyst"}},
        return_document=ReturnDocument.AFTER,
    )
    assert isinstance(updated, UserResponse)
    assert updated.role == UserRole.ANALYST


def test_set_active_status_toggles_user_activation() -> None:
    """set_active_status updates is_active and handles invalid ObjectId safely."""
    mock_db, mock_collection = _build_mock_db()
    user_oid = ObjectId()
    mock_collection.find_one_and_update.return_value = {
        "_id": user_oid,
        "name": "Bob",
        "email": "bob@example.com",
        "email_normalized": "bob@example.com",
        "hashed_password": "$argon2id$secret-hash",
        "role": "viewer",
        "is_active": False,
        "created_at": datetime.now(timezone.utc),
    }

    repo = UserRepository(database=mock_db)

    assert repo.set_active_status("bad-id", False) is None
    mock_collection.find_one_and_update.assert_not_called()

    updated = repo.set_active_status(str(user_oid), False)
    mock_collection.find_one_and_update.assert_called_once_with(
        {"_id": user_oid},
        {"$set": {"is_active": False}},
        return_document=ReturnDocument.AFTER,
    )
    assert isinstance(updated, UserResponse)
    assert updated.is_active is False


def test_repository_uses_shared_get_database_when_not_injected() -> None:
    """UserRepository resolves the active database via get_database() by default."""
    mock_db, mock_collection = _build_mock_db()
    mock_collection.find_one.return_value = None

    with patch("app.database.user_repository.get_database", return_value=mock_db) as get_db:
        repo = UserRepository()
        assert repo.get_by_email("nobody@example.com") is None
        get_db.assert_called_once()
