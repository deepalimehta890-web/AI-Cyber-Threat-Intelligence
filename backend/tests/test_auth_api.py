"""Mocked API endpoint tests for Stage 7 Step 7 authentication routes."""

from datetime import datetime, timezone
from typing import Iterator
from unittest.mock import MagicMock, patch

from bson import ObjectId
from fastapi.testclient import TestClient
import pytest
from pymongo.errors import DuplicateKeyError

from app.core.config import Settings
from app.core.security import decode_access_token, hash_password
from app.database.mongodb import get_database, mongodb_manager
from app.main import app

TEST_JWT_SECRET: str = "unit-test-only-auth-api-jwt-secret-32-bytes"


@pytest.fixture(autouse=True)
def cleanup_dependency_overrides() -> Iterator[None]:
    """Ensure FastAPI dependency overrides are cleared after every test."""
    app.dependency_overrides.clear()
    yield
    app.dependency_overrides.clear()


def _create_mocked_client() -> tuple[TestClient, MagicMock]:
    """Create a TestClient with mocked MongoDB database and collection."""
    mock_db = MagicMock()
    mock_collection = MagicMock()
    mock_db.__getitem__.return_value = mock_collection
    app.dependency_overrides[get_database] = lambda: mock_db

    with (
        patch.object(mongodb_manager, "connect", return_value=mock_db),
        patch("app.main.ensure_user_indexes"),
        patch.object(mongodb_manager, "close"),
    ):
        client = TestClient(app)
    return client, mock_collection


def test_register_endpoint_success_and_no_password_hash_exposed() -> None:
    """POST /api/v1/auth/register creates a viewer account and omits password hashes."""
    client, mock_collection = _create_mocked_client()
    inserted_id = ObjectId()
    mock_collection.insert_one.return_value = MagicMock(inserted_id=inserted_id)

    response = client.post(
        "/api/v1/auth/register",
        json={
            "name": "Alice Analyst",
            "email": "  ALICE@Example.COM ",
            "password": "StrongPassword!2026",
        },
    )

    assert response.status_code == 201
    data = response.json()
    assert data["id"] == str(inserted_id)
    assert data["name"] == "Alice Analyst"
    assert data["email"] == "alice@example.com"
    assert data["role"] == "viewer"
    assert data["is_active"] is True
    assert "created_at" in data
    assert "password" not in data
    assert "hashed_password" not in data


def test_register_endpoint_rejects_client_supplied_role() -> None:
    """POST /api/v1/auth/register rejects attempts to supply an admin role."""
    client, mock_collection = _create_mocked_client()

    response = client.post(
        "/api/v1/auth/register",
        json={
            "name": "Mallory",
            "email": "mallory@example.com",
            "password": "StrongPassword!2026",
            "role": "admin",
        },
    )

    assert response.status_code == 422
    mock_collection.insert_one.assert_not_called()


def test_register_endpoint_duplicate_email_returns_409() -> None:
    """POST /api/v1/auth/register maps DuplicateKeyError to HTTP 409 Conflict."""
    client, mock_collection = _create_mocked_client()
    mock_collection.insert_one.side_effect = DuplicateKeyError("duplicate email")

    response = client.post(
        "/api/v1/auth/register",
        json={
            "name": "Alice",
            "email": "alice@example.com",
            "password": "StrongPassword!2026",
        },
    )

    assert response.status_code == 409
    assert response.json() == {
        "detail": "A user with this email address already exists."
    }


def test_login_endpoint_success_returns_bearer_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """POST /api/v1/auth/login returns a valid TokenResponse for valid credentials."""
    monkeypatch.setattr(
        "app.core.security.get_settings",
        lambda: Settings(
            _env_file=None,
            jwt_secret_key=TEST_JWT_SECRET,
            jwt_algorithm="HS256",
            access_token_expire_minutes=30,
        ),
    )

    client, mock_collection = _create_mocked_client()
    user_oid = ObjectId()
    password = "StrongPassword!2026"
    mock_collection.find_one.return_value = {
        "_id": user_oid,
        "name": "Alice",
        "email": "alice@example.com",
        "email_normalized": "alice@example.com",
        "hashed_password": hash_password(password),
        "role": "analyst",
        "is_active": True,
        "created_at": datetime.now(timezone.utc),
    }

    response = client.post(
        "/api/v1/auth/login",
        json={
            "email": "  ALICE@Example.COM ",
            "password": password,
        },
    )

    assert response.status_code == 200
    data = response.json()
    assert set(data.keys()) == {"access_token", "token_type"}
    assert data["token_type"] == "bearer"

    claims = decode_access_token(data["access_token"])
    assert claims["sub"] == str(user_oid)
    assert claims["role"] == "analyst"
    assert claims["type"] == "access"


def test_login_endpoint_invalid_credentials_returns_401() -> None:
    """POST /api/v1/auth/login returns HTTP 401 for wrong password or unknown user."""
    client, mock_collection = _create_mocked_client()
    mock_collection.find_one.return_value = {
        "_id": ObjectId(),
        "name": "Alice",
        "email": "alice@example.com",
        "email_normalized": "alice@example.com",
        "hashed_password": hash_password("CorrectPassword!2026"),
        "role": "viewer",
        "is_active": True,
        "created_at": datetime.now(timezone.utc),
    }

    bad_pw_res = client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": "WrongPassword!9999"},
    )
    assert bad_pw_res.status_code == 401
    assert bad_pw_res.json() == {"detail": "Invalid email or password."}
    assert bad_pw_res.headers.get("www-authenticate") == "Bearer"

    mock_collection.find_one.return_value = None
    unknown_res = client.post(
        "/api/v1/auth/login",
        json={"email": "unknown@example.com", "password": "AnyPassword!2026"},
    )
    assert unknown_res.status_code == 401
    assert unknown_res.json() == {"detail": "Invalid email or password."}


def test_login_endpoint_inactive_account_returns_403() -> None:
    """POST /api/v1/auth/login returns HTTP 403 when the user account is inactive."""
    client, mock_collection = _create_mocked_client()
    password = "StrongPassword!2026"
    mock_collection.find_one.return_value = {
        "_id": ObjectId(),
        "name": "Inactive User",
        "email": "inactive@example.com",
        "email_normalized": "inactive@example.com",
        "hashed_password": hash_password(password),
        "role": "viewer",
        "is_active": False,
        "created_at": datetime.now(timezone.utc),
    }

    response = client.post(
        "/api/v1/auth/login",
        json={"email": "inactive@example.com", "password": password},
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "User account is inactive."}


def test_login_endpoint_does_not_leak_internal_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unexpected internal errors (like missing JWT_SECRET_KEY) return generic 500."""
    monkeypatch.setattr(
        "app.core.security.get_settings",
        lambda: Settings(_env_file=None, jwt_secret_key=None),
    )

    client, mock_collection = _create_mocked_client()
    password = "StrongPassword!2026"
    mock_collection.find_one.return_value = {
        "_id": ObjectId(),
        "name": "Alice",
        "email": "alice@example.com",
        "email_normalized": "alice@example.com",
        "hashed_password": hash_password(password),
        "role": "viewer",
        "is_active": True,
        "created_at": datetime.now(timezone.utc),
    }

    response = client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": password},
    )

    assert response.status_code == 500
    assert response.json() == {"detail": "Unable to process login request."}
    assert "JWT_SECRET_KEY" not in response.text


def test_openapi_schema_includes_auth_routes_and_preserves_existing_routes() -> None:
    """Verify /openapi.json registers auth endpoints alongside / and /health."""
    client, _ = _create_mocked_client()

    openapi_res = client.get("/openapi.json")
    assert openapi_res.status_code == 200
    paths = openapi_res.json()["paths"]

    assert "/api/v1/auth/register" in paths
    assert "post" in paths["/api/v1/auth/register"]
    assert "/api/v1/auth/login" in paths
    assert "post" in paths["/api/v1/auth/login"]
    assert "/" in paths
    assert "/health" in paths
