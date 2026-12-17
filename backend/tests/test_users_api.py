"""Mocked API tests for Stage 7 Step 9 protected /auth/me and /users endpoints."""

from datetime import datetime, timedelta, timezone
from typing import Any, Iterator
from unittest.mock import MagicMock, patch

from bson import ObjectId
from fastapi.testclient import TestClient
import jwt
import pytest
from pymongo import ReturnDocument

from app.core.config import Settings
from app.database.mongodb import get_database, mongodb_manager
from app.main import app

TEST_JWT_SECRET: str = "unit-test-only-protected-users-api-secret-32-bytes"


@pytest.fixture(autouse=True)
def cleanup_dependency_overrides() -> Iterator[None]:
    """Ensure FastAPI dependency overrides are cleared after every test."""
    app.dependency_overrides.clear()
    yield
    app.dependency_overrides.clear()


def _create_mocked_client(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[TestClient, MagicMock]:
    """Create a TestClient with mocked MongoDB and deterministic JWT config."""
    monkeypatch.setattr(
        "app.core.security.get_settings",
        lambda: Settings(
            _env_file=None,
            jwt_secret_key=TEST_JWT_SECRET,
            jwt_algorithm="HS256",
            access_token_expire_minutes=30,
        ),
    )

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


def _make_token(user_id: str, role: str) -> str:
    """Create a signed access JWT for API tests."""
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


def _user_doc(
    user_oid: ObjectId,
    *,
    name: str = "Alice User",
    email: str = "alice@example.com",
    role: str = "viewer",
    is_active: bool = True,
) -> dict[str, Any]:
    """Build a mocked MongoDB user document with sensitive fields present."""
    return {
        "_id": user_oid,
        "name": name,
        "email": email,
        "email_normalized": email,
        "hashed_password": "$argon2id$must-never-appear-in-responses",
        "role": role,
        "is_active": is_active,
        "created_at": datetime.now(timezone.utc),
    }


def test_auth_me_returns_authenticated_user_without_password_hash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GET /api/v1/auth/me returns the authenticated user's sanitized profile."""
    client, mock_collection = _create_mocked_client(monkeypatch)
    user_oid = ObjectId()
    mock_collection.find_one.return_value = _user_doc(user_oid, role="analyst")

    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {_make_token(str(user_oid), 'analyst')}"},
    )

    assert response.status_code == 200
    data = response.json()
    assert data["id"] == str(user_oid)
    assert data["email"] == "alice@example.com"
    assert data["role"] == "analyst"
    assert data["is_active"] is True
    assert "hashed_password" not in data
    assert "password" not in data


def test_auth_me_rejects_missing_and_invalid_tokens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GET /api/v1/auth/me rejects missing and invalid Bearer tokens with 401."""
    client, _ = _create_mocked_client(monkeypatch)

    assert client.get("/api/v1/auth/me").status_code == 401
    assert (
        client.get(
            "/api/v1/auth/me",
            headers={"Authorization": "Bearer invalid.jwt.token"},
        ).status_code
        == 401
    )


def test_viewer_and_analyst_denied_admin_user_endpoints(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Viewer and analyst users receive HTTP 403 on all admin user endpoints."""
    client, mock_collection = _create_mocked_client(monkeypatch)
    caller_oid = ObjectId()
    target_oid = ObjectId()

    for role in ("viewer", "analyst"):
        mock_collection.find_one.return_value = _user_doc(caller_oid, role=role)
        headers = {"Authorization": f"Bearer {_make_token(str(caller_oid), role)}"}

        assert client.get(f"/api/v1/users/{target_oid}", headers=headers).status_code == 403
        assert (
            client.patch(
                f"/api/v1/users/{target_oid}/role",
                json={"role": "admin"},
                headers=headers,
            ).status_code
            == 403
        )
        assert (
            client.patch(
                f"/api/v1/users/{target_oid}/status",
                json={"is_active": False},
                headers=headers,
            ).status_code
            == 403
        )


def test_admin_can_lookup_user_by_id_without_exposing_hash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GET /api/v1/users/{user_id} returns target user profile for admins."""
    client, mock_collection = _create_mocked_client(monkeypatch)
    admin_oid = ObjectId()
    target_oid = ObjectId()

    mock_collection.find_one.side_effect = [
        _user_doc(admin_oid, name="Admin", email="admin@example.com", role="admin"),
        _user_doc(target_oid, name="Target", email="target@example.com", role="viewer"),
    ]

    response = client.get(
        f"/api/v1/users/{target_oid}",
        headers={"Authorization": f"Bearer {_make_token(str(admin_oid), 'admin')}"},
    )

    assert response.status_code == 200
    data = response.json()
    assert data["id"] == str(target_oid)
    assert data["email"] == "target@example.com"
    assert data["role"] == "viewer"
    assert "hashed_password" not in data
    assert "password" not in data


def test_admin_can_update_user_role(monkeypatch: pytest.MonkeyPatch) -> None:
    """PATCH /api/v1/users/{user_id}/role updates role and excludes password hash."""
    client, mock_collection = _create_mocked_client(monkeypatch)
    admin_oid = ObjectId()
    target_oid = ObjectId()

    mock_collection.find_one.return_value = _user_doc(
        admin_oid, name="Admin", email="admin@example.com", role="admin"
    )
    mock_collection.find_one_and_update.return_value = _user_doc(
        target_oid, name="Target", email="target@example.com", role="analyst"
    )

    response = client.patch(
        f"/api/v1/users/{target_oid}/role",
        json={"role": "analyst"},
        headers={"Authorization": f"Bearer {_make_token(str(admin_oid), 'admin')}"},
    )

    assert response.status_code == 200
    data = response.json()
    assert data["id"] == str(target_oid)
    assert data["role"] == "analyst"
    assert "hashed_password" not in data
    mock_collection.find_one_and_update.assert_called_once_with(
        {"_id": target_oid},
        {"$set": {"role": "analyst"}},
        return_document=ReturnDocument.AFTER,
    )


def test_admin_can_activate_and_deactivate_account(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PATCH /api/v1/users/{user_id}/status toggles is_active safely."""
    client, mock_collection = _create_mocked_client(monkeypatch)
    admin_oid = ObjectId()
    target_oid = ObjectId()
    headers = {"Authorization": f"Bearer {_make_token(str(admin_oid), 'admin')}"}

    mock_collection.find_one.return_value = _user_doc(
        admin_oid, name="Admin", email="admin@example.com", role="admin"
    )
    mock_collection.find_one_and_update.side_effect = [
        _user_doc(target_oid, role="viewer", is_active=False),
        _user_doc(target_oid, role="viewer", is_active=True),
    ]

    deactivate_res = client.patch(
        f"/api/v1/users/{target_oid}/status",
        json={"is_active": False},
        headers=headers,
    )
    assert deactivate_res.status_code == 200
    assert deactivate_res.json()["is_active"] is False
    assert "hashed_password" not in deactivate_res.json()

    activate_res = client.patch(
        f"/api/v1/users/{target_oid}/status",
        json={"is_active": True},
        headers=headers,
    )
    assert activate_res.status_code == 200
    assert activate_res.json()["is_active"] is True
    assert "hashed_password" not in activate_res.json()


def test_admin_endpoints_reject_invalid_ids_missing_users_and_invalid_roles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Invalid IDs return 400, unknown IDs return 404, and invalid roles return 422."""
    client, mock_collection = _create_mocked_client(monkeypatch)
    admin_oid = ObjectId()
    missing_oid = ObjectId()
    headers = {"Authorization": f"Bearer {_make_token(str(admin_oid), 'admin')}"}

    mock_collection.find_one.return_value = _user_doc(
        admin_oid, name="Admin", email="admin@example.com", role="admin"
    )

    assert client.get("/api/v1/users/not-an-object-id", headers=headers).status_code == 400
    assert (
        client.patch(
            "/api/v1/users/not-an-object-id/role",
            json={"role": "analyst"},
            headers=headers,
        ).status_code
        == 400
    )
    assert (
        client.patch(
            "/api/v1/users/not-an-object-id/status",
            json={"is_active": False},
            headers=headers,
        ).status_code
        == 400
    )

    assert (
        client.patch(
            f"/api/v1/users/{missing_oid}/role",
            json={"role": "superadmin"},
            headers=headers,
        ).status_code
        == 422
    )

    mock_collection.find_one.side_effect = [
        _user_doc(admin_oid, name="Admin", email="admin@example.com", role="admin"),
        None,
    ]
    assert client.get(f"/api/v1/users/{missing_oid}", headers=headers).status_code == 404

    mock_collection.find_one.side_effect = None
    mock_collection.find_one.return_value = _user_doc(
        admin_oid, name="Admin", email="admin@example.com", role="admin"
    )
    mock_collection.find_one_and_update.return_value = None
    assert (
        client.patch(
            f"/api/v1/users/{missing_oid}/role",
            json={"role": "analyst"},
            headers=headers,
        ).status_code
        == 404
    )
    assert (
        client.patch(
            f"/api/v1/users/{missing_oid}/status",
            json={"is_active": False},
            headers=headers,
        ).status_code
        == 404
    )


def test_openapi_includes_protected_auth_and_user_routes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OpenAPI schema exposes /auth/me and all /users admin endpoints."""
    client, _ = _create_mocked_client(monkeypatch)
    paths = client.get("/openapi.json").json()["paths"]

    assert "get" in paths["/api/v1/auth/me"]
    assert "get" in paths["/api/v1/users/{user_id}"]
    assert "patch" in paths["/api/v1/users/{user_id}/role"]
    assert "patch" in paths["/api/v1/users/{user_id}/status"]
