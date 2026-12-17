"""Mocked unit tests for Stage 7 Step 8 JWT authentication and RBAC dependencies."""

from datetime import datetime, timedelta, timezone
from typing import Annotated, Any
from unittest.mock import MagicMock

from bson import ObjectId
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
import jwt
import pytest

from app.core.config import Settings
from app.core.dependencies import (
    require_admin,
    require_analyst,
    require_authenticated_user,
)
from app.database.mongodb import get_database
from app.schemas.user import UserResponse, UserRole

TEST_JWT_SECRET: str = "unit-test-only-rbac-dependencies-secret-32-bytes"


def _build_test_app_and_collection(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[TestClient, MagicMock]:
    """Create an isolated FastAPI test app wired with RBAC dependencies and mocked DB."""
    monkeypatch.setattr(
        "app.core.security.get_settings",
        lambda: Settings(
            _env_file=None,
            jwt_secret_key=TEST_JWT_SECRET,
            jwt_algorithm="HS256",
            access_token_expire_minutes=30,
        ),
    )

    test_app = FastAPI()
    mock_db = MagicMock()
    mock_collection = MagicMock()
    mock_db.__getitem__.return_value = mock_collection
    test_app.dependency_overrides[get_database] = lambda: mock_db

    @test_app.get("/protected/viewer")
    def viewer_route(
        user: Annotated[UserResponse, Depends(require_authenticated_user)],
    ) -> dict[str, str]:
        return {"id": user.id, "role": user.role.value}

    @test_app.get("/protected/analyst")
    def analyst_route(
        user: Annotated[UserResponse, Depends(require_analyst)],
    ) -> dict[str, str]:
        return {"id": user.id, "role": user.role.value}

    @test_app.get("/protected/admin")
    def admin_route(
        user: Annotated[UserResponse, Depends(require_admin)],
    ) -> dict[str, str]:
        return {"id": user.id, "role": user.role.value}

    return TestClient(test_app), mock_collection


def _make_token(
    user_id: str,
    role: str,
    *,
    expired: bool = False,
    secret: str = TEST_JWT_SECRET,
) -> str:
    """Create a signed JWT token for dependency tests."""
    now = datetime.now(timezone.utc)
    exp = now - timedelta(minutes=5) if expired else now + timedelta(minutes=30)
    return jwt.encode(
        {
            "sub": user_id,
            "role": role,
            "iat": now - timedelta(minutes=10),
            "exp": exp,
            "type": "access",
        },
        secret,
        algorithm="HS256",
    )


def _user_doc(
    user_oid: ObjectId,
    *,
    role: str = "viewer",
    is_active: bool = True,
) -> dict[str, Any]:
    """Build a mocked MongoDB user document."""
    return {
        "_id": user_oid,
        "name": "Test User",
        "email": "user@example.com",
        "email_normalized": "user@example.com",
        "hashed_password": "$argon2id$should-never-be-returned",
        "role": role,
        "is_active": is_active,
        "created_at": datetime.now(timezone.utc),
    }


def test_valid_jwt_authenticates_user(monkeypatch: pytest.MonkeyPatch) -> None:
    """Valid Bearer JWT resolves the active user from MongoDB."""
    client, mock_collection = _build_test_app_and_collection(monkeypatch)
    user_oid = ObjectId()
    mock_collection.find_one.return_value = _user_doc(user_oid, role="viewer")
    token = _make_token(str(user_oid), "viewer")

    response = client.get(
        "/protected/viewer",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200
    assert response.json() == {"id": str(user_oid), "role": "viewer"}


def test_missing_invalid_and_expired_tokens_return_401(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing, malformed, tampered, and expired tokens all return HTTP 401."""
    client, mock_collection = _build_test_app_and_collection(monkeypatch)
    user_oid = ObjectId()

    missing_res = client.get("/protected/viewer")
    assert missing_res.status_code == 401

    bad_scheme_res = client.get(
        "/protected/viewer",
        headers={"Authorization": "Basic abc123"},
    )
    assert bad_scheme_res.status_code == 401

    invalid_res = client.get(
        "/protected/viewer",
        headers={"Authorization": "Bearer not.a.valid.jwt"},
    )
    assert invalid_res.status_code == 401

    wrong_sig_token = _make_token(str(user_oid), "viewer", secret="wrong-secret-32-bytes-minimum-key")
    wrong_sig_res = client.get(
        "/protected/viewer",
        headers={"Authorization": f"Bearer {wrong_sig_token}"},
    )
    assert wrong_sig_res.status_code == 401

    expired_token = _make_token(str(user_oid), "viewer", expired=True)
    expired_res = client.get(
        "/protected/viewer",
        headers={"Authorization": f"Bearer {expired_token}"},
    )
    assert expired_res.status_code == 401
    mock_collection.find_one.assert_not_called()


def test_missing_user_in_mongodb_returns_401(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valid JWT for a deleted/missing MongoDB user is rejected with HTTP 401."""
    client, mock_collection = _build_test_app_and_collection(monkeypatch)
    user_oid = ObjectId()
    mock_collection.find_one.return_value = None
    token = _make_token(str(user_oid), "admin")

    response = client.get(
        "/protected/admin",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


def test_inactive_user_in_mongodb_returns_403(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valid JWT for a deactivated user is rejected with HTTP 403."""
    client, mock_collection = _build_test_app_and_collection(monkeypatch)
    user_oid = ObjectId()
    mock_collection.find_one.return_value = _user_doc(
        user_oid, role="admin", is_active=False
    )
    token = _make_token(str(user_oid), "admin")

    response = client.get(
        "/protected/viewer",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "User account is inactive."}


def test_rbac_permissions_for_admin_analyst_and_viewer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Admin, Analyst, and Viewer permission boundaries across RBAC routes."""
    client, mock_collection = _build_test_app_and_collection(monkeypatch)
    user_oid = ObjectId()

    # Admin can access viewer, analyst, and admin endpoints.
    mock_collection.find_one.return_value = _user_doc(user_oid, role=UserRole.ADMIN.value)
    admin_headers = {"Authorization": f"Bearer {_make_token(str(user_oid), 'admin')}"}
    assert client.get("/protected/viewer", headers=admin_headers).status_code == 200
    assert client.get("/protected/analyst", headers=admin_headers).status_code == 200
    assert client.get("/protected/admin", headers=admin_headers).status_code == 200

    # Analyst can access viewer and analyst endpoints, but not admin endpoints.
    mock_collection.find_one.return_value = _user_doc(user_oid, role=UserRole.ANALYST.value)
    analyst_headers = {"Authorization": f"Bearer {_make_token(str(user_oid), 'analyst')}"}
    assert client.get("/protected/viewer", headers=analyst_headers).status_code == 200
    assert client.get("/protected/analyst", headers=analyst_headers).status_code == 200
    assert client.get("/protected/admin", headers=analyst_headers).status_code == 403

    # Viewer can access viewer endpoint only; analyst and admin endpoints return 403.
    mock_collection.find_one.return_value = _user_doc(user_oid, role=UserRole.VIEWER.value)
    viewer_headers = {"Authorization": f"Bearer {_make_token(str(user_oid), 'viewer')}"}
    assert client.get("/protected/viewer", headers=viewer_headers).status_code == 200
    assert client.get("/protected/analyst", headers=viewer_headers).status_code == 403
    assert client.get("/protected/admin", headers=viewer_headers).status_code == 403


def test_role_changes_in_mongodb_override_stale_token_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RBAC uses the live MongoDB role rather than trusting a stale JWT role claim."""
    client, mock_collection = _build_test_app_and_collection(monkeypatch)
    user_oid = ObjectId()

    # Token claims admin, but MongoDB downgraded user to viewer.
    stale_admin_token = _make_token(str(user_oid), "admin")
    mock_collection.find_one.return_value = _user_doc(user_oid, role="viewer")

    downgraded_admin_res = client.get(
        "/protected/admin",
        headers={"Authorization": f"Bearer {stale_admin_token}"},
    )
    assert downgraded_admin_res.status_code == 403

    downgraded_analyst_res = client.get(
        "/protected/analyst",
        headers={"Authorization": f"Bearer {stale_admin_token}"},
    )
    assert downgraded_analyst_res.status_code == 403

    viewer_res = client.get(
        "/protected/viewer",
        headers={"Authorization": f"Bearer {stale_admin_token}"},
    )
    assert viewer_res.status_code == 200
    assert viewer_res.json()["role"] == "viewer"

    # Token claims viewer, but MongoDB promoted user to admin.
    stale_viewer_token = _make_token(str(user_oid), "viewer")
    mock_collection.find_one.return_value = _user_doc(user_oid, role="admin")
    promoted_res = client.get(
        "/protected/admin",
        headers={"Authorization": f"Bearer {stale_viewer_token}"},
    )
    assert promoted_res.status_code == 200
    assert promoted_res.json()["role"] == "admin"
