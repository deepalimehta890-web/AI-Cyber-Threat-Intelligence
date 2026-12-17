"""Mocked unit tests for Stage 7 Step 6 AuthService."""

from datetime import datetime, timezone
import logging
from typing import Any
from unittest.mock import MagicMock

from bson import ObjectId
import pytest

from app.core.config import Settings
from app.core.security import decode_access_token, hash_password
from app.schemas.auth import TokenResponse, UserLoginRequest
from app.schemas.user import UserRegisterRequest, UserResponse, UserRole
from app.services.auth_service import (
    AuthService,
    InactiveUserError,
    InvalidCredentialsError,
)

TEST_JWT_SECRET: str = "unit-test-only-auth-service-jwt-secret-32-bytes"


def _sample_user_record(
    *,
    password: str = "StrongAnalystPassword!2026",
    role: str = "analyst",
    is_active: bool = True,
) -> dict[str, Any]:
    """Build a realistic MongoDB user record for mocked repository lookups."""
    return {
        "_id": ObjectId(),
        "name": "Alice Analyst",
        "email": "alice@example.com",
        "email_normalized": "alice@example.com",
        "hashed_password": hash_password(password),
        "role": role,
        "is_active": is_active,
        "created_at": datetime.now(timezone.utc),
    }


def _configure_jwt_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Provide deterministic test JWT settings without touching `.env`."""
    monkeypatch.setattr(
        "app.core.security.get_settings",
        lambda: Settings(
            _env_file=None,
            jwt_secret_key=TEST_JWT_SECRET,
            jwt_algorithm="HS256",
            access_token_expire_minutes=30,
        ),
    )


def test_authenticate_user_and_login_with_valid_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valid credentials return password-free UserResponse and signed JWT TokenResponse."""
    _configure_jwt_settings(monkeypatch)
    password = "StrongAnalystPassword!2026"
    record = _sample_user_record(password=password, role="analyst", is_active=True)

    mock_repo = MagicMock()
    mock_repo.get_auth_record_by_email.return_value = record
    service = AuthService(user_repository=mock_repo)

    user = service.authenticate_user("  ALICE@Example.COM ", password)
    assert isinstance(user, UserResponse)
    assert user.id == str(record["_id"])
    assert user.email == "alice@example.com"
    assert user.role == UserRole.ANALYST
    assert "hashed_password" not in user.model_dump()

    token_response = service.login(
        UserLoginRequest(email="ALICE@Example.COM", password=password)
    )
    assert isinstance(token_response, TokenResponse)
    assert token_response.token_type == "bearer"

    claims = decode_access_token(token_response.access_token)
    assert claims["sub"] == str(record["_id"])
    assert claims["role"] == "analyst"
    assert claims["type"] == "access"


def test_login_rejects_invalid_password_without_exposing_secrets(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Incorrect password raises InvalidCredentialsError and logs no secrets."""
    record = _sample_user_record(password="CorrectPassword!2026")
    wrong_password = "WrongPassword!9999"

    mock_repo = MagicMock()
    mock_repo.get_auth_record_by_email.return_value = record
    service = AuthService(user_repository=mock_repo)

    with caplog.at_level(logging.WARNING):
        with pytest.raises(InvalidCredentialsError, match="Invalid email or password"):
            service.login(
                UserLoginRequest(email="alice@example.com", password=wrong_password)
            )

    assert wrong_password not in caplog.text
    assert record["hashed_password"] not in caplog.text
    assert "alice@example.com" not in caplog.text


def test_login_rejects_unknown_user_with_generic_error() -> None:
    """Missing user returns the same generic InvalidCredentialsError as bad password."""
    mock_repo = MagicMock()
    mock_repo.get_auth_record_by_email.return_value = None
    service = AuthService(user_repository=mock_repo)

    with pytest.raises(InvalidCredentialsError, match="Invalid email or password"):
        service.login(
            UserLoginRequest(email="missing@example.com", password="AnyPassword!2026")
        )


def test_login_rejects_inactive_user(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Inactive users with valid credentials are rejected and receive no token."""
    _configure_jwt_settings(monkeypatch)
    password = "StrongAnalystPassword!2026"
    record = _sample_user_record(password=password, is_active=False)

    mock_repo = MagicMock()
    mock_repo.get_auth_record_by_email.return_value = record
    service = AuthService(user_repository=mock_repo)

    with caplog.at_level(logging.WARNING):
        with pytest.raises(InactiveUserError, match="inactive"):
            service.login(
                UserLoginRequest(email="alice@example.com", password=password)
            )

    assert password not in caplog.text
    assert record["hashed_password"] not in caplog.text


def test_register_user_delegates_to_user_repository() -> None:
    """register_user delegates creation to UserRepository and returns UserResponse."""
    expected = UserResponse(
        id=str(ObjectId()),
        name="Bob Viewer",
        email="bob@example.com",
        role=UserRole.VIEWER,
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )
    mock_repo = MagicMock()
    mock_repo.create_user.return_value = expected

    service = AuthService(user_repository=mock_repo)
    payload = UserRegisterRequest(
        name="Bob Viewer",
        email="bob@example.com",
        password="StrongPassword!2026",
    )

    result = service.register_user(payload)
    assert result == expected
    mock_repo.create_user.assert_called_once_with(payload)
