"""Unit tests for Stage 7 Step 4 user and authentication Pydantic schemas."""

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from app.schemas import (
    DEFAULT_PUBLIC_ROLE,
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
    UserRole,
)


def test_valid_registration_data_and_email_normalization() -> None:
    """Valid registration normalizes email/name and passes validation."""
    payload = UserRegisterRequest(
        name="  Alice Analyst  ",
        email="  Alice.Analyst@Example.COM  ",
        password="StrongPassword!2026",
    )

    assert payload.name == "Alice Analyst"
    assert payload.email == "alice.analyst@example.com"
    assert payload.password == "StrongPassword!2026"


def test_invalid_email_rejected_on_register_and_login() -> None:
    """Malformed emails raise ValidationError for both registration and login."""
    with pytest.raises(ValidationError):
        UserRegisterRequest(
            name="Alice",
            email="not-an-email",
            password="StrongPassword!2026",
        )

    with pytest.raises(ValidationError):
        UserLoginRequest(
            email="invalid@@example",
            password="StrongPassword!2026",
        )


def test_login_email_normalization() -> None:
    """Login schema strips whitespace and lowercases the email address."""
    payload = UserLoginRequest(
        email="  SEC.OPS@Example.ORG ",
        password="AnyValidPassword",
    )
    assert payload.email == "sec.ops@example.org"


def test_registration_password_length_validation() -> None:
    """Registration rejects short, blank, or overly long passwords."""
    with pytest.raises(ValidationError):
        UserRegisterRequest(
            name="Alice",
            email="alice@example.com",
            password="short",
        )

    with pytest.raises(ValidationError):
        UserRegisterRequest(
            name="Alice",
            email="alice@example.com",
            password="        ",
        )

    with pytest.raises(ValidationError):
        UserRegisterRequest(
            name="Alice",
            email="alice@example.com",
            password="x" * 129,
        )


def test_public_registration_cannot_assign_admin_role() -> None:
    """Supplying a role field in public registration input is rejected."""
    assert "role" not in UserRegisterRequest.model_fields

    with pytest.raises(ValidationError):
        UserRegisterRequest(
            name="Mallory",
            email="mallory@example.com",
            password="StrongPassword!2026",
            role="admin",  # type: ignore[call-arg]
        )


def test_user_roles_enum_and_default_public_role_is_viewer() -> None:
    """UserRole defines expected roles and defaults public users to viewer."""
    assert {role.value for role in UserRole} == {"admin", "analyst", "viewer"}
    assert DEFAULT_PUBLIC_ROLE == UserRole.VIEWER

    user = UserResponse(
        id="507f1f77bcf86cd799439011",
        name="Bob Viewer",
        email="bob@example.com",
        created_at=datetime.now(timezone.utc),
    )
    assert user.role == UserRole.VIEWER
    assert user.is_active is True


def test_user_response_never_exposes_password_fields() -> None:
    """UserResponse omits password and hashed_password even if present in source data."""
    assert "password" not in UserResponse.model_fields
    assert "hashed_password" not in UserResponse.model_fields

    created_at = datetime.now(timezone.utc)
    response = UserResponse.model_validate(
        {
            "id": "507f1f77bcf86cd799439011",
            "name": "Alice",
            "email": "alice@example.com",
            "role": "analyst",
            "is_active": True,
            "created_at": created_at,
            "password": "plaintext-should-not-leak",
            "hashed_password": "$argon2id$should-not-leak",
        }
    )

    dumped = response.model_dump()
    assert "password" not in dumped
    assert "hashed_password" not in dumped
    assert set(dumped.keys()) == {
        "id",
        "name",
        "email",
        "role",
        "is_active",
        "created_at",
    }


def test_token_response_serialization() -> None:
    """TokenResponse defaults token_type to bearer and serializes cleanly."""
    token_res = TokenResponse(access_token="jwt.token.value")
    assert token_res.model_dump() == {
        "access_token": "jwt.token.value",
        "token_type": "bearer",
    }
