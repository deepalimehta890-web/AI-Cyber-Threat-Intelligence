"""Unit tests for Stage 7 Step 2 core security utilities."""

from datetime import datetime, timedelta, timezone
from typing import Iterator

import jwt
import pytest

from app.core.config import Settings, get_settings
from app.core.security import (
    TokenValidationError,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)

TEST_JWT_SECRET: str = "unit-test-only-jwt-signing-secret-at-least-32-bytes"


@pytest.fixture(autouse=True)
def reset_settings_cache() -> Iterator[None]:
    """Clear cached Settings before and after each test."""
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _configure_jwt_env(
    monkeypatch: pytest.MonkeyPatch,
    secret: str | None = TEST_JWT_SECRET,
    expire_minutes: str = "30",
) -> None:
    """Configure JWT environment variables and bypass local `.env` for deterministic tests."""
    if secret is None:
        monkeypatch.setattr(
            "app.core.security.get_settings",
            lambda: Settings(_env_file=None, jwt_secret_key=None),
        )
        return

    monkeypatch.setattr(
        "app.core.security.get_settings",
        lambda: Settings(
            _env_file=None,
            jwt_secret_key=secret,
            jwt_algorithm="HS256",
            access_token_expire_minutes=int(expire_minutes),
        ),
    )


def test_hash_password_uses_argon2id_and_salts() -> None:
    """Password hashing produces distinct Argon2id hashes and never stores plaintext."""
    raw_password = "StrongAnalystPassword!2026"
    hash_one = hash_password(raw_password)
    hash_two = hash_password(raw_password)

    assert hash_one != raw_password
    assert hash_one.startswith("$argon2id$")
    assert hash_one != hash_two


def test_verify_password_correct_and_incorrect() -> None:
    """Correct password verifies True; incorrect or malformed hashes return False."""
    raw_password = "StrongAnalystPassword!2026"
    hashed = hash_password(raw_password)

    assert verify_password(raw_password, hashed) is True
    assert verify_password("WrongPassword!2026", hashed) is False
    assert verify_password("", hashed) is False
    assert verify_password(raw_password, "") is False
    assert verify_password(raw_password, "not-a-valid-argon2-hash") is False


def test_create_and_decode_access_token(monkeypatch: pytest.MonkeyPatch) -> None:
    """Valid access token encodes expected claims and decodes cleanly."""
    _configure_jwt_env(monkeypatch, expire_minutes="30")

    token = create_access_token(user_id="user-123", role="analyst")
    payload = decode_access_token(token)

    assert payload["sub"] == "user-123"
    assert payload["role"] == "analyst"
    assert payload["type"] == "access"
    assert isinstance(payload["iat"], int)
    assert isinstance(payload["exp"], int)
    assert payload["exp"] > payload["iat"]


def test_decode_rejects_expired_token(monkeypatch: pytest.MonkeyPatch) -> None:
    """Expired JWT tokens are rejected with TokenValidationError."""
    _configure_jwt_env(monkeypatch)
    now = datetime.now(timezone.utc)
    expired_token = jwt.encode(
        {
            "sub": "user-123",
            "role": "analyst",
            "iat": now - timedelta(minutes=10),
            "exp": now - timedelta(minutes=1),
            "type": "access",
        },
        TEST_JWT_SECRET,
        algorithm="HS256",
    )

    with pytest.raises(TokenValidationError, match="expired"):
        decode_access_token(expired_token)


def test_decode_rejects_tampered_or_malformed_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tampered signatures, wrong secrets, and malformed tokens are rejected."""
    _configure_jwt_env(monkeypatch)
    token = create_access_token(user_id="user-123", role="viewer")

    header, payload_part, signature = token.split(".")
    tampered_signature = ("A" if signature[0] != "A" else "B") + signature[1:]
    tampered_token = f"{header}.{payload_part}.{tampered_signature}"

    with pytest.raises(TokenValidationError, match="Invalid access token"):
        decode_access_token(tampered_token)

    wrong_secret_token = jwt.encode(
        {
            "sub": "user-123",
            "role": "admin",
            "iat": datetime.now(timezone.utc),
            "exp": datetime.now(timezone.utc) + timedelta(minutes=10),
            "type": "access",
        },
        "completely-different-signing-key-32-bytes",
        algorithm="HS256",
    )
    with pytest.raises(TokenValidationError, match="Invalid access token"):
        decode_access_token(wrong_secret_token)

    with pytest.raises(TokenValidationError):
        decode_access_token("not.a.jwt")


def test_decode_rejects_invalid_token_type(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tokens with a type claim other than 'access' are rejected."""
    _configure_jwt_env(monkeypatch)
    now = datetime.now(timezone.utc)
    refresh_token = jwt.encode(
        {
            "sub": "user-123",
            "role": "analyst",
            "iat": now,
            "exp": now + timedelta(minutes=15),
            "type": "refresh",
        },
        TEST_JWT_SECRET,
        algorithm="HS256",
    )

    with pytest.raises(TokenValidationError, match="Invalid token type"):
        decode_access_token(refresh_token)


def test_missing_jwt_secret_raises_value_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing JWT_SECRET_KEY prevents both token creation and token decoding."""
    _configure_jwt_env(monkeypatch, secret=None)

    with pytest.raises(ValueError, match="JWT_SECRET_KEY"):
        create_access_token(user_id="user-123", role="analyst")

    with pytest.raises(ValueError, match="JWT_SECRET_KEY"):
        decode_access_token("header.payload.signature")
