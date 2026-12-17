"""Core security utilities for Argon2id password hashing and PyJWT access tokens."""

from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from jwt import ExpiredSignatureError, InvalidTokenError
from pwdlib import PasswordHash
from pwdlib.exceptions import UnknownHashError
from pwdlib.hashers.argon2 import Argon2Hasher

from app.core.config import Settings, get_settings

ACCESS_TOKEN_TYPE: str = "access"

# Argon2id password hasher instance using pwdlib's recommended defaults.
_password_hash: PasswordHash = PasswordHash((Argon2Hasher(),))


class TokenValidationError(ValueError):
    """Raised when a JWT access token is missing, expired, malformed, or invalid."""


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    if not password:
        raise ValueError("Password must not be empty.")
    return _password_hash.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against a stored Argon2id hash."""
    if not plain_password or not hashed_password:
        return False
    try:
        return _password_hash.verify(plain_password, hashed_password)
    except (UnknownHashError, ValueError):
        return False


def _get_validated_jwt_config() -> tuple[str, str, int]:
    """Read and validate JWT secret, algorithm, and expiration from Settings."""
    current_settings: Settings = get_settings()
    secret_key: str = current_settings.get_jwt_secret_key()
    algorithm: str = current_settings.jwt_algorithm.strip()
    if not algorithm or algorithm.lower() == "none":
        raise ValueError("JWT_ALGORITHM must specify a valid signing algorithm.")
    return secret_key, algorithm, current_settings.access_token_expire_minutes


def create_access_token(user_id: str, role: str) -> str:
    """Create a signed JWT access token with required identity and expiry claims."""
    if not user_id or not user_id.strip():
        raise ValueError("user_id must not be empty.")
    if not role or not role.strip():
        raise ValueError("role must not be empty.")

    secret_key, algorithm, expire_minutes = _get_validated_jwt_config()
    issued_at: datetime = datetime.now(timezone.utc)
    expires_at: datetime = issued_at + timedelta(minutes=expire_minutes)

    payload: dict[str, Any] = {
        "sub": user_id,
        "role": role,
        "iat": issued_at,
        "exp": expires_at,
        "type": ACCESS_TOKEN_TYPE,
    }
    return jwt.encode(payload, secret_key, algorithm=algorithm)


def decode_access_token(token: str) -> dict[str, Any]:
    """Verify a JWT access token's signature, expiration, and claims and return its payload."""
    if not token or not token.strip():
        raise TokenValidationError("Access token must not be empty.")

    secret_key, algorithm, _ = _get_validated_jwt_config()
    try:
        payload: dict[str, Any] = jwt.decode(
            token,
            secret_key,
            algorithms=[algorithm],
            options={
                "verify_signature": True,
                "verify_exp": True,
                "require": ["sub", "role", "iat", "exp", "type"],
            },
        )
    except ExpiredSignatureError:
        raise TokenValidationError("Access token has expired.") from None
    except InvalidTokenError:
        raise TokenValidationError("Invalid access token.") from None

    if payload.get("type") != ACCESS_TOKEN_TYPE:
        raise TokenValidationError("Invalid token type.")

    subject: Any = payload.get("sub")
    role: Any = payload.get("role")
    if not isinstance(subject, str) or not subject.strip():
        raise TokenValidationError("Invalid token subject claim.")
    if not isinstance(role, str) or not role.strip():
        raise TokenValidationError("Invalid token role claim.")

    return payload
