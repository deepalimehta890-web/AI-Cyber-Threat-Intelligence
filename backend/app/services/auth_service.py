"""Authentication service coordinating credential verification and JWT issuance."""

import logging
from typing import Any

from app.core.security import create_access_token, verify_password
from app.database.user_repository import UserRepository
from app.schemas.auth import TokenResponse, UserLoginRequest
from app.schemas.user import UserRegisterRequest, UserResponse, UserRole

logger: logging.Logger = logging.getLogger(__name__)


class AuthenticationError(RuntimeError):
    """Base exception for authentication failures."""


class InvalidCredentialsError(AuthenticationError):
    """Raised when the supplied email or password is invalid."""


class InactiveUserError(AuthenticationError):
    """Raised when an inactive user attempts to authenticate."""


class AuthService:
    """Business-logic service for user registration, credential checks, and token issuance."""

    def __init__(self, user_repository: UserRepository | None = None) -> None:
        """Initialize the service with an optional injected UserRepository."""
        self._user_repository: UserRepository = (
            user_repository if user_repository is not None else UserRepository()
        )

    def register_user(self, user_data: UserRegisterRequest) -> UserResponse:
        """Register a new viewer user via the user repository."""
        return self._user_repository.create_user(user_data)

    def authenticate_user(self, email: str, password: str) -> UserResponse:
        """Verify user credentials and account status, returning a password-free UserResponse."""
        if not isinstance(email, str) or not email.strip() or not password:
            raise InvalidCredentialsError("Invalid email or password.")

        user_record: dict[str, Any] | None = (
            self._user_repository.get_auth_record_by_email(email)
        )
        if user_record is None:
            logger.warning("Authentication failed: invalid credentials.")
            raise InvalidCredentialsError("Invalid email or password.")

        stored_hash: Any = user_record.get("hashed_password")
        if not isinstance(stored_hash, str) or not verify_password(
            password, stored_hash
        ):
            logger.warning("Authentication failed: invalid credentials.")
            raise InvalidCredentialsError("Invalid email or password.")

        if not user_record.get("is_active", True):
            logger.warning("Authentication rejected: inactive user account.")
            raise InactiveUserError("User account is inactive.")

        validated_role: UserRole = UserRole(user_record["role"])
        return UserResponse.model_validate(
            {
                "id": str(user_record["_id"]),
                "name": user_record["name"],
                "email": user_record["email"],
                "role": validated_role,
                "is_active": True,
                "created_at": user_record["created_at"],
            }
        )

    def login(self, credentials: UserLoginRequest) -> TokenResponse:
        """Authenticate login credentials and return a signed JWT bearer token."""
        user: UserResponse = self.authenticate_user(
            str(credentials.email), credentials.password
        )
        access_token: str = create_access_token(
            user_id=user.id,
            role=user.role.value,
        )
        return TokenResponse(access_token=access_token, token_type="bearer")
