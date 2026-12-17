"""FastAPI dependencies for JWT bearer authentication and role-based access control."""

from collections.abc import Callable
import logging
from typing import Annotated, Any

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pymongo.database import Database

from app.core.security import TokenValidationError, decode_access_token
from app.database.mongodb import MongoDBConnectionError, get_database
from app.database.user_repository import UserRepository, UserRepositoryError
from app.schemas.user import UserResponse, UserRole

logger: logging.Logger = logging.getLogger(__name__)

# Use auto_error=False so missing/malformed Bearer headers consistently yield HTTP 401.
_bearer_scheme: HTTPBearer = HTTPBearer(auto_error=False)


def _unauthorized_exception(detail: str = "Could not validate credentials.") -> HTTPException:
    """Build a standard HTTP 401 Unauthorized exception with Bearer challenge."""
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_user_repository(
    database: Annotated[Database[dict[str, Any]], Depends(get_database)],
) -> UserRepository:
    """Provide a UserRepository bound to the active MongoDB database."""
    return UserRepository(database=database)


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
    user_repository: Annotated[UserRepository, Depends(get_user_repository)],
) -> UserResponse:
    """Authenticate a Bearer JWT and return the active user from MongoDB."""
    if (
        credentials is None
        or credentials.scheme.lower() != "bearer"
        or not credentials.credentials.strip()
    ):
        raise _unauthorized_exception("Missing or invalid authentication credentials.")

    try:
        payload: dict[str, Any] = decode_access_token(credentials.credentials)
    except TokenValidationError:
        raise _unauthorized_exception() from None
    except ValueError:
        logger.error("JWT validation failed due to server configuration error.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Authentication service configuration error.",
        ) from None

    user_id: Any = payload.get("sub")
    token_role: Any = payload.get("role")
    if not isinstance(user_id, str) or not isinstance(token_role, str):
        raise _unauthorized_exception()

    try:
        UserRole(token_role)
    except ValueError:
        raise _unauthorized_exception() from None

    try:
        # Always load the authoritative user status and role from MongoDB.
        user: UserResponse | None = user_repository.get_by_id(user_id)
    except (UserRepositoryError, MongoDBConnectionError):
        logger.error("Database error while resolving authenticated user.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is temporarily unavailable.",
        ) from None

    if user is None:
        raise _unauthorized_exception()

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive.",
        )

    return user


def require_authenticated_user(
    current_user: Annotated[UserResponse, Depends(get_current_user)],
) -> UserResponse:
    """Require any active authenticated user (admin, analyst, or viewer)."""
    return current_user


def require_roles(*allowed_roles: UserRole) -> Callable[[UserResponse], UserResponse]:
    """Create a FastAPI dependency enforcing that the user holds an allowed role."""
    allowed: frozenset[UserRole] = frozenset(allowed_roles)

    def _role_checker(
        current_user: Annotated[UserResponse, Depends(require_authenticated_user)],
    ) -> UserResponse:
        if current_user.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions.",
            )
        return current_user

    return _role_checker


# Pre-configured RBAC dependencies following least-privilege role hierarchy.
require_analyst: Callable[[UserResponse], UserResponse] = require_roles(
    UserRole.ADMIN,
    UserRole.ANALYST,
)
require_admin: Callable[[UserResponse], UserResponse] = require_roles(UserRole.ADMIN)
