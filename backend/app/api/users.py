"""Admin-protected user management API endpoints."""

import logging
from typing import Annotated

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException, status

from app.core.dependencies import get_user_repository, require_admin
from app.database.mongodb import MongoDBConnectionError
from app.database.user_repository import UserRepository, UserRepositoryError
from app.schemas.user import (
    UserResponse,
    UserRoleUpdateRequest,
    UserStatusUpdateRequest,
)

logger: logging.Logger = logging.getLogger(__name__)

router: APIRouter = APIRouter(
    prefix="/api/v1/users",
    tags=["Users"],
)


@router.get(
    "",
    response_model=list[UserResponse],
    status_code=status.HTTP_200_OK,
    summary="List registered user accounts (Admin only)",
)
def list_users(
    _admin_user: Annotated[UserResponse, Depends(require_admin)],
    user_repository: Annotated[UserRepository, Depends(get_user_repository)],
) -> list[UserResponse]:
    """List registered user accounts without exposing password hashes."""
    try:
        return user_repository.list_users()
    except (UserRepositoryError, MongoDBConnectionError):
        logger.error("Failed to list users due to a database error.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="User service is temporarily unavailable.",
        ) from None


def _validate_object_id(user_id: str) -> str:
    """Validate MongoDB ObjectId string format or raise HTTP 400."""
    cleaned: str = user_id.strip()
    if not cleaned or not ObjectId.is_valid(cleaned):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid user ID format.",
        )
    return cleaned


@router.get(
    "/{user_id}",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve a user by ID (Admin only)",
)
def get_user_by_id(
    user_id: str,
    _admin_user: Annotated[UserResponse, Depends(require_admin)],
    user_repository: Annotated[UserRepository, Depends(get_user_repository)],
) -> UserResponse:
    """Fetch a user's password-free profile by MongoDB ObjectId."""
    validated_id: str = _validate_object_id(user_id)
    try:
        user: UserResponse | None = user_repository.get_by_id(validated_id)
    except (UserRepositoryError, MongoDBConnectionError):
        logger.error("Failed to fetch user due to a database error.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="User service is temporarily unavailable.",
        ) from None

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found.",
        )
    return user


@router.patch(
    "/{user_id}/role",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Update a user's role (Admin only)",
)
def update_user_role(
    user_id: str,
    payload: UserRoleUpdateRequest,
    _admin_user: Annotated[UserResponse, Depends(require_admin)],
    user_repository: Annotated[UserRepository, Depends(get_user_repository)],
) -> UserResponse:
    """Update a user's RBAC role and return the updated UserResponse."""
    validated_id: str = _validate_object_id(user_id)
    try:
        updated_user: UserResponse | None = user_repository.update_role(
            validated_id, payload.role
        )
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid user role.",
        ) from None
    except (UserRepositoryError, MongoDBConnectionError):
        logger.error("Failed to update user role due to a database error.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="User service is temporarily unavailable.",
        ) from None

    if updated_user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found.",
        )
    return updated_user


@router.patch(
    "/{user_id}/status",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Activate or deactivate a user account (Admin only)",
)
def update_user_status(
    user_id: str,
    payload: UserStatusUpdateRequest,
    _admin_user: Annotated[UserResponse, Depends(require_admin)],
    user_repository: Annotated[UserRepository, Depends(get_user_repository)],
) -> UserResponse:
    """Toggle a user's is_active status and return the updated UserResponse."""
    validated_id: str = _validate_object_id(user_id)
    try:
        updated_user: UserResponse | None = user_repository.set_active_status(
            validated_id, payload.is_active
        )
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid account status value.",
        ) from None
    except (UserRepositoryError, MongoDBConnectionError):
        logger.error("Failed to update user status due to a database error.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="User service is temporarily unavailable.",
        ) from None

    if updated_user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found.",
        )
    return updated_user
