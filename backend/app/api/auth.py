"""Authentication API endpoints for user registration and login."""

import logging
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, status
from pymongo.database import Database

from app.core.dependencies import require_authenticated_user
from app.database.mongodb import MongoDBConnectionError, get_database
from app.database.user_repository import DuplicateEmailError, UserRepository, UserRepositoryError
from app.schemas.auth import TokenResponse, UserLoginRequest
from app.schemas.user import UserRegisterRequest, UserResponse
from app.services.auth_service import (
    AuthService,
    InactiveUserError,
    InvalidCredentialsError,
)

logger: logging.Logger = logging.getLogger(__name__)

router: APIRouter = APIRouter(
    prefix="/api/v1/auth",
    tags=["Authentication"],
)


def get_auth_service(
    database: Annotated[Database[dict[str, Any]], Depends(get_database)],
) -> AuthService:
    """Provide an AuthService instance backed by the active MongoDB database."""
    return AuthService(user_repository=UserRepository(database=database))


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account",
)
def register_user(
    payload: UserRegisterRequest,
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
) -> UserResponse:
    """Register a new viewer user and return the sanitized user profile."""
    try:
        return auth_service.register_user(payload)
    except DuplicateEmailError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email address already exists.",
        ) from None
    except (UserRepositoryError, MongoDBConnectionError):
        logger.error("User registration failed due to a database error.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is temporarily unavailable.",
        ) from None
    except Exception:
        logger.error("Unexpected error during user registration.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to process registration request.",
        ) from None


@router.post(
    "/login",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Authenticate user and issue JWT access token",
)
def login_user(
    credentials: UserLoginRequest,
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
) -> TokenResponse:
    """Verify user credentials and issue a signed bearer access token."""
    try:
        return auth_service.login(credentials)
    except InvalidCredentialsError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None
    except InactiveUserError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive.",
        ) from None
    except (UserRepositoryError, MongoDBConnectionError):
        logger.error("User login failed due to a database error.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is temporarily unavailable.",
        ) from None
    except Exception:
        logger.error("Unexpected error during user login.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to process login request.",
        ) from None


@router.get(
    "/me",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Get the currently authenticated user profile",
)
def read_current_user(
    current_user: Annotated[UserResponse, Depends(require_authenticated_user)],
) -> UserResponse:
    """Return the authenticated user's password-free profile."""
    return current_user
