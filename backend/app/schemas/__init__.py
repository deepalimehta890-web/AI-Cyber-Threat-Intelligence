"""Pydantic schemas for user management and authentication."""

from app.schemas.auth import TokenResponse, UserLoginRequest
from app.schemas.ingestion import LogUploadResponse, LogUploadStatus
from app.schemas.log import (
    LogSeverity,
    NormalizedSecurityLog,
    SecurityLogBatchRequest,
    SecurityLogResponse,
)
from app.schemas.user import (
    DEFAULT_PUBLIC_ROLE,
    UserRegisterRequest,
    UserResponse,
    UserRole,
    UserRoleUpdateRequest,
    UserStatusUpdateRequest,
    normalize_email,
)

__all__ = [
    "DEFAULT_PUBLIC_ROLE",
    "LogSeverity",
    "LogUploadResponse",
    "LogUploadStatus",
    "NormalizedSecurityLog",
    "SecurityLogBatchRequest",
    "SecurityLogResponse",
    "TokenResponse",
    "UserLoginRequest",
    "UserRegisterRequest",
    "UserResponse",
    "UserRole",
    "UserRoleUpdateRequest",
    "UserStatusUpdateRequest",
    "normalize_email",
]
