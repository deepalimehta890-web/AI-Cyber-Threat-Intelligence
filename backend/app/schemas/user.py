"""User domain roles and Pydantic v2 request/response schemas."""

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class UserRole(StrEnum):
    """Supported authorization roles for platform users."""

    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


DEFAULT_PUBLIC_ROLE: UserRole = UserRole.VIEWER


def normalize_email(value: Any) -> Any:
    """Strip surrounding whitespace and lowercase email strings prior to validation."""
    if isinstance(value, str):
        return value.strip().lower()
    return value


class UserRegisterRequest(BaseModel):
    """Public user registration payload; role cannot be supplied by callers."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)

    @field_validator("name", mode="before")
    @classmethod
    def _strip_name(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip()
        return value

    @field_validator("email", mode="before")
    @classmethod
    def _normalize_email(cls, value: Any) -> Any:
        return normalize_email(value)

    @field_validator("password")
    @classmethod
    def _reject_blank_password(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Password must not be blank or whitespace only.")
        return value


class UserResponse(BaseModel):
    """Public user representation that never exposes password fields."""

    model_config = ConfigDict(from_attributes=True, extra="ignore")

    id: str
    name: str
    email: EmailStr
    role: UserRole = DEFAULT_PUBLIC_ROLE
    is_active: bool = True
    created_at: datetime


class UserRoleUpdateRequest(BaseModel):
    """Admin payload for updating an existing user's role."""

    model_config = ConfigDict(extra="forbid")

    role: UserRole


class UserStatusUpdateRequest(BaseModel):
    """Admin payload for activating or deactivating an existing user account."""

    model_config = ConfigDict(extra="forbid")

    is_active: bool
