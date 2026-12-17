"""Authentication request and token response Pydantic v2 schemas."""

from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.schemas.user import normalize_email


class UserLoginRequest(BaseModel):
    """Credentials payload submitted when authenticating an existing user."""

    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)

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


class TokenResponse(BaseModel):
    """JWT bearer access token response returned after successful authentication."""

    model_config = ConfigDict(extra="forbid")

    access_token: str = Field(..., min_length=1)
    token_type: str = "bearer"
