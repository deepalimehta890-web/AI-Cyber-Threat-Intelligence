"""Pydantic v2 schemas for normalized security logs and batch validation."""

from datetime import datetime, timezone
from enum import StrEnum
import ipaddress
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class LogSeverity(StrEnum):
    """Standardized severity levels for normalized security events."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def _strip_optional_text(value: Any) -> Any:
    """Strip text and collapse whitespace-only values to None for optional fields."""
    if isinstance(value, str):
        cleaned: str = value.strip()
        return cleaned if cleaned else None
    return value


def _strip_required_text(value: Any) -> Any:
    """Strip surrounding whitespace from required string inputs."""
    if isinstance(value, str):
        return value.strip()
    return value


def _validate_ip_string(value: Any, *, allow_none: bool) -> str | None:
    """Validate an IPv4 or IPv6 address and return its canonical string form."""
    if value is None:
        if allow_none:
            return None
        raise ValueError("IP address is required.")

    if not isinstance(value, str):
        raise ValueError("IP address must be a string.")

    cleaned: str = value.strip()
    if not cleaned:
        if allow_none:
            return None
        raise ValueError("IP address must not be empty.")

    try:
        parsed = ipaddress.ip_address(cleaned)
    except ValueError:
        raise ValueError(f"Invalid IP address: {cleaned!r}") from None

    return str(parsed)


def _normalize_utc_datetime(value: datetime) -> datetime:
    """Ensure a parsed datetime is timezone-aware and normalized to UTC."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must be timezone-aware (e.g., UTC 'Z' or offset).")
    return value.astimezone(timezone.utc)


class NormalizedSecurityLog(BaseModel):
    """Canonical schema representing a validated, normalized security log event."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime
    source: str = Field(..., min_length=1, max_length=120)
    event_type: str = Field(..., min_length=1, max_length=120)
    severity: LogSeverity
    source_ip: str
    destination_ip: str | None = None
    username: str | None = Field(default=None, max_length=150)
    action: str | None = Field(default=None, max_length=100)
    status: str | None = Field(default=None, max_length=100)
    message: str = Field(..., min_length=1, max_length=4000)
    raw_event: dict[str, Any] | str
    metadata: dict[str, Any] | None = None

    @field_validator("timestamp", mode="before")
    @classmethod
    def _reject_numeric_timestamp(cls, value: Any) -> Any:
        # Reject bools/numbers to require explicit ISO-8601 strings or datetime objects.
        if isinstance(value, (bool, int, float)):
            raise ValueError("timestamp must be an ISO-8601 string or datetime.")
        return value

    @field_validator("timestamp", mode="after")
    @classmethod
    def _ensure_utc_timestamp(cls, value: datetime) -> datetime:
        return _normalize_utc_datetime(value)

    @field_validator("severity", mode="before")
    @classmethod
    def _normalize_severity(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("source", "event_type", "message", mode="before")
    @classmethod
    def _clean_required_strings(cls, value: Any) -> Any:
        return _strip_required_text(value)

    @field_validator("username", "action", "status", mode="before")
    @classmethod
    def _clean_optional_strings(cls, value: Any) -> Any:
        return _strip_optional_text(value)

    @field_validator("source_ip", mode="before")
    @classmethod
    def _validate_source_ip(cls, value: Any) -> str:
        validated: str | None = _validate_ip_string(value, allow_none=False)
        assert validated is not None
        return validated

    @field_validator("destination_ip", mode="before")
    @classmethod
    def _validate_destination_ip(cls, value: Any) -> str | None:
        return _validate_ip_string(value, allow_none=True)

    @field_validator("raw_event")
    @classmethod
    def _validate_raw_event(cls, value: dict[str, Any] | str) -> dict[str, Any] | str:
        if isinstance(value, str):
            cleaned: str = value.strip()
            if not cleaned:
                raise ValueError("raw_event string must not be empty.")
            return cleaned
        if not value:
            raise ValueError("raw_event dictionary must not be empty.")
        return value

    @field_validator("metadata")
    @classmethod
    def _validate_metadata(
        cls, value: dict[str, Any] | None
    ) -> dict[str, Any] | None:
        if value is None:
            return None
        for key in value:
            if not isinstance(key, str) or not key.strip():
                raise ValueError("metadata keys must be non-empty strings.")
        return value


class SecurityLogBatchRequest(BaseModel):
    """Batch request schema validating multiple normalized security logs."""

    model_config = ConfigDict(extra="forbid")

    logs: list[NormalizedSecurityLog] = Field(..., min_length=1, max_length=1000)


class SecurityLogResponse(NormalizedSecurityLog):
    """Serialized normalized security log returned by storage or API layers."""

    model_config = ConfigDict(from_attributes=True, extra="ignore")

    id: str
    ingested_at: datetime

    @field_validator("ingested_at", mode="after")
    @classmethod
    def _ensure_utc_ingested_at(cls, value: datetime) -> datetime:
        return _normalize_utc_datetime(value)
