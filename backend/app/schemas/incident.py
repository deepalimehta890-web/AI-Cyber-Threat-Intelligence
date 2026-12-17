"""Pydantic v2 schemas for security incident management and audit history."""

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


def _normalize_optional_email(value: Any) -> Any:
    """Normalize blank email strings to None and strip/lowercase non-empty strings."""
    if isinstance(value, str):
        cleaned = value.strip().lower()
        return cleaned if cleaned else None
    return value


class IncidentSeverity(StrEnum):
    """Incident impact severity levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentPriority(StrEnum):
    """Incident response priority tiers."""

    P1 = "p1"
    P2 = "p2"
    P3 = "p3"
    P4 = "p4"


class IncidentStatus(StrEnum):
    """Lifecycle states for managed security incidents."""

    OPEN = "open"
    IN_PROGRESS = "in_progress"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"


class IncidentNote(BaseModel):
    """Analyst investigation note attached to an incident."""

    model_config = ConfigDict(extra="forbid")

    id: str
    author: str
    content: str
    created_at: datetime


class IncidentTimelineEntry(BaseModel):
    """Chronological timeline entry on an incident."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime
    actor: str
    event_type: str
    summary: str


class IncidentAuditEntry(BaseModel):
    """Immutable audit log entry capturing incident mutations."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime
    actor: str
    action: str
    changes: dict[str, Any] = Field(default_factory=dict)


class IncidentCreateRequest(BaseModel):
    """Payload for manual incident creation."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., min_length=3, max_length=200)
    description: str = Field(..., min_length=5, max_length=4000)
    severity: IncidentSeverity = IncidentSeverity.MEDIUM
    priority: IncidentPriority = IncidentPriority.P3
    owner_email: EmailStr | None = Field(default=None, max_length=200)
    related_threat_ids: list[str] = Field(default_factory=list, max_length=50)
    related_log_ids: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("owner_email", mode="before")
    @classmethod
    def _validate_owner_email(cls, value: Any) -> Any:
        return _normalize_optional_email(value)


class IncidentFromThreatRequest(BaseModel):
    """Optional overrides when creating an incident from a detected threat."""

    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=3, max_length=200)
    priority: IncidentPriority | None = None
    owner_email: EmailStr | None = Field(default=None, max_length=200)
    note: str | None = Field(default=None, max_length=1000)

    @field_validator("owner_email", mode="before")
    @classmethod
    def _validate_owner_email(cls, value: Any) -> Any:
        return _normalize_optional_email(value)


class IncidentUpdateRequest(BaseModel):
    """Payload to update an incident's status, severity, priority, or ownership."""

    model_config = ConfigDict(extra="forbid")

    status: IncidentStatus | None = None
    severity: IncidentSeverity | None = None
    priority: IncidentPriority | None = None
    owner_email: EmailStr | None = Field(default=None, max_length=200)
    resolution_summary: str | None = Field(default=None, max_length=2000)

    @field_validator("owner_email", mode="before")
    @classmethod
    def _validate_owner_email(cls, value: Any) -> Any:
        return _normalize_optional_email(value)


class IncidentNoteCreateRequest(BaseModel):
    """Payload to append an analyst note to an incident."""

    model_config = ConfigDict(extra="forbid")

    content: str = Field(..., min_length=1, max_length=3000)


class IncidentResponse(BaseModel):
    """Full incident document stored in MongoDB `incidents` collection."""

    model_config = ConfigDict(from_attributes=True, extra="ignore")

    id: str
    title: str
    description: str
    severity: IncidentSeverity
    priority: IncidentPriority
    status: IncidentStatus
    owner_email: EmailStr | None = None
    created_by: str
    related_threat_ids: list[str] = Field(default_factory=list)
    related_log_ids: list[str] = Field(default_factory=list)
    investigation_ids: list[str] = Field(default_factory=list)
    notes: list[IncidentNote] = Field(default_factory=list)
    timeline: list[IncidentTimelineEntry] = Field(default_factory=list)
    audit_history: list[IncidentAuditEntry] = Field(default_factory=list)
    resolution_summary: str | None = None
    created_at: datetime
    updated_at: datetime
    closed_at: datetime | None = None


class IncidentListResponse(BaseModel):
    """Paginated response for incident listing."""

    model_config = ConfigDict(extra="forbid")

    items: list[IncidentResponse]
    total: int = Field(..., ge=0)
    page: int = Field(..., ge=1)
    page_size: int = Field(..., ge=1)
    total_pages: int = Field(..., ge=0)
