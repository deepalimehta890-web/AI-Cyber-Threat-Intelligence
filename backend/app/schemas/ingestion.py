"""Pydantic v2 response schemas for the integrated log ingestion API."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from app.ingestion.parser import LogFormat
from app.ingestion.processor import LogProcessingErrorDetail
from app.schemas.log import SecurityLogResponse


class LogUploadStatus(StrEnum):
    """Overall outcome status of a log file ingestion request."""

    STORED = "stored"
    PARTIAL = "partial"
    INVALID = "invalid"


class LogUploadResponse(BaseModel):
    """Structured API response summarizing log upload validation and storage."""

    model_config = ConfigDict(extra="forbid")

    status: LogUploadStatus
    file_format: LogFormat
    records_received: int = Field(..., ge=0)
    valid_records: int = Field(..., ge=0)
    invalid_records: int = Field(..., ge=0)
    records_stored: int = Field(..., ge=0)
    inserted_ids: list[str] = Field(default_factory=list)
    errors: list[LogProcessingErrorDetail] = Field(default_factory=list)


class LogListResponse(BaseModel):
    """Paginated response for security log explorer queries."""

    model_config = ConfigDict(extra="forbid")

    items: list[SecurityLogResponse]
    total: int = Field(..., ge=0)
    page: int = Field(..., ge=1)
    page_size: int = Field(..., ge=1)
    total_pages: int = Field(..., ge=0)
