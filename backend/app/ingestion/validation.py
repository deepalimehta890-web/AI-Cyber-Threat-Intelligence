"""Ingestion validation layer enforcing format, size, record limits, and batch checks."""

from collections.abc import Sequence
from enum import StrEnum
import logging
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.ingestion.parser import (
    LogFormat,
    LogParsingError,
    SecurityLogParser,
    UnsupportedLogFormatError,
)
from app.ingestion.processor import (
    LogProcessingErrorDetail,
    LogProcessingResult,
    SecurityLogProcessor,
)
from app.schemas.log import NormalizedSecurityLog

logger: logging.Logger = logging.getLogger(__name__)

# Safe, documented default limits for log uploads.
DEFAULT_MAX_UPLOAD_SIZE_BYTES: int = 10 * 1024 * 1024  # 10 MB
DEFAULT_MAX_RECORDS_PER_UPLOAD: int = 1000


class IngestionValidationError(ValueError):
    """Base exception raised when an uploaded log payload fails ingestion checks."""


class UnsupportedIngestionFormatError(
    IngestionValidationError, UnsupportedLogFormatError
):
    """Raised when an upload uses an unsupported file extension or format."""


class EmptyUploadError(IngestionValidationError):
    """Raised when an uploaded log file is empty or contains no records."""


class FileSizeLimitExceededError(IngestionValidationError):
    """Raised when an upload exceeds the configured maximum file size."""


class RecordLimitExceededError(IngestionValidationError):
    """Raised when parsed records exceed the maximum allowed records per upload."""


class MalformedLogFileError(IngestionValidationError):
    """Raised when file encoding, CSV syntax, or JSON structure is malformed."""


class BatchStatus(StrEnum):
    """Outcome status for normalized log batch validation."""

    VALID = "valid"
    PARTIAL = "partial"
    INVALID = "invalid"


class IngestionLimits(BaseModel):
    """Configurable size and record-count boundaries for log ingestion."""

    model_config = ConfigDict(extra="forbid")

    max_file_size_bytes: int = Field(default=DEFAULT_MAX_UPLOAD_SIZE_BYTES, gt=0)
    max_records_per_upload: int = Field(default=DEFAULT_MAX_RECORDS_PER_UPLOAD, gt=0)


class LogValidationResult(BaseModel):
    """Complete validation outcome for an uploaded CSV or JSON security log batch."""

    model_config = ConfigDict(extra="forbid")

    status: BatchStatus
    file_format: LogFormat
    file_size_bytes: int
    total_received: int
    valid_count: int
    error_count: int
    valid_logs: list[NormalizedSecurityLog]
    errors: list[LogProcessingErrorDetail]


class LogIngestionValidator:
    """Validates log format, upload size, record limits, parsing, and normalization."""

    def __init__(
        self,
        *,
        max_file_size_bytes: int = DEFAULT_MAX_UPLOAD_SIZE_BYTES,
        max_records_per_upload: int = DEFAULT_MAX_RECORDS_PER_UPLOAD,
        parser: SecurityLogParser | None = None,
        processor: SecurityLogProcessor | None = None,
    ) -> None:
        """Initialize the validator with configurable limits and parsing/processing layers."""
        self.limits: IngestionLimits = IngestionLimits(
            max_file_size_bytes=max_file_size_bytes,
            max_records_per_upload=max_records_per_upload,
        )
        self._parser: SecurityLogParser = (
            parser if parser is not None else SecurityLogParser()
        )
        self._processor: SecurityLogProcessor = (
            processor if processor is not None else SecurityLogProcessor()
        )

    @staticmethod
    def resolve_format(
        file_format: LogFormat | str | None = None,
        filename: str | None = None,
    ) -> LogFormat:
        """Resolve and validate the upload format from explicit input or filename."""
        resolved_explicit: LogFormat | None = None
        if file_format is not None:
            if isinstance(file_format, LogFormat):
                resolved_explicit = file_format
            elif isinstance(file_format, str):
                cleaned: str = file_format.strip().lower().lstrip(".")
                try:
                    resolved_explicit = LogFormat(cleaned)
                except ValueError:
                    raise UnsupportedIngestionFormatError(
                        f"Unsupported log format: {file_format!r}. Supported formats: csv, json."
                    ) from None
            else:
                raise UnsupportedIngestionFormatError("Unsupported log format.")

        resolved_from_name: LogFormat | None = None
        if filename is not None:
            suffix: str = Path(filename.strip()).suffix.lower().lstrip(".")
            if suffix:
                try:
                    resolved_from_name = LogFormat(suffix)
                except ValueError:
                    raise UnsupportedIngestionFormatError(
                        f"Unsupported file extension: '.{suffix}'. Supported formats: .csv, .json."
                    ) from None

        if (
            resolved_explicit is not None
            and resolved_from_name is not None
            and resolved_explicit != resolved_from_name
        ):
            raise UnsupportedIngestionFormatError(
                f"File extension '.{resolved_from_name.value}' does not match declared format '{resolved_explicit.value}'."
            )

        resolved: LogFormat | None = resolved_explicit or resolved_from_name
        if resolved is None:
            raise UnsupportedIngestionFormatError(
                "Unable to determine log format. Provide 'csv' or 'json'."
            )
        return resolved

    def validate_file_size_and_non_empty(self, content: str | bytes) -> int:
        """Verify upload content is non-empty and within the maximum byte limit."""
        if isinstance(content, bytes):
            byte_size: int = len(content)
            is_empty: bool = byte_size == 0 or not content.strip()
        elif isinstance(content, str):
            byte_size = len(content.encode("utf-8"))
            is_empty = byte_size == 0 or not content.strip()
        else:
            raise MalformedLogFileError("Upload content must be text or UTF-8 bytes.")

        if is_empty:
            raise EmptyUploadError("Uploaded log file is empty.")

        if byte_size > self.limits.max_file_size_bytes:
            logger.warning(
                "Upload rejected: size %d bytes exceeds limit %d bytes.",
                byte_size,
                self.limits.max_file_size_bytes,
            )
            raise FileSizeLimitExceededError(
                f"Uploaded file size ({byte_size} bytes) exceeds maximum allowed limit ({self.limits.max_file_size_bytes} bytes)."
            )

        return byte_size

    def validate_parsed_records(
        self,
        records: Sequence[dict[str, Any]],
        *,
        file_format: LogFormat,
        file_size_bytes: int,
    ) -> LogValidationResult:
        """Enforce record limits without truncation and normalize batch records."""
        total_records: int = len(records)
        if total_records == 0:
            raise EmptyUploadError("Uploaded log file contains no records.")

        if total_records > self.limits.max_records_per_upload:
            logger.warning(
                "Upload rejected: %d records exceeds limit %d.",
                total_records,
                self.limits.max_records_per_upload,
            )
            raise RecordLimitExceededError(
                f"Uploaded record count ({total_records}) exceeds maximum allowed limit ({self.limits.max_records_per_upload} records) per upload."
            )

        processing_result: LogProcessingResult = self._processor.process_batch(records)

        if processing_result.valid_count > 0 and processing_result.error_count == 0:
            batch_status = BatchStatus.VALID
        elif processing_result.valid_count > 0 and processing_result.error_count > 0:
            batch_status = BatchStatus.PARTIAL
        else:
            batch_status = BatchStatus.INVALID

        return LogValidationResult(
            status=batch_status,
            file_format=file_format,
            file_size_bytes=file_size_bytes,
            total_received=processing_result.total_received,
            valid_count=processing_result.valid_count,
            error_count=processing_result.error_count,
            valid_logs=processing_result.valid_logs,
            errors=processing_result.errors,
        )

    def validate_upload(
        self,
        content: str | bytes,
        *,
        file_format: LogFormat | str | None = None,
        filename: str | None = None,
    ) -> LogValidationResult:
        """Run full ingestion validation: format, size, parsing, record count, and schema."""
        resolved_format: LogFormat = self.resolve_format(
            file_format=file_format,
            filename=filename,
        )
        file_size_bytes: int = self.validate_file_size_and_non_empty(content)

        try:
            parsed_records: list[dict[str, Any]] = self._parser.parse(
                content, resolved_format
            )
        except UnsupportedLogFormatError as exc:
            raise UnsupportedIngestionFormatError(str(exc)) from None
        except LogParsingError as exc:
            raise MalformedLogFileError(str(exc)) from None

        result: LogValidationResult = self.validate_parsed_records(
            parsed_records,
            file_format=resolved_format,
            file_size_bytes=file_size_bytes,
        )

        logger.info(
            "Validated %s log upload (%d bytes): status=%s, valid=%d, errors=%d.",
            resolved_format.value,
            file_size_bytes,
            result.status.value,
            result.valid_count,
            result.error_count,
        )
        return result
