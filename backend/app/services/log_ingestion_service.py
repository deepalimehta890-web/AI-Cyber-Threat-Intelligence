"""Service orchestrating security log validation, normalization, and MongoDB storage."""

import logging

from app.database.log_repository import LogStorageResult, SecurityLogRepository
from app.ingestion.parser import LogFormat
from app.ingestion.validation import (
    DEFAULT_MAX_UPLOAD_SIZE_BYTES,
    BatchStatus,
    LogIngestionValidator,
    LogValidationResult,
)
from app.schemas.ingestion import LogUploadResponse, LogUploadStatus

logger: logging.Logger = logging.getLogger(__name__)


class LogIngestionService:
    """Coordinates single-pass validation, processing, and persistence for log uploads."""

    def __init__(
        self,
        validator: LogIngestionValidator | None = None,
        repository: SecurityLogRepository | None = None,
    ) -> None:
        """Initialize the service with reusable validator and repository instances."""
        self._validator: LogIngestionValidator = (
            validator if validator is not None else LogIngestionValidator()
        )
        self._repository: SecurityLogRepository = (
            repository if repository is not None else SecurityLogRepository()
        )

    @property
    def max_file_size_bytes(self) -> int:
        """Return the configured maximum upload size in bytes."""
        return getattr(
            getattr(self._validator, "limits", None),
            "max_file_size_bytes",
            DEFAULT_MAX_UPLOAD_SIZE_BYTES,
        )

    def ingest_upload(
        self,
        content: str | bytes,
        *,
        file_format: LogFormat | str | None = None,
        filename: str | None = None,
    ) -> LogUploadResponse:
        """Validate, parse, normalize, and store an uploaded CSV or JSON log batch once."""
        # Single-pass pipeline: validate_upload performs format/size checks, parsing, and normalization once.
        validation_result: LogValidationResult = self._validator.validate_upload(
            content,
            file_format=file_format,
            filename=filename,
        )

        invalid_records: int = (
            validation_result.total_received - validation_result.valid_count
        )

        if (
            validation_result.status == BatchStatus.INVALID
            or validation_result.valid_count == 0
        ):
            logger.info(
                "Log ingestion skipped storage because all %d record(s) failed validation.",
                validation_result.total_received,
            )
            return LogUploadResponse(
                status=LogUploadStatus.INVALID,
                file_format=validation_result.file_format,
                records_received=validation_result.total_received,
                valid_records=0,
                invalid_records=invalid_records,
                records_stored=0,
                inserted_ids=[],
                errors=validation_result.errors,
            )

        storage_result: LogStorageResult = self._repository.store_logs(
            validation_result.valid_logs
        )

        upload_status: LogUploadStatus = (
            LogUploadStatus.STORED
            if invalid_records == 0
            else LogUploadStatus.PARTIAL
        )

        return LogUploadResponse(
            status=upload_status,
            file_format=validation_result.file_format,
            records_received=validation_result.total_received,
            valid_records=validation_result.valid_count,
            invalid_records=invalid_records,
            records_stored=storage_result.stored_count,
            inserted_ids=storage_result.inserted_ids,
            errors=validation_result.errors,
        )
