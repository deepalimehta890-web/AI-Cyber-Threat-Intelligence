"""Security log ingestion package."""

from app.ingestion.parser import (
    LogFormat,
    LogParsingError,
    SecurityLogParser,
    UnsupportedLogFormatError,
    parse_csv_logs,
    parse_json_logs,
    parse_logs,
)
from app.ingestion.processor import (
    FIELD_ALIASES,
    SEVERITY_ALIASES,
    LogProcessingErrorDetail,
    LogProcessingResult,
    SecurityLogProcessor,
)
from app.ingestion.validation import (
    DEFAULT_MAX_RECORDS_PER_UPLOAD,
    DEFAULT_MAX_UPLOAD_SIZE_BYTES,
    BatchStatus,
    EmptyUploadError,
    FileSizeLimitExceededError,
    IngestionLimits,
    IngestionValidationError,
    LogIngestionValidator,
    LogValidationResult,
    MalformedLogFileError,
    RecordLimitExceededError,
    UnsupportedIngestionFormatError,
)

__all__ = [
    "BatchStatus",
    "DEFAULT_MAX_RECORDS_PER_UPLOAD",
    "DEFAULT_MAX_UPLOAD_SIZE_BYTES",
    "EmptyUploadError",
    "FIELD_ALIASES",
    "FileSizeLimitExceededError",
    "IngestionLimits",
    "IngestionValidationError",
    "LogFormat",
    "LogIngestionValidator",
    "LogParsingError",
    "LogProcessingErrorDetail",
    "LogProcessingResult",
    "LogValidationResult",
    "MalformedLogFileError",
    "RecordLimitExceededError",
    "SEVERITY_ALIASES",
    "SecurityLogParser",
    "SecurityLogProcessor",
    "UnsupportedIngestionFormatError",
    "UnsupportedLogFormatError",
    "parse_csv_logs",
    "parse_json_logs",
    "parse_logs",
]
