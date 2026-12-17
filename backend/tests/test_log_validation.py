"""Unit tests for Stage 8 Step 4 ingestion validation layer."""

import json
import logging
from typing import Any

import pytest

from app.ingestion import (
    DEFAULT_MAX_RECORDS_PER_UPLOAD,
    DEFAULT_MAX_UPLOAD_SIZE_BYTES,
    BatchStatus,
    EmptyUploadError,
    FileSizeLimitExceededError,
    LogFormat,
    LogIngestionValidator,
    LogValidationResult,
    MalformedLogFileError,
    RecordLimitExceededError,
    UnsupportedIngestionFormatError,
)


def _valid_raw_event(index: int = 0) -> dict[str, Any]:
    """Build a valid raw security event dictionary."""
    return {
        "timestamp": "2026-12-17T10:30:00Z",
        "source": "firewall",
        "event_type": "connection_blocked",
        "severity": "high",
        "source_ip": "192.0.2.10",
        "message": f"Blocked connection #{index}",
    }


def test_default_limits_and_valid_csv_and_json_uploads() -> None:
    """Validator uses safe defaults (10 MB, 1000 records) and validates CSV/JSON."""
    validator = LogIngestionValidator()
    assert validator.limits.max_file_size_bytes == 10 * 1024 * 1024 == DEFAULT_MAX_UPLOAD_SIZE_BYTES
    assert validator.limits.max_records_per_upload == 1000 == DEFAULT_MAX_RECORDS_PER_UPLOAD

    csv_content = (
        "timestamp,source,event_type,severity,source_ip,message\n"
        "2026-12-17T10:30:00Z,ssh,failed_login,high,192.0.2.5,Invalid password\n"
    )
    csv_result = validator.validate_upload(csv_content, filename="auth.csv")
    assert isinstance(csv_result, LogValidationResult)
    assert csv_result.status == BatchStatus.VALID
    assert csv_result.file_format == LogFormat.CSV
    assert csv_result.valid_count == 1
    assert csv_result.error_count == 0

    json_bytes = json.dumps([_valid_raw_event(1), _valid_raw_event(2)]).encode("utf-8")
    json_result = validator.validate_upload(json_bytes, file_format="json")
    assert json_result.status == BatchStatus.VALID
    assert json_result.file_format == LogFormat.JSON
    assert json_result.file_size_bytes == len(json_bytes)
    assert json_result.total_received == 2
    assert json_result.valid_count == 2
    assert json_result.error_count == 0


def test_unsupported_format_and_extension_mismatch_rejected() -> None:
    """Unsupported formats, extensions, or mismatched extensions raise error."""
    validator = LogIngestionValidator()

    for kwargs in (
        {"file_format": "xml"},
        {"filename": "logs.txt"},
        {"filename": "no_extension"},
        {"file_format": "csv", "filename": "logs.json"},
    ):
        with pytest.raises(UnsupportedIngestionFormatError):
            validator.validate_upload('{"a": 1}', **kwargs)  # type: ignore[arg-type]


def test_empty_uploads_rejected() -> None:
    """Zero-byte and whitespace-only uploads raise EmptyUploadError."""
    validator = LogIngestionValidator()

    for empty_payload in ("", "   \n\t ", b"", b"   \n"):
        with pytest.raises(EmptyUploadError, match="empty"):
            validator.validate_upload(empty_payload, file_format="json")


def test_maximum_file_size_enforced_without_parsing() -> None:
    """Uploads exceeding max_file_size_bytes fail immediately before parsing."""
    payload = json.dumps(_valid_raw_event()).encode("utf-8")
    exact_validator = LogIngestionValidator(max_file_size_bytes=len(payload))
    ok_result = exact_validator.validate_upload(payload, file_format="json")
    assert ok_result.status == BatchStatus.VALID

    strict_validator = LogIngestionValidator(max_file_size_bytes=len(payload) - 1)
    with pytest.raises(FileSizeLimitExceededError, match="exceeds maximum"):
        strict_validator.validate_upload(payload, file_format="json")

    # Also verify default 10 MB threshold rejects an oversized 10 MB + 1 byte payload.
    oversized_default = b" " * 0 + (b"x" * (DEFAULT_MAX_UPLOAD_SIZE_BYTES + 1))
    with pytest.raises(FileSizeLimitExceededError, match="10485760"):
        LogIngestionValidator().validate_upload(oversized_default, file_format="json")


def test_maximum_record_count_enforced_without_silent_truncation() -> None:
    """Batches exceeding max_records_per_upload are rejected cleanly, never truncated."""
    small_validator = LogIngestionValidator(max_records_per_upload=2)

    two_records = json.dumps([_valid_raw_event(0), _valid_raw_event(1)])
    assert small_validator.validate_upload(two_records, file_format="json").valid_count == 2

    three_records = json.dumps(
        [_valid_raw_event(0), _valid_raw_event(1), _valid_raw_event(2)]
    )
    with pytest.raises(RecordLimitExceededError, match="3.*exceeds.*2"):
        small_validator.validate_upload(three_records, file_format="json")

    # Verify default 1,000 record limit rejects 1,001 records without truncating.
    records_1001 = [_valid_raw_event(i) for i in range(DEFAULT_MAX_RECORDS_PER_UPLOAD + 1)]
    default_validator = LogIngestionValidator()
    with pytest.raises(RecordLimitExceededError, match="1001.*exceeds.*1000"):
        default_validator.validate_parsed_records(
            records_1001,
            file_format=LogFormat.JSON,
            file_size_bytes=1024,
        )


def test_malformed_file_content_raises_malformed_log_file_error() -> None:
    """Invalid UTF-8, broken CSV, and broken JSON raise MalformedLogFileError."""
    validator = LogIngestionValidator()

    with pytest.raises(MalformedLogFileError, match="Invalid text encoding"):
        validator.validate_upload(b"\xff\xfe\x00", file_format="csv")

    with pytest.raises(MalformedLogFileError, match="Malformed CSV"):
        validator.validate_upload('timestamp,message\n2026-12-17,"unclosed', file_format="csv")

    with pytest.raises(MalformedLogFileError, match="Malformed JSON"):
        validator.validate_upload("{invalid json", file_format="json")


def test_partially_valid_and_all_invalid_batches_reported_safely(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Partial and all-invalid batches report exact errors without leaking raw logs."""
    validator = LogIngestionValidator()

    partial_payload = json.dumps(
        [
            _valid_raw_event(0),
            {
                "timestamp": "2026-12-17T10:30:00",
                "source": "firewall",
                "event_type": "scan",
                "severity": "extreme",
                "source_ip": "invalid-ip",
                "message": "SENSITIVE_SECRET_TOKEN_SHOULD_NOT_BE_LOGGED",
            },
        ]
    )

    with caplog.at_level(logging.INFO):
        partial_result = validator.validate_upload(partial_payload, file_format="json")

    assert partial_result.status == BatchStatus.PARTIAL
    assert partial_result.total_received == 2
    assert partial_result.valid_count == 1
    assert partial_result.error_count == len(partial_result.errors)
    assert partial_result.error_count == 3
    assert {err.field for err in partial_result.errors} == {
        "timestamp",
        "severity",
        "source_ip",
    }
    assert all(err.index == 1 for err in partial_result.errors)
    assert "SENSITIVE_SECRET_TOKEN_SHOULD_NOT_BE_LOGGED" not in caplog.text

    all_invalid_payload = json.dumps(
        [
            {
                "timestamp": "not-a-date",
                "source": "",
                "event_type": "login",
                "severity": "high",
                "source_ip": "10.0.0.1",
                "message": "Bad event",
            }
        ]
    )
    invalid_result = validator.validate_upload(all_invalid_payload, file_format="json")
    assert invalid_result.status == BatchStatus.INVALID
    assert invalid_result.valid_count == 0
    assert invalid_result.error_count >= 2
