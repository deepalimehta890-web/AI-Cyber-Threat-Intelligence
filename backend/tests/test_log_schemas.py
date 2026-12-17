"""Unit tests for Stage 8 Step 1 normalized security log Pydantic schemas."""

from datetime import datetime, timedelta, timezone
from typing import Any

from pydantic import ValidationError
import pytest

from app.schemas import (
    LogSeverity,
    NormalizedSecurityLog,
    SecurityLogBatchRequest,
    SecurityLogResponse,
)


def _valid_log_payload(**overrides: Any) -> dict[str, Any]:
    """Build a valid normalized security log dictionary with optional overrides."""
    base: dict[str, Any] = {
        "timestamp": "2026-12-17T10:30:00Z",
        "source": "aws-cloudtrail",
        "event_type": "auth_failure",
        "severity": "high",
        "source_ip": "192.168.1.50",
        "destination_ip": "10.0.0.12",
        "username": "alice",
        "action": "login",
        "status": "failed",
        "message": "Multiple failed SSH login attempts detected.",
        "raw_event": {"eventName": "ConsoleLogin", "errorCode": "Failed"},
        "metadata": {"region": "ap-south-1", "attempt_count": 5},
    }
    base.update(overrides)
    return base


def test_valid_normalized_security_log_and_ipv6_support() -> None:
    """Valid log data normalizes cleanly and supports both IPv4 and IPv6 addresses."""
    log = NormalizedSecurityLog(**_valid_log_payload())
    assert log.timestamp == datetime(2026, 12, 17, 10, 30, tzinfo=timezone.utc)
    assert log.timestamp.tzinfo == timezone.utc
    assert log.severity == LogSeverity.HIGH
    assert log.source_ip == "192.168.1.50"
    assert log.destination_ip == "10.0.0.12"
    assert log.raw_event == {"eventName": "ConsoleLogin", "errorCode": "Failed"}

    ipv6_log = NormalizedSecurityLog(
        **_valid_log_payload(
            source_ip="2001:0db8:0000:0000:0000:0000:0000:0001",
            raw_event="Dec 17 10:30:00 host sshd[123]: Failed password for alice",
        )
    )
    assert ipv6_log.source_ip == "2001:db8::1"
    assert isinstance(ipv6_log.raw_event, str)


def test_optional_fields_default_and_blank_strings_collapse_to_none() -> None:
    """Omitted or whitespace-only optional fields resolve safely to None."""
    log = NormalizedSecurityLog(
        timestamp="2026-12-17T10:30:00Z",
        source="linux-auth",
        event_type="sudo_command",
        severity="low",
        source_ip="10.0.1.5",
        destination_ip="   ",
        username=" ",
        action="",
        status=None,
        message="Executed privileged command.",
        raw_event="Dec 17 10:30:00 host sudo: command executed",
    )

    assert log.destination_ip is None
    assert log.username is None
    assert log.action is None
    assert log.status is None
    assert log.metadata is None


def test_timestamp_normalizes_offsets_to_utc_and_rejects_naive_or_invalid() -> None:
    """Timestamps normalize offset-aware datetimes to UTC and reject naive/invalid inputs."""
    offset_tz = timezone(timedelta(hours=5, minutes=30))
    aware_dt = datetime(2026, 12, 17, 16, 0, tzinfo=offset_tz)
    log = NormalizedSecurityLog(**_valid_log_payload(timestamp=aware_dt))
    assert log.timestamp == datetime(2026, 12, 17, 10, 30, tzinfo=timezone.utc)
    assert log.timestamp.tzinfo == timezone.utc

    for bad_ts in (
        "2026-12-17T10:30:00",
        datetime(2026, 12, 17, 10, 30),
        "not-a-timestamp",
        1734431400,
    ):
        with pytest.raises(ValidationError):
            NormalizedSecurityLog(**_valid_log_payload(timestamp=bad_ts))


def test_severity_validation_normalizes_case_and_rejects_unknown_values() -> None:
    """Severity accepts valid levels case-insensitively and rejects invalid severities."""
    for raw_val, expected in (
        ("INFO", LogSeverity.INFO),
        (" low ", LogSeverity.LOW),
        ("Medium", LogSeverity.MEDIUM),
        ("HIGH", LogSeverity.HIGH),
        ("critical", LogSeverity.CRITICAL),
    ):
        log = NormalizedSecurityLog(**_valid_log_payload(severity=raw_val))
        assert log.severity == expected

    with pytest.raises(ValidationError):
        NormalizedSecurityLog(**_valid_log_payload(severity="extreme"))


def test_invalid_required_fields_and_unexpected_extra_fields_rejected() -> None:
    """Malformed required fields, invalid IPs, empty raw_event, and extra fields fail."""
    for bad_payload in (
        _valid_log_payload(source="   "),
        _valid_log_payload(event_type=""),
        _valid_log_payload(message="   "),
        _valid_log_payload(source_ip="999.999.999.999"),
        _valid_log_payload(destination_ip="not-an-ip"),
        _valid_log_payload(raw_event={}),
        _valid_log_payload(raw_event="   "),
        _valid_log_payload(metadata={"": "empty-key"}),
        _valid_log_payload(unexpected_field="should-fail"),
    ):
        with pytest.raises(ValidationError):
            NormalizedSecurityLog(**bad_payload)


def test_batch_log_validation_and_response_schema() -> None:
    """SecurityLogBatchRequest validates non-empty bounded batches and rejects extras."""
    batch = SecurityLogBatchRequest(
        logs=[
            _valid_log_payload(),
            _valid_log_payload(severity="critical", source="firewall"),
        ]
    )
    assert len(batch.logs) == 2
    assert batch.logs[1].severity == LogSeverity.CRITICAL

    with pytest.raises(ValidationError):
        SecurityLogBatchRequest(logs=[])

    with pytest.raises(ValidationError):
        SecurityLogBatchRequest(logs=[_valid_log_payload()], extra_key="forbidden")  # type: ignore[call-arg]

    response = SecurityLogResponse(
        **_valid_log_payload(),
        id="67614e3a5b1f8c2d9a000001",
        ingested_at="2026-12-17T10:31:00Z",
    )
    assert response.id == "67614e3a5b1f8c2d9a000001"
    assert response.ingested_at.tzinfo == timezone.utc
