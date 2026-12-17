"""Unit tests for Stage 8 Step 3 security log normalization and processor."""

from datetime import datetime, timezone
import logging
from typing import Any

import pytest

from app.ingestion import (
    LogProcessingResult,
    SecurityLogProcessor,
    parse_logs,
)
from app.schemas import LogSeverity, NormalizedSecurityLog


def test_field_alias_mapping_and_priority_order() -> None:
    """Processor maps documented field aliases deterministically into NormalizedSecurityLog."""
    processor = SecurityLogProcessor()
    raw_record: dict[str, Any] = {
        "Event_Time": "2026-12-17T16:00:00+05:30",
        "Log_Source": "aws-cloudtrail",
        "Event_Name": "ConsoleLogin",
        "Priority": "Warning",
        "Src_IP": "203.0.113.45",
        "Dst_IP": "10.0.0.5",
        "Account": "alice",
        "Operation": "authenticate",
        "Result": "failure",
        "Details": "Console login failed due to invalid MFA token.",
    }

    normalized = processor.normalize_record(raw_record)

    assert isinstance(normalized, NormalizedSecurityLog)
    assert normalized.timestamp == datetime(2026, 12, 17, 10, 30, tzinfo=timezone.utc)
    assert normalized.source == "aws-cloudtrail"
    assert normalized.event_type == "ConsoleLogin"
    assert normalized.severity == LogSeverity.MEDIUM
    assert normalized.source_ip == "203.0.113.45"
    assert normalized.destination_ip == "10.0.0.5"
    assert normalized.username == "alice"
    assert normalized.action == "authenticate"
    assert normalized.status == "failure"
    assert normalized.message == "Console login failed due to invalid MFA token."
    assert normalized.raw_event == raw_record
    assert normalized.metadata is None


def test_field_alias_deterministic_precedence() -> None:
    """Canonical field names take priority over secondary aliases when both exist."""
    processor = SecurityLogProcessor()
    raw_record: dict[str, Any] = {
        "timestamp": "2026-12-17T10:30:00Z",
        "time": "2026-12-17T01:00:00Z",
        "service": "sshd",
        "type": "ssh_auth",
        "level": "error",
        "source_ip": "192.168.1.10",
        "ip": "192.168.1.99",
        "description": "Primary source_ip selected over ip alias.",
    }

    normalized = processor.normalize_record(raw_record)
    assert normalized.timestamp == datetime(2026, 12, 17, 10, 30, tzinfo=timezone.utc)
    assert normalized.source == "sshd"
    assert normalized.event_type == "ssh_auth"
    assert normalized.severity == LogSeverity.HIGH
    assert normalized.source_ip == "192.168.1.10"
    assert normalized.metadata == {
        "time": "2026-12-17T01:00:00Z",
        "ip": "192.168.1.99",
    }


def test_severity_aliases_and_ipv6_normalization() -> None:
    """Processor maps severity aliases consistently and supports IPv6 addresses."""
    processor = SecurityLogProcessor()

    for alias, expected in (
        ("Informational", LogSeverity.INFO),
        ("minor", LogSeverity.LOW),
        ("warn", LogSeverity.MEDIUM),
        ("major", LogSeverity.HIGH),
        ("fatal", LogSeverity.CRITICAL),
    ):
        record = {
            "time": "2026-12-17T10:30:00Z",
            "system": "firewall",
            "event": "packet_drop",
            "level": alias,
            "client_ip": "2001:0db8:0000:0000:0000:0000:0000:0001",
            "dest_ip": "::1",
            "message": "Blocked inbound packet.",
        }
        normalized = processor.normalize_record(record)
        assert normalized.severity == expected
        assert normalized.source_ip == "2001:db8::1"
        assert normalized.destination_ip == "::1"


def test_optional_fields_default_to_none_and_metadata_preserves_unmapped_fields() -> None:
    """Missing optional fields become None; unmapped fields merge into metadata."""
    processor = SecurityLogProcessor()
    raw_record: dict[str, Any] = {
        "datetime": "2026-12-17T10:30:00Z",
        "source": "nginx",
        "event_type": "http_403",
        "severity": "low",
        "ip": "198.51.100.22",
        "message": "Forbidden path access.",
        "http_method": "GET",
        "request_path": "/admin",
        "metadata": {"sensor_id": "edge-01"},
    }

    normalized = processor.normalize_record(raw_record)

    assert normalized.destination_ip is None
    assert normalized.username is None
    assert normalized.action is None
    assert normalized.status is None
    assert normalized.raw_event == raw_record
    assert normalized.metadata == {
        "http_method": "GET",
        "request_path": "/admin",
        "sensor_id": "edge-01",
    }


def test_process_batch_reports_structured_errors_without_dropping_valid_or_logging_raw(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Batch processor returns valid records and indexed field errors without leaking raw logs."""
    processor = SecurityLogProcessor()
    records: list[Any] = [
        {
            "time": "2026-12-17T10:30:00Z",
            "service": "auth-gateway",
            "event": "login_success",
            "level": "info",
            "src_ip": "10.0.0.10",
            "user": "bob",
            "message": "User authenticated.",
        },
        {
            # Missing required source and invalid IP + naive timestamp + unknown severity
            "timestamp": "2026-12-17T10:30:00",
            "event_type": "port_scan",
            "severity": "extreme",
            "source_ip": "999.999.999.999",
            "message": "SECRET_RAW_PAYLOAD_MUST_NOT_BE_LOGGED",
        },
        "not-a-dictionary",
        {
            "event_time": "2026-12-17T11:00:00Z",
            "system": "ids",
            "event_name": "malware_detected",
            "priority": "critical",
            "client_ip": "192.0.2.77",
            "details": "Malicious binary signature matched.",
        },
    ]

    with caplog.at_level(logging.WARNING):
        result = processor.process_batch(records)

    assert isinstance(result, LogProcessingResult)
    assert result.total_received == 4
    assert result.valid_count == 2
    assert result.error_count == len(result.errors)
    assert result.error_count >= 4

    assert result.valid_logs[0].username == "bob"
    assert result.valid_logs[1].severity == LogSeverity.CRITICAL

    error_pairs = {(err.index, err.field) for err in result.errors}
    assert (1, "source") in error_pairs
    assert (1, "timestamp") in error_pairs
    assert (1, "severity") in error_pairs
    assert (1, "source_ip") in error_pairs
    assert (2, "record") in error_pairs

    assert "SECRET_RAW_PAYLOAD_MUST_NOT_BE_LOGGED" not in caplog.text
    assert "999.999.999.999" not in caplog.text


def test_integration_with_parsed_csv_and_json_records() -> None:
    """Processor normalizes raw dictionaries produced directly by parser.parse_logs."""
    csv_input = (
        "event_time,log_source,event_name,level,src_ip,user,details,region\n"
        "2026-12-17T10:30:00Z,ssh,failed_login,warning,192.0.2.10,alice,"
        '"Failed password, retry 3",ap-south-1\n'
    )
    parsed_records = parse_logs(csv_input, "csv")
    result = SecurityLogProcessor().process_batch(parsed_records)

    assert result.valid_count == 1
    assert result.error_count == 0
    log = result.valid_logs[0]
    assert log.source == "ssh"
    assert log.severity == LogSeverity.MEDIUM
    assert log.username == "alice"
    assert log.metadata == {"region": "ap-south-1"}
    assert log.raw_event == parsed_records[0]
