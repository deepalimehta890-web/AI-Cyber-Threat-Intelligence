"""Unit tests for Stage 8 Step 2 CSV and JSON security log parser."""

import logging

import pytest

from app.ingestion import (
    LogFormat,
    LogParsingError,
    SecurityLogParser,
    UnsupportedLogFormatError,
    parse_csv_logs,
    parse_json_logs,
    parse_logs,
)


def test_parse_csv_with_quotes_commas_and_preserved_fields() -> None:
    """CSV parser extracts headers/records, handles quoted commas, and preserves raw values."""
    csv_text = (
        'EventTime,SourceIP,Message,Severity\n'
        '2026-12-17 10:00:00,"192.168.1.10","Failed login, invalid password",HIGH\n'
        '2026-12-17 10:01:00,"10.0.0.5","User ""alice"" logged out, session ended",INFO\n'
    )

    records = parse_logs(csv_text, "csv")

    assert len(records) == 2
    assert records[0] == {
        "EventTime": "2026-12-17 10:00:00",
        "SourceIP": "192.168.1.10",
        "Message": "Failed login, invalid password",
        "Severity": "HIGH",
    }
    assert records[1]["Message"] == 'User "alice" logged out, session ended'


def test_parse_csv_supports_utf8_bom_bytes() -> None:
    """CSV parser decodes UTF-8 BOM bytes without corrupting the first header name."""
    raw_bytes = "\ufefftimestamp,source_ip,message\n2026-12-17T10:00:00Z,10.0.0.1,Alert\n".encode(
        "utf-8"
    )
    records = parse_csv_logs(raw_bytes)
    assert records == [
        {
            "timestamp": "2026-12-17T10:00:00Z",
            "source_ip": "10.0.0.1",
            "message": "Alert",
        }
    ]


def test_parse_csv_rejects_empty_missing_headers_and_malformed_rows(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Empty CSV, missing/bad headers, header-only, and malformed rows raise LogParsingError."""
    for empty_input in ("", "   \n  ", b""):
        with pytest.raises(LogParsingError, match="empty"):
            parse_csv_logs(empty_input)

    for bad_header_csv in (
        ",source_ip,message\n1,10.0.0.1,ok\n",
        "   ,   \n1,2\n",
        "ip,ip\n10.0.0.1,10.0.0.2\n",
    ):
        with pytest.raises(LogParsingError, match="header"):
            parse_csv_logs(bad_header_csv)

    with pytest.raises(LogParsingError, match="no log records"):
        parse_csv_logs("timestamp,source_ip,message\n")

    with caplog.at_level(logging.WARNING):
        with pytest.raises(LogParsingError, match="column"):
            parse_csv_logs(
                "timestamp,source_ip,message\n2026-12-17,10.0.0.1,ok,extra_secret_col\n"
            )
        assert "extra_secret_col" not in caplog.text

    with pytest.raises(LogParsingError, match="Malformed CSV"):
        parse_csv_logs('timestamp,message\n2026-12-17,"unclosed quote\n')


def test_parse_json_single_object_and_array_of_objects() -> None:
    """JSON parser supports both a single object and an array of objects."""
    single_json = (
        '{"EventTime": "2026-12-17T10:00:00Z", "src": "10.0.0.9", "nested": {"k": 1}}'
    )
    single_records = parse_logs(single_json, LogFormat.JSON)
    assert single_records == [
        {"EventTime": "2026-12-17T10:00:00Z", "src": "10.0.0.9", "nested": {"k": 1}}
    ]

    array_json = (
        '[{"id": 1, "msg": "First"}, {"id": 2, "msg": "Second"}]'
    )
    array_records = parse_json_logs(array_json)
    assert array_records == [
        {"id": 1, "msg": "First"},
        {"id": 2, "msg": "Second"},
    ]


def test_parse_json_rejects_invalid_json_and_unsupported_structures(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Invalid JSON, empty objects/arrays, primitives, and non-object elements fail."""
    with caplog.at_level(logging.WARNING):
        with pytest.raises(LogParsingError, match="Malformed JSON"):
            parse_json_logs('{"bad_secret": "do-not-log",')
        assert "do-not-log" not in caplog.text

    for bad_json in (
        "{}",
        "[]",
        '"just a string"',
        "12345",
        "true",
        "null",
        '[{"id": 1}, "not-an-object"]',
        '[{"id": 1}, {}]',
    ):
        with pytest.raises(LogParsingError):
            parse_json_logs(bad_json)


def test_parser_rejects_invalid_encoding_and_unsupported_formats() -> None:
    """Invalid UTF-8 bytes and unsupported formats raise safe parsing errors."""
    parser = SecurityLogParser()

    with pytest.raises(LogParsingError, match="Invalid text encoding"):
        parser.parse(b"\xff\xfe\xfd", "csv")

    with pytest.raises(UnsupportedLogFormatError, match="Unsupported log format"):
        parser.parse("<xml/>", "xml")

    assert parser.parse('{"msg": "ok"}', ".JSON") == [{"msg": "ok"}]
