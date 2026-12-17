"""Security log parsing engine for CSV and JSON log inputs."""

from collections.abc import Callable
import csv
from enum import StrEnum
import io
import json
import logging
from typing import Any

logger: logging.Logger = logging.getLogger(__name__)


class LogFormat(StrEnum):
    """Supported raw security log file formats."""

    CSV = "csv"
    JSON = "json"


class LogParsingError(ValueError):
    """Raised when log input is empty, invalidly encoded, or malformed."""


class UnsupportedLogFormatError(LogParsingError):
    """Raised when an unsupported log format is provided."""


def _decode_content(content: str | bytes) -> str:
    """Decode raw bytes or validate string content as non-empty UTF-8 text."""
    if isinstance(content, bytes):
        try:
            text: str = content.decode("utf-8-sig")
        except UnicodeDecodeError:
            logger.warning("Log parsing rejected due to invalid UTF-8 encoding.")
            raise LogParsingError(
                "Invalid text encoding; expected UTF-8 encoded content."
            ) from None
    elif isinstance(content, str):
        text = content.lstrip("\ufeff")
    else:
        raise LogParsingError("Log input must be text or UTF-8 bytes.")

    if not text.strip():
        raise LogParsingError("Log input is empty.")

    return text


def _normalize_format(file_format: LogFormat | str) -> LogFormat:
    """Validate and convert a format string or enum into LogFormat."""
    if isinstance(file_format, LogFormat):
        return file_format
    if not isinstance(file_format, str):
        raise UnsupportedLogFormatError("Unsupported log format.")

    cleaned: str = file_format.strip().lower().lstrip(".")
    try:
        return LogFormat(cleaned)
    except ValueError:
        raise UnsupportedLogFormatError(
            f"Unsupported log format: {file_format!r}. Supported formats: csv, json."
        ) from None


def parse_csv_logs(content: str | bytes) -> list[dict[str, Any]]:
    """Parse CSV log content into raw dictionaries preserving original fields."""
    text: str = _decode_content(content)
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)

    try:
        rows: list[list[str]] = list(reader)
    except csv.Error:
        logger.warning("Log parsing rejected malformed CSV input.")
        raise LogParsingError("Malformed CSV content.") from None

    if not rows:
        raise LogParsingError("CSV input is empty.")

    headers: list[str] = rows[0]
    if not headers or all(not col.strip() for col in headers):
        raise LogParsingError("CSV header row is missing.")

    if any(not col.strip() for col in headers):
        raise LogParsingError("CSV header contains empty column names.")

    if len(set(headers)) != len(headers):
        raise LogParsingError("CSV header contains duplicate column names.")

    records: list[dict[str, Any]] = []
    expected_columns: int = len(headers)

    for line_number, row in enumerate(rows[1:], start=2):
        # Ignore completely blank separator lines while rejecting mismatched rows.
        if not row:
            continue
        if len(row) != expected_columns:
            logger.warning(
                "Malformed CSV row at line %d: column count mismatch.",
                line_number,
            )
            raise LogParsingError(
                f"Malformed CSV row at line {line_number}: expected {expected_columns} columns, got {len(row)}."
            )
        records.append(dict(zip(headers, row)))

    if not records:
        raise LogParsingError("CSV input contains no log records.")

    return records


def parse_json_logs(content: str | bytes) -> list[dict[str, Any]]:
    """Parse a JSON object or array of objects into raw dictionaries."""
    text: str = _decode_content(content)

    try:
        parsed: Any = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        logger.warning("Log parsing rejected malformed JSON input.")
        raise LogParsingError("Malformed JSON content.") from None

    if isinstance(parsed, dict):
        if not parsed:
            raise LogParsingError("JSON log object is empty.")
        return [parsed]

    if isinstance(parsed, list):
        if not parsed:
            raise LogParsingError("JSON log array is empty.")

        records: list[dict[str, Any]] = []
        for index, item in enumerate(parsed):
            if not isinstance(item, dict):
                logger.warning(
                    "Log parsing rejected non-object JSON element at index %d.",
                    index,
                )
                raise LogParsingError(
                    f"Invalid JSON log record at index {index}: expected an object."
                )
            if not item:
                raise LogParsingError(
                    f"Invalid JSON log record at index {index}: object must not be empty."
                )
            records.append(item)
        return records

    raise LogParsingError(
        "Unsupported JSON structure; expected a JSON object or an array of objects."
    )


_FORMAT_PARSERS: dict[LogFormat, Callable[[str | bytes], list[dict[str, Any]]]] = {
    LogFormat.CSV: parse_csv_logs,
    LogFormat.JSON: parse_json_logs,
}


def parse_logs(
    content: str | bytes, file_format: LogFormat | str
) -> list[dict[str, Any]]:
    """Parse raw security log content in a supported format into dictionaries."""
    resolved_format: LogFormat = _normalize_format(file_format)
    parser_fn = _FORMAT_PARSERS[resolved_format]
    return parser_fn(content)


class SecurityLogParser:
    """Reusable parser interface supporting CSV and JSON security log inputs."""

    def parse(
        self, content: str | bytes, file_format: LogFormat | str
    ) -> list[dict[str, Any]]:
        """Parse raw log content for the given format and return raw records."""
        return parse_logs(content, file_format)
