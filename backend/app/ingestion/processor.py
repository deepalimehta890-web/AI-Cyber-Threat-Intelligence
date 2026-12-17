"""Security log normalization and batch processing layer."""

from collections.abc import Sequence
import logging
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

from app.schemas.log import LogSeverity, NormalizedSecurityLog

logger: logging.Logger = logging.getLogger(__name__)

# Deterministic priority-ordered field alias mappings from parsed keys to canonical schema fields.
FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "timestamp": ("timestamp", "time", "datetime", "event_time"),
    "source": ("source", "log_source", "service", "system"),
    "event_type": ("event_type", "event", "event_name", "type"),
    "severity": ("severity", "level", "priority"),
    "source_ip": ("source_ip", "src_ip", "client_ip", "ip"),
    "destination_ip": ("destination_ip", "dest_ip", "dst_ip"),
    "username": ("username", "user", "account"),
    "action": ("action", "operation"),
    "status": ("status", "result"),
    "message": ("message", "description", "details"),
}

# Deterministic mapping from common external severity labels to LogSeverity values.
SEVERITY_ALIASES: dict[str, str] = {
    "info": LogSeverity.INFO.value,
    "informational": LogSeverity.INFO.value,
    "information": LogSeverity.INFO.value,
    "notice": LogSeverity.INFO.value,
    "low": LogSeverity.LOW.value,
    "minor": LogSeverity.LOW.value,
    "medium": LogSeverity.MEDIUM.value,
    "moderate": LogSeverity.MEDIUM.value,
    "warn": LogSeverity.MEDIUM.value,
    "warning": LogSeverity.MEDIUM.value,
    "high": LogSeverity.HIGH.value,
    "major": LogSeverity.HIGH.value,
    "err": LogSeverity.HIGH.value,
    "error": LogSeverity.HIGH.value,
    "critical": LogSeverity.CRITICAL.value,
    "crit": LogSeverity.CRITICAL.value,
    "fatal": LogSeverity.CRITICAL.value,
    "emerg": LogSeverity.CRITICAL.value,
    "emergency": LogSeverity.CRITICAL.value,
    "alert": LogSeverity.CRITICAL.value,
    "severe": LogSeverity.CRITICAL.value,
}

_RESERVED_RECORD_KEYS: frozenset[str] = frozenset({"raw_event", "metadata"})


class LogProcessingErrorDetail(BaseModel):
    """Structured validation error describing a failed record in a batch."""

    model_config = ConfigDict(extra="forbid")

    index: int
    field: str
    message: str
    error_type: str


class LogProcessingResult(BaseModel):
    """Batch normalization outcome containing valid logs and structured errors."""

    model_config = ConfigDict(extra="forbid")

    total_received: int
    valid_count: int
    error_count: int
    valid_logs: list[NormalizedSecurityLog]
    errors: list[LogProcessingErrorDetail]


def _normalize_severity_value(value: Any) -> Any:
    """Map known severity aliases to canonical LogSeverity strings without guessing."""
    if not isinstance(value, str):
        return value
    cleaned: str = value.strip().lower()
    return SEVERITY_ALIASES.get(cleaned, cleaned)


def _index_record_keys(raw_record: dict[str, Any]) -> dict[str, tuple[str, Any]]:
    """Index record keys by stripped lowercase name while preserving original keys."""
    indexed: dict[str, tuple[str, Any]] = {}
    for orig_key, value in raw_record.items():
        if not isinstance(orig_key, str):
            continue
        norm_key: str = orig_key.strip().lower()
        if norm_key and norm_key not in indexed:
            indexed[norm_key] = (orig_key, value)
    return indexed


def _extract_canonical_fields(
    indexed_keys: dict[str, tuple[str, Any]],
) -> tuple[dict[str, Any], set[str]]:
    """Resolve canonical fields using priority-ordered aliases and track consumed keys."""
    mapped: dict[str, Any] = {}
    consumed_keys: set[str] = set()

    for canonical_field, aliases in FIELD_ALIASES.items():
        matched_key: str | None = None
        matched_value: Any = None
        found_any: bool = False

        for alias in aliases:
            if alias not in indexed_keys:
                continue
            orig_key, candidate_value = indexed_keys[alias]
            if not found_any:
                matched_key = orig_key
                matched_value = candidate_value
                found_any = True
            # Prefer the first matching alias with a non-None value.
            if candidate_value is not None:
                matched_key = orig_key
                matched_value = candidate_value
                break

        if found_any and matched_key is not None:
            consumed_keys.add(matched_key)
            if canonical_field == "severity":
                matched_value = _normalize_severity_value(matched_value)
            mapped[canonical_field] = matched_value

    return mapped, consumed_keys


def _build_metadata(
    raw_record: dict[str, Any],
    indexed_keys: dict[str, tuple[str, Any]],
    consumed_keys: set[str],
) -> Any:
    """Collect unmapped fields into metadata without discarding existing metadata."""
    unmapped: dict[str, Any] = {}
    for orig_key, value in raw_record.items():
        if orig_key in consumed_keys:
            continue
        if isinstance(orig_key, str) and orig_key.strip().lower() in _RESERVED_RECORD_KEYS:
            continue
        unmapped[str(orig_key)] = value

    if "metadata" in indexed_keys:
        existing_key, existing_meta = indexed_keys["metadata"]
        consumed_keys.add(existing_key)
        if existing_meta is None:
            return unmapped or None
        if not isinstance(existing_meta, dict):
            # Pass invalid metadata type through so Pydantic raises a structured field error.
            return existing_meta
        merged: dict[str, Any] = {**unmapped, **existing_meta}
        return merged or None

    return unmapped or None


class SecurityLogProcessor:
    """Normalizes parsed raw security log dictionaries into NormalizedSecurityLog."""

    def normalize_record(self, raw_record: dict[str, Any]) -> NormalizedSecurityLog:
        """Map field aliases, normalize severity, preserve raw_event/metadata, and validate."""
        if not isinstance(raw_record, dict):
            raise TypeError("raw_record must be a dictionary.")

        indexed_keys: dict[str, tuple[str, Any]] = _index_record_keys(raw_record)
        mapped_fields, consumed_keys = _extract_canonical_fields(indexed_keys)

        if "raw_event" in indexed_keys and indexed_keys["raw_event"][1] is not None:
            raw_event_key, raw_event_val = indexed_keys["raw_event"]
            consumed_keys.add(raw_event_key)
            mapped_fields["raw_event"] = raw_event_val
        else:
            mapped_fields["raw_event"] = dict(raw_record)

        mapped_fields["metadata"] = _build_metadata(
            raw_record, indexed_keys, consumed_keys
        )
        return NormalizedSecurityLog(**mapped_fields)

    def process_batch(
        self, records: Sequence[dict[str, Any]]
    ) -> LogProcessingResult:
        """Normalize a batch of parsed log records without silently dropping failures."""
        valid_logs: list[NormalizedSecurityLog] = []
        errors: list[LogProcessingErrorDetail] = []

        for index, record in enumerate(records):
            if not isinstance(record, dict):
                errors.append(
                    LogProcessingErrorDetail(
                        index=index,
                        field="record",
                        message="Log record must be a dictionary.",
                        error_type="type_error",
                    )
                )
                continue

            try:
                normalized: NormalizedSecurityLog = self.normalize_record(record)
                valid_logs.append(normalized)
            except ValidationError as exc:
                for err in exc.errors(include_url=False, include_input=False):
                    loc = err.get("loc", ())
                    field_name: str = (
                        ".".join(str(part) for part in loc) if loc else "record"
                    )
                    errors.append(
                        LogProcessingErrorDetail(
                            index=index,
                            field=field_name,
                            message=str(err.get("msg", "Invalid log field.")),
                            error_type=str(err.get("type", "validation_error")),
                        )
                    )

        if errors:
            logger.warning(
                "Security log batch processed with %d valid record(s) and %d validation error(s).",
                len(valid_logs),
                len(errors),
            )

        return LogProcessingResult(
            total_received=len(records),
            valid_count=len(valid_logs),
            error_count=len(errors),
            valid_logs=valid_logs,
            errors=errors,
        )
