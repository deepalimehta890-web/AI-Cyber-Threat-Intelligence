"""Rule-based time-window security log detectors."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import re
from typing import Any

from app.schemas.log import LogSeverity, SecurityLogResponse
from app.schemas.threat import (
    DetectionMethod,
    DetectionThresholds,
    ThreatEventCreate,
    ThreatSeverity,
)

# Defensive SQL injection signatures (used strictly for passive log inspection).
_SQLI_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "SQL UNION SELECT probe",
        re.compile(r"\bunion\b(?:\s+all)?\s+\bselect\b", re.IGNORECASE),
    ),
    (
        "Boolean tautology injection pattern",
        re.compile(r"(?:'|\"|%27)\s*(?:or|and)\s+(?:'?\d+'?\s*=\s*'?\d+'?|true)", re.IGNORECASE),
    ),
    (
        "SQL comment/stacked query sequence",
        re.compile(r"(?:;\s*(?:drop|delete|insert|update|alter|exec)\b|--\s)", re.IGNORECASE),
    ),
    (
        "Time-based or schema enumeration SQL function",
        re.compile(r"\b(?:sleep\s*\(|benchmark\s*\(|xp_cmdshell|information_schema)\b", re.IGNORECASE),
    ),
)

_AUTH_EVENT_KEYWORDS: tuple[str, ...] = (
    "auth",
    "login",
    "logon",
    "ssh",
    "signin",
    "mfa",
    "password",
    "credential",
)
_FAILURE_STATUS_VALUES: frozenset[str] = frozenset(
    {"fail", "failed", "failure", "denied", "rejected", "invalid", "401", "403"}
)
_HTTP_ERROR_CODES: frozenset[str] = frozenset({"400", "401", "403", "404", "429", "500", "502", "503"})
_PRIVILEGED_ACTIONS: tuple[str, ...] = ("sudo", "su", "privilege", "escalat", "admin", "root")


def score_to_severity(risk_score: int) -> ThreatSeverity:
    """Map a 0-100 risk score to ThreatSeverity."""
    if risk_score >= 85:
        return ThreatSeverity.CRITICAL
    if risk_score >= 65:
        return ThreatSeverity.HIGH
    if risk_score >= 40:
        return ThreatSeverity.MEDIUM
    return ThreatSeverity.LOW


def _window_bucket(ts: datetime, window_minutes: int) -> datetime:
    """Align a UTC timestamp down to its discrete analysis window start."""
    utc_ts = ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    epoch_sec = int(utc_ts.timestamp())
    bucket_sec = window_minutes * 60
    floored = epoch_sec - (epoch_sec % bucket_sec)
    return datetime.fromtimestamp(floored, tz=timezone.utc)


def build_threat_fingerprint(
    threat_type: str,
    entity_key: str,
    window_start: datetime,
) -> str:
    """Build a deterministic SHA-256 fingerprint for deduplicating detections."""
    raw = f"{threat_type}|{entity_key}|{window_start.astimezone(timezone.utc).isoformat()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _is_auth_failure(log: SecurityLogResponse) -> bool:
    """Identify whether a normalized log represents a failed authentication event."""
    et = log.event_type.lower()
    msg = log.message.lower()
    action = (log.action or "").lower()
    status = (log.status or "").strip().lower()

    is_auth = any(k in et or k in action or k in msg for k in _AUTH_EVENT_KEYWORDS)
    is_fail = (
        status in _FAILURE_STATUS_VALUES
        or "fail" in et
        or "invalid password" in msg
        or "authentication fail" in msg
        or "denied" in msg
    )
    return is_auth and is_fail


def _extract_http_status(log: SecurityLogResponse) -> str | None:
    """Extract an HTTP status code from `status` or `metadata` when present."""
    candidates: list[Any] = [log.status]
    if log.metadata:
        for key in ("http_status", "status_code", "status", "response_code"):
            if key in log.metadata:
                candidates.append(log.metadata[key])

    for candidate in candidates:
        if candidate is None:
            continue
        text = str(candidate).strip()
        if text.isdigit() and len(text) == 3:
            return text
    return None


def _searchable_request_text(log: SecurityLogResponse) -> str:
    """Combine safe request fields for passive SQL injection indicator checks."""
    parts: list[str] = [log.message]
    if log.metadata:
        for key in ("request_path", "path", "query", "url", "uri", "payload", "body"):
            val = log.metadata.get(key)
            if isinstance(val, str):
                parts.append(val)
    if isinstance(log.raw_event, str):
        parts.append(log.raw_event)
    elif isinstance(log.raw_event, dict):
        for key in ("request_path", "path", "query", "url", "uri", "message"):
            val = log.raw_event.get(key)
            if isinstance(val, str):
                parts.append(val)
    return " ".join(parts)


class RuleBasedDetector:
    """Time-windowed deterministic threat detector over normalized security logs."""

    def __init__(self, thresholds: DetectionThresholds | None = None) -> None:
        self.thresholds: DetectionThresholds = thresholds or DetectionThresholds()

    def detect(self, logs: list[SecurityLogResponse]) -> list[ThreatEventCreate]:
        """Run all detection rules across the supplied security logs."""
        if not logs:
            return []

        window_delta = timedelta(minutes=self.thresholds.window_minutes)
        detections: list[ThreatEventCreate] = []

        # Group logs by (window_start, source_ip) and (window_start, username).
        ip_windows: dict[tuple[datetime, str], list[SecurityLogResponse]] = defaultdict(list)
        user_windows: dict[tuple[datetime, str], list[SecurityLogResponse]] = defaultdict(list)

        for log in logs:
            w_start = _window_bucket(log.timestamp, self.thresholds.window_minutes)
            ip_windows[(w_start, log.source_ip)].append(log)
            if log.username:
                user_windows[(w_start, log.username.lower())].append(log)

            # Per-log SQL injection indicator check
            searchable = _searchable_request_text(log)
            matched_labels = [
                label for label, pattern in _SQLI_PATTERNS if pattern.search(searchable)
            ]
            if matched_labels:
                risk = min(96, 78 + (len(matched_labels) - 1) * 8)
                detections.append(
                    ThreatEventCreate(
                        fingerprint=build_threat_fingerprint(
                            "sql_injection_indicator", f"{log.source_ip}:{log.id}", w_start
                        ),
                        title="Potential SQL Injection Attempt Detected",
                        threat_type="sql_injection_indicator",
                        detection_method=DetectionMethod.RULE_BASED,
                        severity=score_to_severity(risk),
                        risk_score=risk,
                        confidence=min(0.95, 0.75 + 0.08 * len(matched_labels)),
                        source_ip=log.source_ip,
                        username=log.username,
                        description=(
                            f"Request from {log.source_ip} matched SQL injection indicators: "
                            + ", ".join(matched_labels)
                        ),
                        reasons=matched_labels,
                        related_log_ids=[log.id],
                        window_start=w_start,
                        window_end=w_start + window_delta,
                        metadata={"source": log.source, "event_type": log.event_type},
                    )
                )

        # Evaluate IP-window rules
        for (w_start, source_ip), bucket_logs in ip_windows.items():
            w_end = w_start + window_delta
            log_ids = [item.id for item in bucket_logs]

            # 1. Brute-force login detection
            failed_auth_logs = [item for item in bucket_logs if _is_auth_failure(item)]
            if len(failed_auth_logs) >= self.thresholds.brute_force_threshold:
                targeted_users = sorted(
                    {item.username for item in failed_auth_logs if item.username}
                )
                ratio = len(failed_auth_logs) / self.thresholds.brute_force_threshold
                risk = min(98, int(68 + min(ratio, 3.0) * 10))
                detections.append(
                    ThreatEventCreate(
                        fingerprint=build_threat_fingerprint(
                            "brute_force_login", source_ip, w_start
                        ),
                        title="Brute-Force Authentication Activity Detected",
                        threat_type="brute_force_login",
                        detection_method=DetectionMethod.RULE_BASED,
                        severity=score_to_severity(risk),
                        risk_score=risk,
                        confidence=min(0.97, 0.75 + 0.04 * len(failed_auth_logs)),
                        source_ip=source_ip,
                        username=targeted_users[0] if len(targeted_users) == 1 else None,
                        description=(
                            f"Detected {len(failed_auth_logs)} failed authentication attempts "
                            f"from IP {source_ip} within {self.thresholds.window_minutes} minutes."
                        ),
                        reasons=[
                            f"{len(failed_auth_logs)} failed auth attempts (threshold: {self.thresholds.brute_force_threshold})",
                            *(
                                [f"Targeted accounts: {', '.join(targeted_users[:5])}"]
                                if targeted_users
                                else []
                            ),
                        ],
                        related_log_ids=[item.id for item in failed_auth_logs],
                        window_start=w_start,
                        window_end=w_end,
                        metadata={
                            "failed_attempts": len(failed_auth_logs),
                            "targeted_accounts": targeted_users[:10],
                        },
                    )
                )

            # 2. Unusual request frequency
            if len(bucket_logs) >= self.thresholds.high_frequency_threshold:
                risk = min(92, 55 + int((len(bucket_logs) / self.thresholds.high_frequency_threshold) * 20))
                detections.append(
                    ThreatEventCreate(
                        fingerprint=build_threat_fingerprint(
                            "unusual_request_frequency", source_ip, w_start
                        ),
                        title="Unusual Request Frequency Spike",
                        threat_type="unusual_request_frequency",
                        detection_method=DetectionMethod.RULE_BASED,
                        severity=score_to_severity(risk),
                        risk_score=risk,
                        confidence=0.82,
                        source_ip=source_ip,
                        description=(
                            f"Source IP {source_ip} generated {len(bucket_logs)} events within "
                            f"{self.thresholds.window_minutes} minutes."
                        ),
                        reasons=[
                            f"Event volume {len(bucket_logs)} exceeded threshold {self.thresholds.high_frequency_threshold}",
                        ],
                        related_log_ids=log_ids,
                        window_start=w_start,
                        window_end=w_end,
                        metadata={"event_count": len(bucket_logs)},
                    )
                )

            # 3. Suspicious IP activity (multiple high/critical events or wide event-type spread)
            high_sev_logs = [
                item
                for item in bucket_logs
                if item.severity in (LogSeverity.HIGH, LogSeverity.CRITICAL)
            ]
            unique_event_types = {item.event_type for item in bucket_logs}
            unique_dests = {item.destination_ip for item in bucket_logs if item.destination_ip}
            if (
                len(high_sev_logs) >= self.thresholds.suspicious_ip_threshold
                or (len(unique_event_types) >= 4 and len(high_sev_logs) >= 3)
                or len(unique_dests) >= self.thresholds.suspicious_ip_threshold
            ):
                reasons: list[str] = []
                if len(high_sev_logs) >= self.thresholds.suspicious_ip_threshold:
                    reasons.append(
                        f"{len(high_sev_logs)} high/critical events from {source_ip}"
                    )
                if len(unique_event_types) >= 4:
                    reasons.append(
                        f"Broad activity across {len(unique_event_types)} distinct event types"
                    )
                if len(unique_dests) >= self.thresholds.suspicious_ip_threshold:
                    reasons.append(
                        f"Targeted {len(unique_dests)} distinct destination IPs (possible scanning)"
                    )
                risk = min(95, 62 + len(high_sev_logs) * 2 + len(unique_dests) * 2)
                detections.append(
                    ThreatEventCreate(
                        fingerprint=build_threat_fingerprint(
                            "suspicious_ip_activity", source_ip, w_start
                        ),
                        title="Suspicious Multi-Signal IP Activity",
                        threat_type="suspicious_ip_activity",
                        detection_method=DetectionMethod.RULE_BASED,
                        severity=score_to_severity(risk),
                        risk_score=risk,
                        confidence=0.84,
                        source_ip=source_ip,
                        description=(
                            f"IP {source_ip} exhibited elevated suspicious activity "
                            f"across {len(bucket_logs)} logged events."
                        ),
                        reasons=reasons,
                        related_log_ids=log_ids,
                        window_start=w_start,
                        window_end=w_end,
                        metadata={
                            "high_severity_count": len(high_sev_logs),
                            "unique_event_types": sorted(unique_event_types)[:10],
                            "unique_destinations": len(unique_dests),
                        },
                    )
                )

            # 4. Unusual HTTP status patterns (4xx/5xx error bursts)
            http_error_logs: list[SecurityLogResponse] = []
            http_codes: dict[str, int] = defaultdict(int)
            for item in bucket_logs:
                code = _extract_http_status(item)
                if code and code in _HTTP_ERROR_CODES:
                    http_error_logs.append(item)
                    http_codes[code] += 1

            if len(http_error_logs) >= self.thresholds.http_error_burst_threshold:
                risk = min(88, 50 + len(http_error_logs) * 3)
                detections.append(
                    ThreatEventCreate(
                        fingerprint=build_threat_fingerprint(
                            "unusual_http_status_pattern", source_ip, w_start
                        ),
                        title="Unusual HTTP Error Status Burst",
                        threat_type="unusual_http_status_pattern",
                        detection_method=DetectionMethod.RULE_BASED,
                        severity=score_to_severity(risk),
                        risk_score=risk,
                        confidence=0.80,
                        source_ip=source_ip,
                        description=(
                            f"IP {source_ip} triggered {len(http_error_logs)} HTTP 4xx/5xx "
                            f"responses within {self.thresholds.window_minutes} minutes."
                        ),
                        reasons=[
                            f"{len(http_error_logs)} HTTP error responses (threshold: {self.thresholds.http_error_burst_threshold})",
                            f"Observed codes: {dict(http_codes)}",
                        ],
                        related_log_ids=[item.id for item in http_error_logs],
                        window_start=w_start,
                        window_end=w_end,
                        metadata={"http_status_counts": dict(http_codes)},
                    )
                )

            # 5a. Credential stuffing / multi-username failed logins from single IP
            distinct_failed_users = {
                item.username.lower() for item in failed_auth_logs if item.username
            }
            if len(distinct_failed_users) >= self.thresholds.multi_ip_user_threshold:
                risk = min(90, 65 + len(distinct_failed_users) * 5)
                detections.append(
                    ThreatEventCreate(
                        fingerprint=build_threat_fingerprint(
                            "suspicious_auth_pattern_stuffing", source_ip, w_start
                        ),
                        title="Suspicious Credential Stuffing Pattern",
                        threat_type="suspicious_auth_pattern",
                        detection_method=DetectionMethod.RULE_BASED,
                        severity=score_to_severity(risk),
                        risk_score=risk,
                        confidence=0.83,
                        source_ip=source_ip,
                        description=(
                            f"IP {source_ip} attempted failed logins against "
                            f"{len(distinct_failed_users)} distinct user accounts."
                        ),
                        reasons=[
                            f"Single IP targeted {len(distinct_failed_users)} accounts",
                        ],
                        related_log_ids=[item.id for item in failed_auth_logs],
                        window_start=w_start,
                        window_end=w_end,
                        metadata={"targeted_account_count": len(distinct_failed_users)},
                    )
                )

        # 5b. Suspicious authentication patterns across user accounts (multi-IP / privilege escalation)
        for (w_start, username), user_logs in user_windows.items():
            w_end = w_start + window_delta
            distinct_ips = sorted({item.source_ip for item in user_logs})
            priv_failures = [
                item
                for item in user_logs
                if any(
                    kw in item.event_type.lower() or kw in (item.action or "").lower()
                    for kw in _PRIVILEGED_ACTIONS
                )
                and (item.status or "").lower() in _FAILURE_STATUS_VALUES
            ]

            if len(distinct_ips) >= self.thresholds.multi_ip_user_threshold or len(priv_failures) >= 2:
                reasons = []
                if len(distinct_ips) >= self.thresholds.multi_ip_user_threshold:
                    reasons.append(
                        f"User '{username}' authenticated across {len(distinct_ips)} distinct source IPs"
                    )
                if len(priv_failures) >= 2:
                    reasons.append(
                        f"{len(priv_failures)} failed privilege-escalation attempts for '{username}'"
                    )
                risk = min(92, 60 + len(distinct_ips) * 7 + len(priv_failures) * 8)
                detections.append(
                    ThreatEventCreate(
                        fingerprint=build_threat_fingerprint(
                            "suspicious_auth_pattern_user", username, w_start
                        ),
                        title="Suspicious User Authentication Pattern",
                        threat_type="suspicious_auth_pattern",
                        detection_method=DetectionMethod.RULE_BASED,
                        severity=score_to_severity(risk),
                        risk_score=risk,
                        confidence=0.81,
                        source_ip=distinct_ips[0] if distinct_ips else None,
                        username=username,
                        description=(
                            f"Anomalous authentication behavior observed for account '{username}'."
                        ),
                        reasons=reasons,
                        related_log_ids=[item.id for item in user_logs],
                        window_start=w_start,
                        window_end=w_end,
                        metadata={
                            "distinct_ips": distinct_ips[:10],
                            "privileged_failures": len(priv_failures),
                        },
                    )
                )

        return detections
