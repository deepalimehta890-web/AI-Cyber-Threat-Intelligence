"""Pydantic v2 schemas for data intelligence and Plotly-compatible analytics."""

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class TimeBucketInterval(StrEnum):
    """Supported time-series aggregation intervals."""

    HOUR = "hour"
    DAY = "day"


class PlotlyChartPayload(BaseModel):
    """Plotly-compatible `{data, layout}` structure for frontend visualization."""

    model_config = ConfigDict(extra="forbid")

    data: list[dict[str, Any]]
    layout: dict[str, Any]


class SuspiciousIPSummary(BaseModel):
    """Aggregated security activity metrics for a source IP address."""

    model_config = ConfigDict(extra="forbid")

    source_ip: str
    event_count: int
    high_or_critical_count: int
    threat_count: int
    max_risk_score: int


class AuthFailureSummary(BaseModel):
    """Authentication failure breakdown computed from stored security logs."""

    model_config = ConfigDict(extra="forbid")

    total_auth_events: int
    failed_auth_events: int
    failure_rate_percent: float
    top_targeted_usernames: list[dict[str, Any]] = Field(default_factory=list)
    top_source_ips: list[dict[str, Any]] = Field(default_factory=list)


class AnalyticsOverviewResponse(BaseModel):
    """Complete platform analytics computed strictly from stored MongoDB records."""

    model_config = ConfigDict(extra="forbid")

    generated_at: datetime
    interval: TimeBucketInterval
    start_time: datetime | None = None
    end_time: datetime | None = None
    total_security_events: int
    total_detected_threats: int
    open_threats: int
    average_threat_risk_score: float
    severity_distribution: dict[str, int]
    threat_severity_distribution: dict[str, int]
    event_category_distribution: dict[str, int]
    http_status_distribution: dict[str, int]
    detection_method_distribution: dict[str, int]
    auth_failure_analysis: AuthFailureSummary
    top_suspicious_ips: list[SuspiciousIPSummary]
    charts: dict[str, PlotlyChartPayload]
