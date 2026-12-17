"""Pydantic v2 schemas for threat detection, correlation, ML evaluation, and management."""

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.log import SecurityLogResponse


class ThreatSeverity(StrEnum):
    """Severity tiers mapped from 0-100 risk scores."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ThreatStatus(StrEnum):
    """Workflow lifecycle statuses for detected threat events."""

    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    DISMISSED = "dismissed"


class DetectionMethod(StrEnum):
    """Engine mechanism that identified a threat event."""

    RULE_BASED = "rule_based"
    ISOLATION_FOREST = "isolation_forest"
    CORRELATED = "correlated"


class DetectionThresholds(BaseModel):
    """Configurable thresholds for time-window rule and ML detection."""

    model_config = ConfigDict(extra="forbid")

    window_minutes: int = Field(default=15, ge=1, le=1440)
    brute_force_threshold: int = Field(default=5, ge=2, le=1000)
    high_frequency_threshold: int = Field(default=50, ge=5, le=10000)
    suspicious_ip_threshold: int = Field(default=10, ge=2, le=1000)
    http_error_burst_threshold: int = Field(default=8, ge=2, le=1000)
    multi_ip_user_threshold: int = Field(default=3, ge=2, le=100)
    anomaly_contamination: float = Field(default=0.1, gt=0.0, lt=0.5)
    min_training_samples: int = Field(default=10, ge=5, le=500)


class FeatureContribution(BaseModel):
    """Explainable ML feature contribution for an Isolation Forest anomaly."""

    model_config = ConfigDict(extra="forbid")

    feature: str
    value: float
    z_score: float
    reason: str


class ThreatHistoryEntry(BaseModel):
    """Audit trail entry recorded when a threat status or correlation updates."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime
    actor: str
    action: str
    previous_status: ThreatStatus | None = None
    new_status: ThreatStatus | None = None
    note: str | None = None


class ThreatEventCreate(BaseModel):
    """Internal representation of a detected or correlated threat event."""

    model_config = ConfigDict(extra="forbid")

    fingerprint: str
    title: str
    threat_type: str
    detection_method: DetectionMethod
    severity: ThreatSeverity
    risk_score: int = Field(..., ge=0, le=100)
    confidence: float = Field(..., ge=0.0, le=1.0)
    source_ip: str | None = None
    username: str | None = None
    description: str
    reasons: list[str] = Field(default_factory=list)
    related_log_ids: list[str] = Field(default_factory=list)
    window_start: datetime
    window_end: datetime
    anomaly_score: float | None = None
    explainability: list[FeatureContribution] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ThreatEventResponse(BaseModel):
    """Public threat event document returned by the Threat Management API."""

    model_config = ConfigDict(from_attributes=True, extra="ignore")

    id: str
    fingerprint: str
    title: str
    threat_type: str
    detection_method: DetectionMethod
    severity: ThreatSeverity
    status: ThreatStatus
    risk_score: int = Field(..., ge=0, le=100)
    confidence: float = Field(..., ge=0.0, le=1.0)
    source_ip: str | None = None
    username: str | None = None
    description: str
    reasons: list[str] = Field(default_factory=list)
    related_log_ids: list[str] = Field(default_factory=list)
    occurrence_count: int = Field(default=1, ge=1)
    window_start: datetime
    window_end: datetime
    detected_at: datetime
    last_seen: datetime
    anomaly_score: float | None = None
    explainability: list[FeatureContribution] = Field(default_factory=list)
    history: list[ThreatHistoryEntry] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ThreatDetailResponse(BaseModel):
    """Detailed threat view including resolved supporting security logs."""

    model_config = ConfigDict(extra="forbid")

    threat: ThreatEventResponse
    related_logs: list[SecurityLogResponse] = Field(default_factory=list)


class ThreatListResponse(BaseModel):
    """Paginated response for threat listing endpoints."""

    model_config = ConfigDict(extra="forbid")

    items: list[ThreatEventResponse]
    total: int = Field(..., ge=0)
    page: int = Field(..., ge=1)
    page_size: int = Field(..., ge=1)
    total_pages: int = Field(..., ge=0)


class ThreatStatusUpdateRequest(BaseModel):
    """Payload to update a threat event's investigation status."""

    model_config = ConfigDict(extra="forbid")

    status: ThreatStatus
    note: str | None = Field(default=None, max_length=1000)


class ThreatStatisticsResponse(BaseModel):
    """Aggregated counts of threats by severity, status, type, and method."""

    model_config = ConfigDict(extra="forbid")

    total_threats: int = 0
    open_threats: int = 0
    average_risk_score: float = 0.0
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_status: dict[str, int] = Field(default_factory=dict)
    by_type: dict[str, int] = Field(default_factory=dict)
    by_method: dict[str, int] = Field(default_factory=dict)


class DetectionRunRequest(BaseModel):
    """Optional parameters when triggering on-demand threat detection."""

    model_config = ConfigDict(extra="forbid")

    log_limit: int = Field(default=1000, ge=1, le=5000)
    thresholds: DetectionThresholds | None = None
    run_ml: bool = True


class DetectionRunResult(BaseModel):
    """Summary returned after executing the threat detection engine."""

    model_config = ConfigDict(extra="forbid")

    logs_analyzed: int
    rule_detections: int
    ml_anomalies: int
    correlated_threats: int
    new_threats_stored: int
    deduplicated_updates: int
    ml_status: str
    ml_message: str
    threats: list[ThreatEventResponse] = Field(default_factory=list)


class SyntheticEvaluationReport(BaseModel):
    """Evaluation metrics for Isolation Forest on a labelled synthetic dataset."""

    model_config = ConfigDict(extra="forbid")

    sample_count: int
    benign_count: int
    malicious_count: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    precision: float
    recall: float
    f1_score: float
    accuracy: float
    model_persisted: bool
