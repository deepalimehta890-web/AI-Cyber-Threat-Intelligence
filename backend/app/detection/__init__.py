"""Threat detection engine package (rules, Isolation Forest ML, correlation)."""

from app.detection.correlator import correlate_threat_events
from app.detection.engine import ThreatDetectionEngine
from app.detection.ml_detector import AnomalyDetectionEngine
from app.detection.rules import (
    RuleBasedDetector,
    build_threat_fingerprint,
    score_to_severity,
)

__all__ = [
    "AnomalyDetectionEngine",
    "RuleBasedDetector",
    "ThreatDetectionEngine",
    "build_threat_fingerprint",
    "correlate_threat_events",
    "score_to_severity",
]
