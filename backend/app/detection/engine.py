"""Coordinated threat detection engine combining rules, ML, correlation, and storage."""

from app.core.config import settings
from app.database.log_repository import SecurityLogRepository
from app.database.threat_repository import ThreatRepository
from app.detection.correlator import correlate_threat_events
from app.detection.ml_detector import AnomalyDetectionEngine
from app.detection.rules import RuleBasedDetector
from app.schemas.threat import (
    DetectionRunRequest,
    DetectionRunResult,
    DetectionThresholds,
    SyntheticEvaluationReport,
)


class ThreatDetectionEngine:
    """Runs rule-based + Isolation Forest detection, correlation, and MongoDB persistence."""

    def __init__(
        self,
        log_repository: SecurityLogRepository | None = None,
        threat_repository: ThreatRepository | None = None,
        ml_detector: AnomalyDetectionEngine | None = None,
    ) -> None:
        self._log_repository: SecurityLogRepository = (
            log_repository if log_repository is not None else SecurityLogRepository()
        )
        self._threat_repository: ThreatRepository = (
            threat_repository if threat_repository is not None else ThreatRepository()
        )
        self._ml_detector: AnomalyDetectionEngine | None = ml_detector

    @staticmethod
    def default_thresholds() -> DetectionThresholds:
        """Build default DetectionThresholds from environment-backed Settings."""
        return DetectionThresholds(
            window_minutes=settings.detection_window_minutes,
            brute_force_threshold=settings.brute_force_threshold,
            high_frequency_threshold=settings.high_frequency_threshold,
            suspicious_ip_threshold=settings.suspicious_ip_threshold,
            anomaly_contamination=settings.anomaly_contamination,
        )

    def run_detection(
        self,
        request: DetectionRunRequest | None = None,
        *,
        actor: str = "system",
    ) -> DetectionRunResult:
        """Fetch stored logs, run rules + ML, correlate events, and store deduplicated threats."""
        req = request or DetectionRunRequest()
        thresholds = req.thresholds or self.default_thresholds()

        logs = self._log_repository.fetch_recent_logs(limit=req.log_limit)
        if not logs:
            return DetectionRunResult(
                logs_analyzed=0,
                rule_detections=0,
                ml_anomalies=0,
                correlated_threats=0,
                new_threats_stored=0,
                deduplicated_updates=0,
                ml_status="no_data",
                ml_message="No security logs available for analysis.",
                threats=[],
            )

        rule_detector = RuleBasedDetector(thresholds=thresholds)
        rule_detections = rule_detector.detect(logs)

        ml_anomalies = []
        ml_status = "skipped"
        ml_message = "ML anomaly detection was disabled for this run."
        if req.run_ml:
            detector = self._ml_detector or AnomalyDetectionEngine(thresholds=thresholds)
            ml_anomalies, ml_status, ml_message = detector.detect_anomalies(logs)

        combined = [*rule_detections, *ml_anomalies]
        correlated, correlated_count = correlate_threat_events(
            combined, window_minutes=thresholds.window_minutes
        )

        stored_threats, new_count, dedup_count = self._threat_repository.upsert_threats(
            correlated, actor=actor
        )

        return DetectionRunResult(
            logs_analyzed=len(logs),
            rule_detections=len(rule_detections),
            ml_anomalies=len(ml_anomalies),
            correlated_threats=correlated_count,
            new_threats_stored=new_count,
            deduplicated_updates=dedup_count,
            ml_status=ml_status,
            ml_message=ml_message,
            threats=stored_threats,
        )

    def evaluate_ml_synthetic(self) -> SyntheticEvaluationReport:
        """Evaluate the Isolation Forest pipeline against a labelled synthetic dataset."""
        detector = self._ml_detector or AnomalyDetectionEngine(
            thresholds=self.default_thresholds()
        )
        return detector.evaluate_on_synthetic_dataset(persist=False)
