"""Scikit-learn Isolation Forest anomaly detector with persistence and explainability."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import logging
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from app.core.config import settings
from app.detection.rules import build_threat_fingerprint, score_to_severity
from app.schemas.log import LogSeverity, NormalizedSecurityLog, SecurityLogResponse
from app.schemas.threat import (
    DetectionMethod,
    DetectionThresholds,
    FeatureContribution,
    SyntheticEvaluationReport,
    ThreatEventCreate,
)

logger: logging.Logger = logging.getLogger(__name__)

FEATURE_NAMES: tuple[str, ...] = (
    "hour_of_day",
    "severity_score",
    "is_auth_event",
    "is_failure",
    "has_destination_ip",
    "message_length",
    "ip_event_count",
    "ip_failure_count",
    "ip_unique_event_types",
    "http_error_flag",
)

_SEVERITY_NUMERIC: dict[str, float] = {
    LogSeverity.INFO.value: 1.0,
    LogSeverity.LOW.value: 2.0,
    LogSeverity.MEDIUM.value: 3.0,
    LogSeverity.HIGH.value: 4.0,
    LogSeverity.CRITICAL.value: 5.0,
}

_FEATURE_DESCRIPTIONS: dict[str, str] = {
    "hour_of_day": "Unusual UTC hour of activity compared to baseline",
    "severity_score": "Elevated event severity score",
    "is_auth_event": "Authentication-related event indicator",
    "is_failure": "Failure/rejection outcome indicator",
    "has_destination_ip": "Presence of target destination IP",
    "message_length": "Atypical log payload message length",
    "ip_event_count": "High event volume from source IP",
    "ip_failure_count": "High failure volume from source IP",
    "ip_unique_event_types": "Unusual diversity of event types from source IP",
    "http_error_flag": "HTTP 4xx/5xx error response indicator",
}


class AnomalyDetectionEngine:
    """Feature-engineered Scikit-learn Isolation Forest detector with model persistence."""

    def __init__(
        self,
        *,
        thresholds: DetectionThresholds | None = None,
        model_path: Path | None = None,
    ) -> None:
        self.thresholds: DetectionThresholds = thresholds or DetectionThresholds()
        base_dir = Path(settings.ml_model_dir)
        self.model_path: Path = (
            model_path if model_path is not None else base_dir / "isolation_forest.joblib"
        )
        self.pipeline: Pipeline | None = None
        self.feature_means: np.ndarray | None = None
        self.feature_stds: np.ndarray | None = None

    @staticmethod
    def extract_features(
        logs: list[SecurityLogResponse] | list[NormalizedSecurityLog],
    ) -> np.ndarray:
        """Transform normalized security logs into a 2D numeric feature matrix."""
        ip_counts: dict[str, int] = defaultdict(int)
        ip_failures: dict[str, int] = defaultdict(int)
        ip_event_types: dict[str, set[str]] = defaultdict(set)

        for log in logs:
            ip_counts[log.source_ip] += 1
            ip_event_types[log.source_ip].add(log.event_type.lower())
            status = (log.status or "").lower()
            if status in {"fail", "failed", "failure", "denied", "rejected", "401", "403"}:
                ip_failures[log.source_ip] += 1

        rows: list[list[float]] = []
        for log in logs:
            ts = (
                log.timestamp.astimezone(timezone.utc)
                if log.timestamp.tzinfo
                else log.timestamp.replace(tzinfo=timezone.utc)
            )
            et_lower = log.event_type.lower()
            action_lower = (log.action or "").lower()
            status_lower = (log.status or "").strip().lower()
            sev_val = _SEVERITY_NUMERIC.get(log.severity.value, 1.0)

            is_auth = 1.0 if any(
                k in et_lower or k in action_lower
                for k in ("auth", "login", "ssh", "mfa", "password")
            ) else 0.0
            is_failure = 1.0 if status_lower in {
                "fail",
                "failed",
                "failure",
                "denied",
                "rejected",
                "401",
                "403",
            } else 0.0
            has_dest = 1.0 if log.destination_ip else 0.0
            http_err = 1.0 if (
                status_lower.isdigit() and status_lower.startswith(("4", "5"))
            ) else 0.0

            rows.append(
                [
                    float(ts.hour),
                    sev_val,
                    is_auth,
                    is_failure,
                    has_dest,
                    float(len(log.message)),
                    float(ip_counts[log.source_ip]),
                    float(ip_failures[log.source_ip]),
                    float(len(ip_event_types[log.source_ip])),
                    http_err,
                ]
            )

        return np.asarray(rows, dtype=np.float64)

    def fit(
        self,
        logs: list[SecurityLogResponse] | list[NormalizedSecurityLog],
        *,
        persist: bool = True,
    ) -> tuple[bool, str]:
        """Train the StandardScaler + IsolationForest pipeline when enough samples exist."""
        if len(logs) < self.thresholds.min_training_samples:
            return (
                False,
                f"Insufficient training data: need at least {self.thresholds.min_training_samples} logs, received {len(logs)}.",
            )

        features = self.extract_features(logs)
        pipeline = Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "isolation_forest",
                    IsolationForest(
                        n_estimators=100,
                        contamination=self.thresholds.anomaly_contamination,
                        random_state=42,
                    ),
                ),
            ]
        )
        pipeline.fit(features)
        self.pipeline = pipeline
        self.feature_means = np.mean(features, axis=0)
        stds = np.std(features, axis=0)
        self.feature_stds = np.where(stds < 1e-6, 1.0, stds)

        if persist:
            self.save_model()

        return True, f"Trained Isolation Forest model on {len(logs)} log records."

    def save_model(self) -> Path:
        """Persist trained pipeline and baseline statistics via joblib."""
        if self.pipeline is None:
            raise RuntimeError("Cannot save untrained Isolation Forest model.")
        self.model_path.parent.mkdir(parents=True, exist_ok=True)
        payload: dict[str, Any] = {
            "pipeline": self.pipeline,
            "feature_means": self.feature_means,
            "feature_stds": self.feature_stds,
            "feature_names": FEATURE_NAMES,
        }
        joblib.dump(payload, self.model_path)
        return self.model_path

    def load_model(self) -> bool:
        """Load a previously persisted Isolation Forest pipeline if available."""
        if not self.model_path.exists():
            return False
        payload: dict[str, Any] = joblib.load(self.model_path)
        self.pipeline = payload.get("pipeline")
        self.feature_means = payload.get("feature_means")
        self.feature_stds = payload.get("feature_stds")
        return self.pipeline is not None

    def _explain_row(self, row: np.ndarray) -> list[FeatureContribution]:
        """Compute top contributing feature deviations for explainable anomalies."""
        if self.feature_means is None or self.feature_stds is None:
            return []
        z_scores = (row - self.feature_means) / self.feature_stds
        ranked_indices = np.argsort(np.abs(z_scores))[::-1][:3]
        contributions: list[FeatureContribution] = []
        for idx in ranked_indices:
            feat_name = FEATURE_NAMES[int(idx)]
            z_val = float(round(z_scores[int(idx)], 2))
            if abs(z_val) < 0.5:
                continue
            contributions.append(
                FeatureContribution(
                    feature=feat_name,
                    value=float(round(row[int(idx)], 2)),
                    z_score=z_val,
                    reason=f"{_FEATURE_DESCRIPTIONS[feat_name]} (z={z_val:+.2f})",
                )
            )
        return contributions

    def detect_anomalies(
        self,
        logs: list[SecurityLogResponse],
        *,
        retrain_on_input: bool = True,
        persist_model: bool = True,
    ) -> tuple[list[ThreatEventCreate], str, str]:
        """Run Isolation Forest inference and return explainable anomaly detections."""
        if len(logs) < self.thresholds.min_training_samples:
            msg = (
                f"Insufficient logs for ML anomaly detection ({len(logs)} < "
                f"{self.thresholds.min_training_samples} minimum samples)."
            )
            return [], "insufficient_data", msg

        if retrain_on_input or self.pipeline is None:
            if not retrain_on_input and self.load_model():
                status_msg = "Loaded persisted Isolation Forest model."
            else:
                ok, status_msg = self.fit(logs, persist=persist_model)
                if not ok:
                    return [], "insufficient_data", status_msg
        else:
            status_msg = "Used active Isolation Forest model."

        assert self.pipeline is not None
        features = self.extract_features(logs)
        predictions = self.pipeline.predict(features)
        decision_scores = self.pipeline.decision_function(features)

        anomalies: list[ThreatEventCreate] = []
        window_delta = timedelta(minutes=self.thresholds.window_minutes)

        for idx, (log, pred, raw_score) in enumerate(
            zip(logs, predictions, decision_scores)
        ):
            if pred != -1:
                continue

            # Map negative IsolationForest decision_function scores to 0-100 risk.
            severity_offset = max(0.0, -float(raw_score))
            risk = max(45, min(95, int(60 + severity_offset * 140)))
            contributions = self._explain_row(features[idx])
            reasons = [c.reason for c in contributions] or [
                "Statistical feature vector deviated from normal log baseline"
            ]

            ts_utc = (
                log.timestamp.astimezone(timezone.utc)
                if log.timestamp.tzinfo
                else log.timestamp.replace(tzinfo=timezone.utc)
            )
            anomalies.append(
                ThreatEventCreate(
                    fingerprint=build_threat_fingerprint(
                        "ml_anomaly", f"{log.source_ip}:{log.id}", ts_utc
                    ),
                    title="Anomalous Security Event (Isolation Forest)",
                    threat_type="ml_anomaly",
                    detection_method=DetectionMethod.ISOLATION_FOREST,
                    severity=score_to_severity(risk),
                    risk_score=risk,
                    confidence=round(min(0.95, 0.6 + severity_offset * 1.5), 2),
                    source_ip=log.source_ip,
                    username=log.username,
                    description=(
                        f"Isolation Forest flagged an anomalous {log.event_type} event "
                        f"from {log.source_ip}."
                    ),
                    reasons=reasons,
                    related_log_ids=[log.id],
                    window_start=ts_utc,
                    window_end=ts_utc + window_delta,
                    anomaly_score=round(float(raw_score), 4),
                    explainability=contributions,
                    metadata={"source": log.source, "event_type": log.event_type},
                )
            )

        return anomalies, "completed", status_msg

    @staticmethod
    def build_synthetic_dataset() -> tuple[list[NormalizedSecurityLog], list[int]]:
        """Generate a deterministic labelled synthetic dataset (0=benign, 1=malicious)."""
        base_time = datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc)
        logs: list[NormalizedSecurityLog] = []
        labels: list[int] = []

        # 45 benign normal office traffic / routine login logs
        for i in range(45):
            logs.append(
                NormalizedSecurityLog(
                    timestamp=base_time + timedelta(minutes=i),
                    source="web-gateway",
                    event_type="http_request" if i % 2 == 0 else "login_success",
                    severity=LogSeverity.INFO,
                    source_ip=f"10.0.1.{(i % 15) + 10}",
                    destination_ip="10.0.0.50",
                    username=f"user{i % 10}",
                    action="read" if i % 2 == 0 else "login",
                    status="200" if i % 2 == 0 else "success",
                    message="Normal authenticated user request completed.",
                    raw_event={"synthetic": True, "label": 0, "idx": i},
                )
            )
            labels.append(0)

        # 5 clearly anomalous malicious burst logs from attacker IP
        for i in range(5):
            logs.append(
                NormalizedSecurityLog(
                    timestamp=datetime(2026, 12, 17, 3, 15, i, tzinfo=timezone.utc),
                    source="ssh-bastion",
                    event_type="auth_failure" if i < 3 else "sql_injection_probe",
                    severity=LogSeverity.CRITICAL,
                    source_ip="203.0.113.200",
                    destination_ip="10.0.0.5",
                    username="root",
                    action="login",
                    status="401" if i < 3 else "403",
                    message=(
                        "Repeated root auth failure UNION SELECT * FROM users -- "
                        + ("X" * 120)
                    ),
                    raw_event={"synthetic": True, "label": 1, "idx": 45 + i},
                )
            )
            labels.append(1)

        return logs, labels

    def evaluate_on_synthetic_dataset(
        self, *, persist: bool = False
    ) -> SyntheticEvaluationReport:
        """Train and evaluate Isolation Forest on a labelled synthetic dataset."""
        logs, labels = self.build_synthetic_dataset()
        ok, _ = self.fit(logs, persist=persist)
        if not ok:
            raise RuntimeError("Synthetic dataset did not satisfy minimum sample threshold.")

        assert self.pipeline is not None
        features = self.extract_features(logs)
        preds = [1 if p == -1 else 0 for p in self.pipeline.predict(features)]

        tp = sum(1 for y_true, y_pred in zip(labels, preds) if y_true == 1 and y_pred == 1)
        fp = sum(1 for y_true, y_pred in zip(labels, preds) if y_true == 0 and y_pred == 1)
        tn = sum(1 for y_true, y_pred in zip(labels, preds) if y_true == 0 and y_pred == 0)
        fn = sum(1 for y_true, y_pred in zip(labels, preds) if y_true == 1 and y_pred == 0)

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (
            (2 * precision * recall) / (precision + recall)
            if (precision + recall) > 0
            else 0.0
        )
        accuracy = (tp + tn) / len(labels)

        return SyntheticEvaluationReport(
            sample_count=len(labels),
            benign_count=sum(1 for y in labels if y == 0),
            malicious_count=sum(1 for y in labels if y == 1),
            true_positives=tp,
            false_positives=fp,
            true_negatives=tn,
            false_negatives=fn,
            precision=round(precision, 4),
            recall=round(recall, 4),
            f1_score=round(f1, 4),
            accuracy=round(accuracy, 4),
            model_persisted=persist,
        )
