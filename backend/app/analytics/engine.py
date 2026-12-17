"""Data intelligence & analytics engine using Pandas, NumPy, and Plotly schemas."""

from datetime import datetime, timezone
from typing import Any

import numpy as np
import pandas as pd

from app.database.log_repository import SecurityLogRepository
from app.database.threat_repository import ThreatRepository
from app.schemas.analytics import (
    AnalyticsOverviewResponse,
    AuthFailureSummary,
    PlotlyChartPayload,
    SuspiciousIPSummary,
    TimeBucketInterval,
)
from app.schemas.log import LogSeverity, SecurityLogResponse
from app.schemas.threat import DetectionMethod, ThreatEventResponse, ThreatSeverity, ThreatStatus

_FAILURE_STATUSES: frozenset[str] = frozenset(
    {"fail", "failed", "failure", "denied", "rejected", "invalid", "401", "403"}
)


def _extract_http_code(log: SecurityLogResponse) -> str | None:
    candidates: list[Any] = [log.status]
    if log.metadata:
        for key in ("http_status", "status_code", "status", "response_code"):
            if key in log.metadata:
                candidates.append(log.metadata[key])
    for val in candidates:
        if val is None:
            continue
        text = str(val).strip()
        if text.isdigit() and len(text) == 3:
            return text
    return None


def _is_auth_event(row: dict[str, Any]) -> bool:
    text = f"{row['event_type']} {row['action']} {row['message']}".lower()
    return any(k in text for k in ("auth", "login", "logon", "ssh", "signin", "mfa"))


def _is_failure_status(row: dict[str, Any]) -> bool:
    st = str(row["status"]).strip().lower()
    et = str(row["event_type"]).lower()
    return st in _FAILURE_STATUSES or "fail" in et or "denied" in et


class AnalyticsEngine:
    """Computes security analytics strictly from actual stored logs and threats."""

    def __init__(
        self,
        log_repository: SecurityLogRepository | None = None,
        threat_repository: ThreatRepository | None = None,
    ) -> None:
        self._log_repository: SecurityLogRepository = (
            log_repository if log_repository is not None else SecurityLogRepository()
        )
        self._threat_repository: ThreatRepository = (
            threat_repository if threat_repository is not None else ThreatRepository()
        )

    def build_overview(
        self,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        interval: TimeBucketInterval = TimeBucketInterval.HOUR,
        limit: int = 5000,
    ) -> AnalyticsOverviewResponse:
        """Aggregate log & threat metrics and Plotly-compatible chart structures."""
        logs: list[SecurityLogResponse] = self._log_repository.fetch_recent_logs(
            limit=limit, start_time=start_time, end_time=end_time
        )
        threats: list[ThreatEventResponse] = self._threat_repository.fetch_recent_threats(
            limit=limit, start_time=start_time, end_time=end_time
        )

        freq = "h" if interval == TimeBucketInterval.HOUR else "D"

        # 1. Process security logs via Pandas
        log_sev_dist: dict[str, int] = {s.value: 0 for s in LogSeverity}
        category_dist: dict[str, int] = {}
        http_status_dist: dict[str, int] = {}
        event_trend_x: list[str] = []
        event_trend_y: list[int] = []
        auth_summary = AuthFailureSummary(
            total_auth_events=0,
            failed_auth_events=0,
            failure_rate_percent=0.0,
        )
        ip_log_stats: dict[str, tuple[int, int]] = {}

        if logs:
            log_rows = [
                {
                    "timestamp": pd.Timestamp(log.timestamp).tz_convert("UTC")
                    if pd.Timestamp(log.timestamp).tzinfo is not None
                    else pd.Timestamp(log.timestamp, tz="UTC"),
                    "severity": log.severity.value,
                    "event_type": log.event_type,
                    "source_ip": log.source_ip,
                    "username": log.username or "",
                    "action": log.action or "",
                    "status": log.status or "",
                    "message": log.message,
                    "http_code": _extract_http_code(log),
                }
                for log in logs
            ]
            df_logs = pd.DataFrame(log_rows)
            df_logs["is_auth"] = df_logs.apply(_is_auth_event, axis=1)
            df_logs["is_failure"] = df_logs.apply(_is_failure_status, axis=1)
            df_logs["is_high_crit"] = df_logs["severity"].isin(["high", "critical"])

            for sev, cnt in df_logs["severity"].value_counts().items():
                log_sev_dist[str(sev)] = int(cnt)

            category_dist = {
                str(k): int(v) for k, v in df_logs["event_type"].value_counts().head(12).items()
            }

            http_series = df_logs["http_code"].dropna()
            if not http_series.empty:
                http_status_dist = {
                    str(k): int(v) for k, v in http_series.value_counts().items()
                }

            df_logs["bucket"] = df_logs["timestamp"].dt.floor(freq)
            trend_series = df_logs.groupby("bucket").size().sort_index()
            event_trend_x = [idx.isoformat() for idx in trend_series.index]
            event_trend_y = [int(v) for v in trend_series.values]

            auth_df = df_logs[df_logs["is_auth"]]
            total_auth = int(len(auth_df))
            failed_auth_df = auth_df[auth_df["is_failure"]]
            failed_auth = int(len(failed_auth_df))
            fail_rate = round((failed_auth / total_auth) * 100.0, 2) if total_auth > 0 else 0.0

            top_users = [
                {"username": str(u), "count": int(c)}
                for u, c in failed_auth_df[failed_auth_df["username"] != ""]["username"]
                .value_counts()
                .head(5)
                .items()
            ]
            top_auth_ips = [
                {"source_ip": str(ip), "count": int(c)}
                for ip, c in failed_auth_df["source_ip"].value_counts().head(5).items()
            ]
            auth_summary = AuthFailureSummary(
                total_auth_events=total_auth,
                failed_auth_events=failed_auth,
                failure_rate_percent=fail_rate,
                top_targeted_usernames=top_users,
                top_source_ips=top_auth_ips,
            )

            ip_grouped = df_logs.groupby("source_ip").agg(
                event_count=("source_ip", "size"),
                high_or_critical_count=("is_high_crit", "sum"),
            )
            for ip, row in ip_grouped.iterrows():
                ip_log_stats[str(ip)] = (
                    int(row["event_count"]),
                    int(row["high_or_critical_count"]),
                )

        # 2. Process threat events via Pandas & NumPy
        threat_sev_dist: dict[str, int] = {s.value: 0 for s in ThreatSeverity}
        method_dist: dict[str, int] = {m.value: 0 for m in DetectionMethod}
        threat_trend_x: list[str] = []
        threat_trend_y: list[int] = []
        anomaly_trend_x: list[str] = []
        anomaly_trend_y: list[int] = []
        avg_risk = 0.0
        open_threats = 0
        ip_threat_stats: dict[str, tuple[int, int]] = {}

        if threats:
            threat_rows = [
                {
                    "detected_at": pd.Timestamp(t.detected_at).tz_convert("UTC")
                    if pd.Timestamp(t.detected_at).tzinfo is not None
                    else pd.Timestamp(t.detected_at, tz="UTC"),
                    "severity": t.severity.value,
                    "status": t.status.value,
                    "detection_method": t.detection_method.value,
                    "risk_score": int(t.risk_score),
                    "source_ip": t.source_ip or "",
                }
                for t in threats
            ]
            df_threats = pd.DataFrame(threat_rows)
            avg_risk = float(np.round(np.mean(df_threats["risk_score"].to_numpy()), 2))
            open_threats = int(
                df_threats["status"]
                .isin([ThreatStatus.OPEN.value, ThreatStatus.INVESTIGATING.value])
                .sum()
            )

            for sev, cnt in df_threats["severity"].value_counts().items():
                threat_sev_dist[str(sev)] = int(cnt)
            for m, cnt in df_threats["detection_method"].value_counts().items():
                method_dist[str(m)] = int(cnt)

            df_threats["bucket"] = df_threats["detected_at"].dt.floor(freq)
            t_trend = df_threats.groupby("bucket").size().sort_index()
            threat_trend_x = [idx.isoformat() for idx in t_trend.index]
            threat_trend_y = [int(v) for v in t_trend.values]

            anom_df = df_threats[
                df_threats["detection_method"].isin(
                    [DetectionMethod.ISOLATION_FOREST.value, DetectionMethod.CORRELATED.value]
                )
            ]
            if not anom_df.empty:
                a_trend = anom_df.groupby("bucket").size().sort_index()
                anomaly_trend_x = [idx.isoformat() for idx in a_trend.index]
                anomaly_trend_y = [int(v) for v in a_trend.values]

            non_empty_ip_threats = df_threats[df_threats["source_ip"] != ""]
            if not non_empty_ip_threats.empty:
                t_ip_grouped = non_empty_ip_threats.groupby("source_ip").agg(
                    threat_count=("source_ip", "size"),
                    max_risk_score=("risk_score", "max"),
                )
                for ip, row in t_ip_grouped.iterrows():
                    ip_threat_stats[str(ip)] = (
                        int(row["threat_count"]),
                        int(row["max_risk_score"]),
                    )

        # 3. Combine top suspicious IPs across logs & threats
        all_ips = set(ip_log_stats.keys()) | set(ip_threat_stats.keys())
        suspicious_ips: list[SuspiciousIPSummary] = []
        for ip in all_ips:
            ev_cnt, hi_cnt = ip_log_stats.get(ip, (0, 0))
            th_cnt, max_risk = ip_threat_stats.get(ip, (0, 0))
            if th_cnt > 0 or hi_cnt > 0:
                suspicious_ips.append(
                    SuspiciousIPSummary(
                        source_ip=ip,
                        event_count=ev_cnt,
                        high_or_critical_count=hi_cnt,
                        threat_count=th_cnt,
                        max_risk_score=max_risk,
                    )
                )
        suspicious_ips.sort(
            key=lambda item: (item.threat_count, item.max_risk_score, item.high_or_critical_count, item.event_count),
            reverse=True,
        )
        top_suspicious_ips = suspicious_ips[:10]

        # 4. Build Plotly-compatible chart definitions
        charts: dict[str, PlotlyChartPayload] = {
            "event_trends": PlotlyChartPayload(
                data=[
                    {
                        "type": "scatter",
                        "mode": "lines+markers",
                        "name": "Security Events",
                        "x": event_trend_x,
                        "y": event_trend_y,
                        "line": {"color": "#2563eb", "width": 2},
                    }
                ],
                layout={"title": "Security Events Over Time", "xaxis": {"title": "Time (UTC)"}, "yaxis": {"title": "Events"}},
            ),
            "threat_trends": PlotlyChartPayload(
                data=[
                    {
                        "type": "scatter",
                        "mode": "lines+markers",
                        "name": "Detected Threats",
                        "x": threat_trend_x,
                        "y": threat_trend_y,
                        "line": {"color": "#dc2626", "width": 2},
                    }
                ],
                layout={"title": "Threat Detections Over Time", "xaxis": {"title": "Time (UTC)"}, "yaxis": {"title": "Threats"}},
            ),
            "anomaly_trends": PlotlyChartPayload(
                data=[
                    {
                        "type": "bar",
                        "name": "ML & Correlated Anomalies",
                        "x": anomaly_trend_x,
                        "y": anomaly_trend_y,
                        "marker": {"color": "#7c3aed"},
                    }
                ],
                layout={"title": "Anomaly Detection Trends", "xaxis": {"title": "Time (UTC)"}, "yaxis": {"title": "Anomalies"}},
            ),
            "severity_distribution": PlotlyChartPayload(
                data=[
                    {
                        "type": "bar",
                        "name": "Threats by Severity",
                        "x": ["low", "medium", "high", "critical"],
                        "y": [threat_sev_dist.get(s, 0) for s in ("low", "medium", "high", "critical")],
                        "marker": {"color": ["#0ea5e9", "#f59e0b", "#ea580c", "#dc2626"]},
                    }
                ],
                layout={"title": "Threat Severity Distribution", "xaxis": {"title": "Severity"}, "yaxis": {"title": "Count"}},
            ),
            "event_categories": PlotlyChartPayload(
                data=[
                    {
                        "type": "bar",
                        "name": "Event Categories",
                        "x": list(category_dist.keys()),
                        "y": list(category_dist.values()),
                        "marker": {"color": "#0284c7"},
                    }
                ],
                layout={"title": "Event Category Distribution", "xaxis": {"title": "Event Type"}, "yaxis": {"title": "Count"}},
            ),
            "http_status_distribution": PlotlyChartPayload(
                data=[
                    {
                        "type": "bar",
                        "name": "HTTP Status Codes",
                        "x": list(http_status_dist.keys()),
                        "y": list(http_status_dist.values()),
                        "marker": {"color": "#0f766e"},
                    }
                ],
                layout={"title": "HTTP Status Distribution", "xaxis": {"title": "Status Code"}, "yaxis": {"title": "Count"}},
            ),
            "detection_methods": PlotlyChartPayload(
                data=[
                    {
                        "type": "pie",
                        "labels": list(method_dist.keys()),
                        "values": list(method_dist.values()),
                    }
                ],
                layout={"title": "Detection Method Breakdown"},
            ),
            "top_suspicious_ips": PlotlyChartPayload(
                data=[
                    {
                        "type": "bar",
                        "name": "Threats",
                        "x": [item.source_ip for item in top_suspicious_ips],
                        "y": [item.threat_count for item in top_suspicious_ips],
                        "marker": {"color": "#dc2626"},
                    }
                ],
                layout={"title": "Top Suspicious Source IPs", "xaxis": {"title": "Source IP"}, "yaxis": {"title": "Threats"}},
            ),
        }

        return AnalyticsOverviewResponse(
            generated_at=datetime.now(timezone.utc),
            interval=interval,
            start_time=start_time,
            end_time=end_time,
            total_security_events=len(logs),
            total_detected_threats=len(threats),
            open_threats=open_threats,
            average_threat_risk_score=avg_risk,
            severity_distribution=log_sev_dist,
            threat_severity_distribution=threat_sev_dist,
            event_category_distribution=category_dist,
            http_status_distribution=http_status_dist,
            detection_method_distribution=method_dist,
            auth_failure_analysis=auth_summary,
            top_suspicious_ips=top_suspicious_ips,
            charts=charts,
        )
