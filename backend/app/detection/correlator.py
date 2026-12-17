"""Cross-log event correlation for rule-based and ML threat detections."""

from collections import defaultdict
from datetime import datetime, timezone

from app.detection.rules import build_threat_fingerprint, score_to_severity
from app.schemas.threat import (
    DetectionMethod,
    FeatureContribution,
    ThreatEventCreate,
)


def _window_key(ts: datetime, window_minutes: int) -> datetime:
    """Align a timestamp to the correlation window bucket."""
    utc_ts = ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    epoch = int(utc_ts.timestamp())
    bucket = window_minutes * 60
    return datetime.fromtimestamp(epoch - (epoch % bucket), tz=timezone.utc)


def correlate_threat_events(
    detections: list[ThreatEventCreate],
    *,
    window_minutes: int = 15,
) -> tuple[list[ThreatEventCreate], int]:
    """Correlate multi-signal detections sharing source IP + window into enriched threats."""
    if not detections:
        return [], 0

    grouped: dict[tuple[str, datetime], list[ThreatEventCreate]] = defaultdict(list)
    passthrough: list[ThreatEventCreate] = []

    for det in detections:
        if det.source_ip:
            grouped[(det.source_ip, _window_key(det.window_start, window_minutes))].append(
                det
            )
        else:
            passthrough.append(det)

    correlated_results: list[ThreatEventCreate] = list(passthrough)
    correlated_count: int = 0

    for (source_ip, w_start), group in grouped.items():
        distinct_types = {item.threat_type for item in group}
        distinct_methods = {item.detection_method for item in group}

        # Preserve single-signal detections directly; merge when multiple threat signals co-occur.
        if len(group) == 1 or (len(distinct_types) == 1 and len(distinct_methods) == 1):
            # Deduplicate within the same group by fingerprint
            by_fp: dict[str, ThreatEventCreate] = {}
            for item in group:
                if item.fingerprint not in by_fp:
                    by_fp[item.fingerprint] = item
                else:
                    existing = by_fp[item.fingerprint]
                    merged_logs = list(dict.fromkeys([*existing.related_log_ids, *item.related_log_ids]))
                    by_fp[item.fingerprint] = existing.model_copy(
                        update={"related_log_ids": merged_logs}
                    )
            correlated_results.extend(by_fp.values())
            continue

        correlated_count += 1
        correlated_results.extend(group)

        # Also emit a synthesized multi-signal correlated threat event linking all signals.
        max_risk = max(item.risk_score for item in group)
        boosted_risk = min(100, max_risk + min(15, 5 * (len(distinct_types) - 1) + (5 if len(distinct_methods) > 1 else 0)))
        combined_logs = list(
            dict.fromkeys(log_id for item in group for log_id in item.related_log_ids)
        )
        combined_reasons = list(
            dict.fromkeys(reason for item in group for reason in item.reasons)
        )
        combined_explainability: list[FeatureContribution] = []
        seen_features: set[str] = set()
        for item in group:
            for contrib in item.explainability:
                if contrib.feature not in seen_features:
                    seen_features.add(contrib.feature)
                    combined_explainability.append(contrib)

        w_end = max(item.window_end for item in group)
        usernames = sorted({item.username for item in group if item.username})
        anomaly_scores = [item.anomaly_score for item in group if item.anomaly_score is not None]

        correlated_results.append(
            ThreatEventCreate(
                fingerprint=build_threat_fingerprint(
                    "correlated_multi_signal", source_ip, w_start
                ),
                title="Correlated Multi-Signal Threat Activity",
                threat_type="correlated_attack_pattern",
                detection_method=DetectionMethod.CORRELATED,
                severity=score_to_severity(boosted_risk),
                risk_score=boosted_risk,
                confidence=round(min(0.99, max(item.confidence for item in group) + 0.05), 2),
                source_ip=source_ip,
                username=usernames[0] if len(usernames) == 1 else None,
                description=(
                    f"Correlated {len(distinct_types)} distinct threat signals from IP {source_ip} "
                    f"across {len(combined_logs)} security log(s)."
                ),
                reasons=combined_reasons[:10],
                related_log_ids=combined_logs,
                window_start=w_start,
                window_end=w_end,
                anomaly_score=min(anomaly_scores) if anomaly_scores else None,
                explainability=combined_explainability,
                metadata={
                    "correlated_threat_types": sorted(distinct_types),
                    "correlated_methods": sorted(m.value for m in distinct_methods),
                    "signal_count": len(group),
                },
            )
        )

    return correlated_results, correlated_count
