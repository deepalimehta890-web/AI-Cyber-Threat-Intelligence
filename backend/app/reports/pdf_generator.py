"""Downloadable PDF incident report generator built with ReportLab."""

from datetime import datetime, timezone
import io
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.schemas.incident import IncidentResponse
from app.schemas.log import SecurityLogResponse
from app.schemas.threat import ThreatEventResponse


def _fmt_dt(dt: datetime | None) -> str:
    if dt is None:
        return "N/A"
    utc_dt = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return utc_dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def _safe_p(text: Any, style: ParagraphStyle) -> Paragraph:
    raw = str(text) if text is not None and str(text).strip() else "N/A"
    return Paragraph(escape(raw).replace("\n", "<br/>"), style)


def generate_incident_pdf_report(
    incident: IncidentResponse,
    *,
    threats: list[ThreatEventResponse] | None = None,
    logs: list[SecurityLogResponse] | None = None,
    investigations: list[dict[str, Any]] | None = None,
) -> bytes:
    """Render a structured executive & technical PDF report for an incident."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=LETTER,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=f"Incident Report - {incident.title}",
        author="AI Cyber Threat & Data Intelligence Platform",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    section_style = ParagraphStyle(
        "SectionHeader",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#1d4ed8"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "ReportBody",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13,
        textColor=colors.HexColor("#1e293b"),
    )
    small_style = ParagraphStyle(
        "SmallCell",
        parent=styles["Normal"],
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#1e293b"),
    )

    story: list[Any] = []

    # Header
    story.append(
        _safe_p("AI Cyber Threat & Data Intelligence Platform — Incident Report", title_style)
    )
    story.append(
        _safe_p(
            f"Generated: {_fmt_dt(datetime.now(timezone.utc))} | Incident ID: {incident.id}",
            body_style,
        )
    )
    story.append(Spacer(1, 10))

    # 1. Incident Summary
    story.append(_safe_p("1. Incident Summary", section_style))
    summary_table = Table(
        [
            ["Title", _safe_p(incident.title, small_style)],
            ["Status", incident.status.value.upper()],
            ["Severity / Priority", f"{incident.severity.value.upper()} / {incident.priority.value.upper()}"],
            ["Owner", incident.owner_email or "Unassigned"],
            ["Created By", incident.created_by],
            ["Created / Updated", f"{_fmt_dt(incident.created_at)} / {_fmt_dt(incident.updated_at)}"],
            ["Closed At", _fmt_dt(incident.closed_at)],
            ["Description", _safe_p(incident.description, small_style)],
            ["Resolution Summary", _safe_p(incident.resolution_summary or "Pending resolution", small_style)],
        ],
        colWidths=[1.7 * inch, 5.4 * inch],
    )
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0f172a")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(summary_table)

    # 2. Threat Details, Risk Score & Detection Reasons
    story.append(_safe_p("2. Associated Threat Details & Detection Reasons", section_style))
    threat_list = threats or []
    if not threat_list:
        story.append(_safe_p("No linked threat events recorded for this incident.", body_style))
    else:
        for t in threat_list:
            story.append(
                _safe_p(
                    f"• {t.title} ({t.threat_type}) — Severity: {t.severity.value.upper()}, "
                    f"Risk Score: {t.risk_score}/100, Method: {t.detection_method.value}, "
                    f"Source IP: {t.source_ip or 'N/A'}",
                    body_style,
                )
            )
            if t.reasons:
                for reason in t.reasons:
                    story.append(_safe_p(f"   - Reason: {reason}", body_style))

    # 3. Supporting Log Evidence
    story.append(_safe_p("3. Supporting Log Evidence", section_style))
    log_list = logs or []
    if not log_list:
        story.append(_safe_p("No supporting security log records attached.", body_style))
    else:
        log_rows: list[list[Any]] = [
            ["Timestamp (UTC)", "Source", "Event Type", "Severity", "Source IP", "Message"]
        ]
        for log in log_list[:25]:
            log_rows.append(
                [
                    _fmt_dt(log.timestamp),
                    _safe_p(log.source, small_style),
                    _safe_p(log.event_type, small_style),
                    log.severity.value.upper(),
                    log.source_ip,
                    _safe_p(log.message[:140], small_style),
                ]
            )
        log_table = Table(
            log_rows,
            colWidths=[1.3 * inch, 0.9 * inch, 1.0 * inch, 0.7 * inch, 1.0 * inch, 2.2 * inch],
        )
        log_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(log_table)

    # 4. Investigation Findings & AI Recommendations
    story.append(_safe_p("4. Investigation Findings & AI Recommendations", section_style))
    inv_list = investigations or []
    if not inv_list:
        story.append(_safe_p("No AI investigation reports linked yet.", body_style))
    else:
        for inv in inv_list:
            story.append(
                _safe_p(
                    f"Investigation {inv.get('investigation_id', 'N/A')} ({_fmt_dt(inv.get('created_at'))}):",
                    body_style,
                )
            )
            story.append(_safe_p(f"Summary: {inv.get('summary', 'N/A')}", body_style))
            for finding in inv.get("findings", []):
                story.append(_safe_p(f"   - Finding: {finding}", body_style))
            for rec in inv.get("recommended_actions", []):
                action_text = rec.get("action") if isinstance(rec, dict) else str(rec)
                story.append(
                    _safe_p(
                        f"   - Recommended Action [Human Approval Required]: {action_text}",
                        body_style,
                    )
                )

    # 5. Incident Timeline & Analyst Notes
    story.append(_safe_p("5. Incident Timeline & Analyst Notes", section_style))
    if incident.notes:
        for note in incident.notes:
            story.append(
                _safe_p(
                    f"Note ({_fmt_dt(note.created_at)} by {note.author}): {note.content}",
                    body_style,
                )
            )
    else:
        story.append(_safe_p("No analyst notes recorded.", body_style))

    if incident.timeline:
        story.append(Spacer(1, 4))
        for entry in incident.timeline:
            story.append(
                _safe_p(
                    f"[{_fmt_dt(entry.timestamp)}] ({entry.actor}) {entry.summary}",
                    body_style,
                )
            )

    doc.build(story)
    return buffer.getvalue()
