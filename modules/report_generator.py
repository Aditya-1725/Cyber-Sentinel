"""
PDF Report Generator
--------------------
Produces a professional multi-section PDF using ReportLab.
Sections: cover page, dashboard summary, port scans, packet captures,
log findings, integrity events, threats, alerts, scan history.
"""

import os
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

# ── Colour palette ───────────────────────────────────────────────────────────
DARK_BG   = colors.HexColor("#161b22")
GREEN     = colors.HexColor("#00ff88")
GREY_TEXT = colors.HexColor("#8b949e")
LIGHT_ROW = colors.HexColor("#f6f8fa")
MID_ROW   = colors.HexColor("#eaeef2")
RED       = colors.HexColor("#f85149")
AMBER     = colors.HexColor("#d29922")


def generate_security_report(report_folder, report_context):
    """
    Build a comprehensive PDF and save it to report_folder.
    Returns (filename, absolute_path).
    """
    os.makedirs(report_folder, exist_ok=True)
    ts       = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"cyber_sentinel_report_{ts}.pdf"
    output_path = os.path.join(report_folder, filename)

    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        rightMargin=0.6 * inch,
        leftMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title="Cyber Sentinel Security Report",
        author="Cyber Sentinel",
    )

    styles = _build_styles()
    story  = []

    # ── Cover ─────────────────────────────────────────────────────────────
    story.append(Spacer(1, 1.2 * inch))
    story.append(Paragraph("CYBER SENTINEL", styles["Cover"]))
    story.append(Paragraph("Security Intelligence Report", styles["CoverSub"]))
    story.append(Spacer(1, 0.25 * inch))
    story.append(HRFlowable(width="100%", thickness=1.5, color=GREEN))
    story.append(Spacer(1, 0.2 * inch))
    generated = datetime.utcnow().strftime("%B %d, %Y  %H:%M UTC")
    story.append(Paragraph(f"Generated: {generated}", styles["CoverMeta"]))
    story.append(PageBreak())

    # ── Dashboard Summary ────────────────────────────────────────────────
    stats = report_context.get("stats", {})
    _section(story, "1. Dashboard Summary", styles)
    summary_data = [
        ["Metric", "Value"],
        ["System Status",    stats.get("system_status",   "—")],
        ["Threat Level",     stats.get("threat_level",    "—")],
        ["Open Ports Found", stats.get("open_ports",      "—")],
        ["Captured Packets", stats.get("captured_packets","—")],
        ["Open Alerts",      stats.get("alerts",          "—")],
        ["Monitored Files",  stats.get("monitored_files", "—")],
    ]
    story.append(_two_col_table(summary_data))
    story.append(Spacer(1, 0.3 * inch))

    # ── Port Scans ───────────────────────────────────────────────────────
    _section(story, "2. Port Scan Results", styles)
    port_rows = [
        [r["target_ip"],
         f"{r['start_port']}–{r['end_port']}",
         str(r["total_ports"]),
         str(r["open_port_count"]),
         f"{r['duration_seconds']:.3f}s",
         _fmt_ts(r["created_at"])]
        for r in report_context.get("port_scans", [])
    ]
    _data_table(story, ["Target IP", "Port Range", "Total", "Open", "Duration", "Scanned At"],
                port_rows, styles)

    # ── Packet Capture Summary ───────────────────────────────────────────
    _section(story, "3. Packet Capture Summary", styles)
    pkt_rows = [
        [r["source_ip"], r["destination_ip"], r["protocol"],
         str(r["packet_length"]), _fmt_ts(r["captured_at"])]
        for r in report_context.get("packets", [])
    ]
    _data_table(story, ["Source IP", "Destination IP", "Protocol", "Length", "Captured At"],
                pkt_rows, styles)

    # ── Log Analyzer Summary ─────────────────────────────────────────────
    _section(story, "4. Log Analyzer Summary", styles)
    log_rows = [
        [r["original_filename"], str(r["total_lines"]),
         str(r["findings_count"]), _fmt_ts(r["uploaded_at"])]
        for r in report_context.get("log_files", [])
    ]
    _data_table(story, ["Filename", "Lines", "Findings", "Uploaded At"],
                log_rows, styles)

    # ── File Integrity Summary ───────────────────────────────────────────
    _section(story, "5. File Integrity Events", styles)
    int_rows = [
        [r["event_type"], _clip(r["file_path"], 50), _fmt_ts(r["detected_at"])]
        for r in report_context.get("integrity_events", [])
    ]
    _data_table(story, ["Event Type", "File Path", "Detected At"],
                int_rows, styles)

    # ── Threat Summary ───────────────────────────────────────────────────
    _section(story, "6. Threat Summary", styles)
    thr_rows = [
        [r["rule_name"], r["severity"], r["source_module"],
         _clip(r["description"], 50), _clip(r["evidence"], 60)]
        for r in report_context.get("threats", [])
    ]
    _data_table(story, ["Rule", "Severity", "Module", "Description", "Evidence"],
                thr_rows, styles, severity_col=1)

    # ── Alert Summary ────────────────────────────────────────────────────
    _section(story, "7. Alert Summary", styles)
    alr_rows = [
        [r["threat_level"], r["module"],
         _clip(r["message"], 60),
         "Resolved" if r["is_resolved"] else "Open",
         _fmt_ts(r["timestamp"])]
        for r in report_context.get("alerts", [])
    ]
    _data_table(story, ["Level", "Module", "Message", "Status", "Timestamp"],
                alr_rows, styles, severity_col=0)

    # ── Scan History ─────────────────────────────────────────────────────
    _section(story, "8. Scan History", styles)
    hist_rows = [
        [str(r["id"]), r["module"], _clip(r["result"], 70), _fmt_ts(r["timestamp"])]
        for r in report_context.get("history", [])
    ]
    _data_table(story, ["#", "Module", "Result", "Timestamp"],
                hist_rows, styles)

    doc.build(story)
    return filename, output_path


# ── Helpers ──────────────────────────────────────────────────────────────────

def _build_styles():
    base = getSampleStyleSheet()
    styles = {}
    styles["Cover"] = ParagraphStyle(
        "Cover",
        parent=base["Title"],
        fontSize=28,
        textColor=GREEN,
        spaceAfter=10,
        leading=34,
    )
    styles["CoverSub"] = ParagraphStyle(
        "CoverSub",
        parent=base["Normal"],
        fontSize=15,
        textColor=colors.white,
        spaceAfter=8,
    )
    styles["CoverMeta"] = ParagraphStyle(
        "CoverMeta",
        parent=base["Normal"],
        fontSize=11,
        textColor=GREY_TEXT,
    )
    styles["SectionHead"] = ParagraphStyle(
        "SectionHead",
        parent=base["Heading2"],
        fontSize=13,
        textColor=GREEN,
        spaceBefore=14,
        spaceAfter=6,
        leading=16,
    )
    styles["Empty"] = ParagraphStyle(
        "Empty",
        parent=base["Normal"],
        fontSize=10,
        textColor=GREY_TEXT,
        spaceAfter=10,
    )
    return styles


def _section(story, title, styles):
    story.append(Paragraph(title, styles["SectionHead"]))
    story.append(HRFlowable(width="100%", thickness=0.5, color=GREY_TEXT))
    story.append(Spacer(1, 0.12 * inch))


def _two_col_table(data):
    t = Table(data, colWidths=[2.6 * inch, 4.2 * inch], repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND",  (0, 0), (-1, 0), DARK_BG),
        ("TEXTCOLOR",   (0, 0), (-1, 0), colors.white),
        ("FONTNAME",    (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",    (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_ROW]),
        ("GRID",        (0, 0), (-1, -1), 0.35, GREY_TEXT),
        ("VALIGN",      (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING",  (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
    ]))
    return t


def _data_table(story, headers, rows, styles, severity_col=None):
    if not rows:
        story.append(Paragraph("No records available for this period.", styles["Empty"]))
        story.append(Spacer(1, 0.1 * inch))
        return

    data = [headers] + rows
    t = Table(data, repeatRows=1, hAlign="LEFT")

    ts_cmds = [
        ("BACKGROUND",  (0, 0), (-1, 0), DARK_BG),
        ("TEXTCOLOR",   (0, 0), (-1, 0), colors.white),
        ("FONTNAME",    (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",    (0, 0), (-1, -1), 8),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_ROW]),
        ("GRID",        (0, 0), (-1, -1), 0.35, GREY_TEXT),
        ("VALIGN",      (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING",  (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("WORDWRAP",    (0, 0), (-1, -1), True),
    ]

    # Colour-code severity column
    if severity_col is not None:
        for i, row in enumerate(rows, start=1):
            if severity_col < len(row):
                val = str(row[severity_col]).lower()
                if val == "high":
                    ts_cmds.append(("TEXTCOLOR", (severity_col, i), (severity_col, i), RED))
                    ts_cmds.append(("FONTNAME", (severity_col, i), (severity_col, i), "Helvetica-Bold"))
                elif val == "medium":
                    ts_cmds.append(("TEXTCOLOR", (severity_col, i), (severity_col, i), AMBER))
                    ts_cmds.append(("FONTNAME", (severity_col, i), (severity_col, i), "Helvetica-Bold"))

    t.setStyle(TableStyle(ts_cmds))
    story.append(t)
    story.append(Spacer(1, 0.2 * inch))


def _clip(value, limit=80):
    value = str(value)
    return value if len(value) <= limit else f"{value[:limit - 3]}…"


def _fmt_ts(value):
    if value is None:
        return "—"
    return str(value)[:19]  # trim microseconds if present
