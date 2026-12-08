"""PDF report generation (FR-12) with ReportLab.

Evidence stored in findings is already secret-masked (FR-06), so reports can
never contain a full secret.
"""
from __future__ import annotations

import io
from collections import Counter

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

RECOMMENDATIONS = [
    "Fix Critical and High findings before deploying — they are the issues attackers look for first.",
    "Never commit secrets to a repository; rotate any secret that was ever committed.",
    "Keep dependencies updated and re-scan after every upgrade.",
    "Re-run VibeGuard after fixes and use the scan comparison to confirm findings are resolved.",
    "A score of 100 means no issues were found by these checks — it is not proof the application is fully secure.",
]


def build_pdf(project: dict, scan: dict, findings: list[dict]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, topMargin=1.8 * cm, bottomMargin=1.8 * cm,
                            leftMargin=1.8 * cm, rightMargin=1.8 * cm,
                            title=f"VibeGuard Report — {project.get('project_name', '')}")
    styles = getSampleStyleSheet()
    small = ParagraphStyle("small", parent=styles["BodyText"], fontSize=8.5, leading=11)
    body = ParagraphStyle("body", parent=styles["BodyText"], fontSize=9.5, leading=13)
    story = [Paragraph("VibeGuard Security Assessment Report", styles["Title"]),
             Paragraph("Build with AI. Review with VibeGuard. Deploy with greater confidence.", body),
             Spacer(1, 10)]

    def esc(v) -> str:
        return (str(v if v is not None else "—").replace("&", "&amp;")
                .replace("<", "&lt;").replace(">", "&gt;"))

    info_rows = [
        ["Project", esc(project.get("project_name"))],
        ["Project type", esc(project.get("project_type"))],
        ["Repository", esc(project.get("repository_url"))],
        ["Website", esc(project.get("website_url"))],
        ["Scan ID", esc(scan.get("id"))],
        ["Scan type", esc(scan.get("scan_type"))],
        ["Status", esc(scan.get("scan_status"))],
        ["Started", esc(scan.get("started_at"))],
        ["Completed", esc(scan.get("completed_at"))],
        ["Security score", f"{scan.get('security_score')} / 100" if scan.get("security_score") is not None else "—"],
        ["Total findings", esc(scan.get("total_findings", len(findings)))],
    ]
    table = Table(info_rows, colWidths=[3.6 * cm, 12.5 * cm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eef2ff")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c7d2fe")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story += [table, Spacer(1, 12),
              Paragraph("Coverage and limitations", styles["Heading2"]),
              Paragraph(esc(scan.get("coverage_summary") or "—"), body),
              Paragraph("VibeGuard performs safe, non-destructive checks and pattern-based static "
                        "analysis. It does not exploit vulnerabilities and cannot prove an "
                        "application is completely secure.", body),
              Spacer(1, 6),
              Paragraph("Severity summary", styles["Heading2"])]

    counts = Counter(str(f.get("severity", "info")).lower() for f in findings)
    sev_rows = [["Severity", "Count"]] + [[s.capitalize(), str(counts.get(s, 0))]
                                          for s in ("critical", "high", "medium", "low", "info")]
    sev = Table(sev_rows, colWidths=[5 * cm, 3 * cm])
    sev.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#312e81")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c7d2fe")),
    ]))
    story += [sev, Spacer(1, 10), Paragraph("Findings", styles["Heading2"])]

    if not findings:
        story.append(Paragraph("No findings were detected by this scan.", body))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for f in sorted(findings, key=lambda x: order.get(str(x.get("severity", "info")).lower(), 5)):
        loc = esc(f.get("affected_file") or "—")
        if f.get("affected_line"):
            loc += f" (line {f['affected_line']})"
        story.append(Paragraph(
            f"[{esc(str(f.get('severity', '')).upper())}] {esc(f.get('vulnerability_title'))}", styles["Heading3"]))
        rows = [
            ["Type / scanner", f"{esc(f.get('vulnerability_type'))} / {esc(f.get('scanner_name'))}"],
            ["Location", loc],
            ["Identifier", esc(f.get("vulnerability_identifier"))],
            ["Evidence (masked)", esc(f.get("evidence"))],
            ["What this means", esc(f.get("simple_explanation") or f.get("description"))],
            ["Technical detail", esc(f.get("technical_explanation"))],
            ["Potential impact", esc(f.get("potential_impact"))],
            ["How to fix", esc(f.get("remediation"))],
            ["Secure example", esc(f.get("secure_example"))],
        ]
        t = Table([[Paragraph(a, small), Paragraph(b, small)] for a, b in rows],
                  colWidths=[3.4 * cm, 12.7 * cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f8fafc")),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#e2e8f0")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story += [t, Spacer(1, 8)]

    story += [Paragraph("Overall recommendations", styles["Heading2"])]
    for rec in RECOMMENDATIONS:
        story.append(Paragraph(f"• {rec}", body))
    doc.build(story)
    return buf.getvalue()
