"""Render a compact assessment from the same data written to JSON."""
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from cloudsentinel.models import SEVERITIES

INK = "#152E49"
TEAL = "#006B69"
COLORS = ("#962041", "#AB400C", "#835600", TEAL, INK)


def write_pdf(data: dict, path: Path) -> None:
    stream = BytesIO()
    doc = SimpleDocTemplate(stream, pagesize=letter, leftMargin=44, rightMargin=44,
                            topMargin=60, bottomMargin=54, title="CloudSentinel assessment")
    story = []

    def line(value, size=10, color=INK, bold=False, keep=False):
        style = ParagraphStyle("line", fontName="Helvetica-Bold" if bold else "Helvetica",
                               fontSize=size, leading=size * 1.35, textColor=color,
                               spaceAfter=5, keepWithNext=keep)
        story.append(Paragraph(escape(str(value)), style))

    def frame(canvas, document):
        canvas.saveState()
        canvas.setFillColor(INK)
        canvas.setFont("Helvetica-Bold", 10)
        canvas.drawString(50, 755, "CLOUDSENTINEL    /    AWS SECURITY")
        canvas.drawRightString(562, 755, f"v{data['tool']['version']}")
        canvas.setFont("Helvetica", 9)
        canvas.drawString(50, 30, "Private assessment   /   See JSON for evidence and full scope")
        canvas.drawRightString(562, 30, f"Page {document.page}")
        canvas.restoreState()

    line("Security assessment", 23, bold=True)
    line(f"Account {data['account_id']}    /    Started {data['started_at']}", 10, TEAL)
    score = data["score"]
    coverage = data["coverage"]
    line(f"Score {score if score is not None else 'unavailable'}    /    "
         f"{coverage['checks_passed']} passed    /    {coverage['findings']} findings    /    "
         f"{coverage['errors']} errors", 13, bold=True)
    table = Table([SEVERITIES, [data["severity_counts"][s] for s in SEVERITIES]],
                  colWidths=[102] * 5, rowHeights=[22, 29])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), INK), ("TEXTCOLOR", (0, 0), (-1, 0), "#FFFFFF"),
        ("BACKGROUND", (0, 1), (-1, 1), "#ECF3F6"), ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 1), (-1, 1), 14),
    ]))
    story.extend([table, Spacer(1, 10)])
    line(data["score_note"], 9)
    if data["errors"]:
        line("Incomplete scan", 14, COLORS[0], True, True)
        for error in data["errors"]:
            line(f"{error['service']} / {error['operation']}   {error['message']}")
    if "comparison" in data:
        line("Baseline    " + "    /    ".join(
            f"{data['comparison'][key + '_count']} {key}"
            for key in ("new", "retained", "resolved", "unverified")), bold=True)
    if "exception_summary" in data:
        line("Exceptions    " + "    /    ".join(
            f"{count} {key}" for key, count in data["exception_summary"].items()))
    for index, severity in enumerate(SEVERITIES):
        for item in data["findings"]:
            if item["severity"] != severity:
                continue
            story.append(Spacer(1, 9))
            line(f"{severity}    /    {item['check_id']}", 9, COLORS[index], True, True)
            line(item["title"], 13, INK, True, True)
            line(f"{item['region'] or 'Global'}    /    {item['resource']}", 9, TEAL)
            line(item["description"])
            line("Next step   " + item["remediation"])
            if item.get("control_mappings"):
                line("AWS controls    " + ", ".join(
                    f"{m['control_id']} ({m['coverage']})" for m in item["control_mappings"]), 9)
            if item.get("exception"):
                line("Accepted risk through " + item["exception"]["expires_on"], 10, TEAL, True)
    doc.build(story, onFirstPage=frame, onLaterPages=frame)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(stream.getvalue())
