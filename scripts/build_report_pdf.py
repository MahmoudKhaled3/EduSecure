#!/usr/bin/env python3
"""Build docs/report/report.pdf from docs/report/report.md (Phase 8 report).

Reproducible command (documented in docs/report/README.md):
    .venv/Scripts/python.exe scripts/build_report_pdf.py

Requires the `reportlab` package in the venv (docs tooling only; it is NOT a
runtime dependency of the application). pandoc was not available on the build
machine, so this small renderer handles exactly the markdown constructs used
by report.md: #/##/### headings, paragraphs, "- " bullets, pipe tables,
fenced code blocks, **bold** and `inline code`.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Preformatted,
    Spacer,
    Table,
    TableStyle,
)

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "docs" / "report" / "report.md"
OUTPUT = ROOT / "docs" / "report" / "report.pdf"

DARK = colors.HexColor("#141b2e")
ACCENT = colors.HexColor("#1b3a6b")
RULE = colors.HexColor("#c9cdd6")


def register_fonts() -> None:
    """Embed Windows fonts so arrows/box drawing survive PDF rendering."""
    fonts = Path("C:/Windows/Fonts")
    for name, filename in (("Report", "segoeui.ttf"), ("ReportBold", "segoeuib.ttf"),
                           ("ReportItalic", "segoeuii.ttf"), ("ReportCode", "consola.ttf")):
        pdfmetrics.registerFont(TTFont(name, str(fonts / filename)))
    pdfmetrics.registerFontFamily("Report", normal="Report", bold="ReportBold",
                                  italic="ReportItalic", boldItalic="ReportBold")


def table_cells(line: str) -> list[str]:
    """Keep pipes within inline code or escaped Markdown inside their cell."""
    return [part.strip().replace(r"\|", "|") for part in
            re.split(r"(?<!\\)\|(?=(?:[^`]*`[^`]*`)*[^`]*$)", line.strip()[1:-1])]


def esc(text: str) -> str:
    text = text.replace("⇄", "<->")  # Segoe UI Bold lacks this bidirectional glyph.
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"`(.+?)`", r'<font face="ReportCode">\1</font>', text)
    return text


def cover(canvas, doc) -> None:
    if doc.page != 1:
        canvas.saveState()
        canvas.setFont("Report", 8)
        canvas.setFillColor(colors.grey)
        canvas.drawCentredString(A4[0] / 2, 12 * mm, f"EduSecure — ICT-N-416 final submission — page {doc.page}")
        canvas.restoreState()
        return
    canvas.saveState()
    canvas.setFillColor(DARK)
    canvas.rect(0, 0, A4[0], A4[1], stroke=0, fill=1)
    canvas.setFillColor(colors.HexColor("#e8a33d"))
    canvas.setFont("ReportBold", 11)
    canvas.drawString(25 * mm, A4[1] - 40 * mm, "ICT-N-416 · ENCRYPTION ALGORITHMS · FINAL SUBMISSION")
    canvas.setFillColor(colors.white)
    canvas.setFont("ReportBold", 34)
    canvas.drawString(25 * mm, A4[1] - 62 * mm, "EduSecure")
    canvas.setFont("Report", 14)
    canvas.drawString(25 * mm, A4[1] - 72 * mm, "Layered cryptographic security for an educational platform")
    canvas.setFont("Report", 11)
    canvas.setFillColor(colors.HexColor("#c8cfdd"))
    canvas.drawString(25 * mm, 55 * mm, "[Student name] · [Student ID]")
    canvas.drawString(25 * mm, 48 * mm, "Fourth Year | Bachelor of Technology in Information Technology")
    canvas.drawString(25 * mm, 41 * mm, "New Cairo Technological University")
    canvas.drawString(25 * mm, 30 * mm, "[Date]")
    canvas.restoreState()


def build() -> int:
    register_fonts()
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("H1", parent=styles["Heading1"], fontName="ReportBold",
                        fontSize=15, textColor=ACCENT, spaceBefore=14, spaceAfter=8)
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontName="ReportBold", fontSize=12.5, textColor=ACCENT,
                        spaceBefore=10, spaceAfter=6)
    h3 = ParagraphStyle("H3", parent=styles["Heading3"], fontName="ReportBold", fontSize=11, textColor=DARK,
                        spaceBefore=8, spaceAfter=4)
    body = ParagraphStyle("Body", fontName="Report", fontSize=9.5, leading=13.5, spaceAfter=6)
    cell = ParagraphStyle("Cell", fontName="Report", fontSize=7.8, leading=10)
    header = ParagraphStyle("CellHeader", parent=cell, fontName="ReportBold", textColor=colors.white)
    code = ParagraphStyle("Code", fontName="ReportCode", fontSize=7.5, leading=9.5,
                          textColor=DARK, backColor=colors.HexColor("#f2f3ef"),
                          borderPadding=4, spaceAfter=6)

    flow = []
    lines = SOURCE.read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            block = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                block.append(lines[i])
                i += 1
            flow.append(Preformatted("\n".join(block), code))
        elif line.startswith("## "):
            flow.append(Paragraph(esc(line[3:]), h1))
        elif line.startswith("### "):
            flow.append(Paragraph(esc(line[4:]), h3))
        elif line.startswith("# "):
            pass  # the document title lives on the cover page
        elif line.strip() == "---":
            flow.append(Spacer(1, 4))
        elif line.startswith("- "):
            flow.append(Paragraph("• " + esc(line[2:]),
                                  ParagraphStyle("Bullet", parent=body, leftIndent=10)))
        elif line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                cells = table_cells(lines[i])
                if not all(re.fullmatch(r":?-{3,}:?", c) for c in cells):
                    rows.append([Paragraph(esc(c), header if not rows else cell) for c in cells])
                i += 1
            if rows:
                available = A4[0] - 40 * mm - 12  # Frame's internal left/right padding
                ratios = {
                    2: (0.31, 0.69), 3: (0.16, 0.30, 0.54),
                    4: (0.16, 0.28, 0.24, 0.32),
                    5: (0.13, 0.17, 0.35, 0.17, 0.18),
                    7: (0.11, 0.12, 0.14, 0.11, 0.18, 0.15, 0.19),
                }.get(len(rows[0]))
                widths = [available * part for part in ratios] if ratios else None
                table = Table(rows, colWidths=widths, repeatRows=1)
                table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), DARK),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.4, RULE),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f4f5f2")]),
                ]))
                flow.append(table)  # split by row, repeat header; never force a blank page
                flow.append(Spacer(1, 6))
            continue
        elif line.strip():
            flow.append(Paragraph(esc(line), body))
        i += 1

    frame_body = Frame(20 * mm, 18 * mm, A4[0] - 40 * mm, A4[1] - 36 * mm, id="body")
    doc = BaseDocTemplate(str(OUTPUT), pagesize=A4,
                          pageTemplates=[
                              PageTemplate(id="cover", frames=[Frame(0, 0, A4[0], A4[1])],
                                           onPage=cover),
                              PageTemplate(id="content", frames=[frame_body], onPage=cover),
                          ])
    story = [NextPageTemplate("cover")]
    # cover content is drawn by onPage; the first flowables start on page 2
    story.append(Spacer(1, 1))
    story.append(NextPageTemplate("content"))
    story.append(PageBreak())
    story.extend(flow)
    doc.build(story)
    return doc.page


if __name__ == "__main__":
    pages = build()
    print(f"built {OUTPUT} ({pages} pages)")
