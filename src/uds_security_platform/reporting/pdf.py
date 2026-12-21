"""Optional PDF export for normalized offline reports."""

from __future__ import annotations

import json
from html import escape
from importlib.util import find_spec
from pathlib import Path
from typing import Any

from .engine import PDFExporterInterface
from .schema import ReportDocument


def pdf_export_available() -> bool:
    """Return whether the optional ReportLab dependency is installed."""
    return find_spec("reportlab") is not None


class ReportLabPDFExporter(PDFExporterInterface):
    """Render a normalized report as a paginated, searchable PDF."""

    def __init__(self) -> None:
        if not pdf_export_available():
            raise RuntimeError("PDF export requires the optional 'pdf' dependency extra")

    def export(self, document: ReportDocument, output_path: str) -> str:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            Paragraph,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )

        styles = getSampleStyleSheet()
        styles.add(ParagraphStyle(
            "ReportCell",
            parent=styles["BodyText"],
            fontSize=7,
            leading=9,
            wordWrap="CJK",
        ))
        target = Path(output_path)
        page_width, _ = landscape(A4)
        doc = SimpleDocTemplate(
            str(target),
            pagesize=landscape(A4),
            leftMargin=12 * mm,
            rightMargin=12 * mm,
            topMargin=12 * mm,
            bottomMargin=12 * mm,
            title="Offline UDS Report",
        )
        usable_width = page_width - 24 * mm
        story: list[Any] = [
            Paragraph("Offline UDS Report", styles["Title"]),
            Paragraph(
                "Generated from an existing JSON report; this export does not authenticate its source.",
                styles["BodyText"],
            ),
            Spacer(1, 8),
        ]

        def append_table(title: str, headers: list[str], rows: list[list[Any]], widths: list[float]) -> None:
            story.append(Spacer(1, 8))
            story.append(Paragraph(escape(title), styles["Heading2"]))
            if not rows:
                story.append(Paragraph("No records.", styles["BodyText"]))
                return

            def cell(value: Any) -> Any:
                text = json.dumps(value, ensure_ascii=True) if isinstance(value, (dict, list, tuple)) else str(
                    value if value is not None else ""
                )
                return Paragraph(escape(text).replace("\n", "<br/>"), styles["ReportCell"])

            data = [[cell(header) for header in headers]]
            data.extend([[cell(value) for value in row] for row in rows])
            table = Table(data, colWidths=widths, repeatRows=1, splitByRow=1)
            table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F4E78")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#B7C9D6")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F2F6F9")]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]))
            story.append(table)

        summary = document.get("summary", {})
        append_table(
            "Summary", ["Metric", "Value"],
            [[key, value] for key, value in summary.items()],
            [usable_width * 0.3, usable_width * 0.7],
        )
        append_table(
            "Findings",
            ["ID", "Title", "Severity", "Category", "Status", "Description"],
            [
                [
                    item.get("finding_id", ""), item.get("title", ""),
                    item.get("severity", ""), item.get("category", ""),
                    item.get("status", ""), item.get("description", ""),
                ]
                for item in document.get("findings", [])
            ],
            [usable_width * fraction for fraction in (0.10, 0.22, 0.10, 0.14, 0.12, 0.32)],
        )
        append_table(
            "Timeline",
            ["Timestamp", "Stage", "Event", "Severity", "Details"],
            [
                [
                    item.get("timestamp", ""), item.get("stage", ""),
                    item.get("event", ""), item.get("severity", ""),
                    item.get("details", ""),
                ]
                for item in document.get("timeline", [])
            ],
            [usable_width * fraction for fraction in (0.20, 0.15, 0.15, 0.12, 0.38)],
        )
        append_table(
            "Request / response log",
            ["Timestamp", "Service", "Request", "Response", "Status", "Latency", "Note"],
            [
                [
                    item.get("timestamp", ""), item.get("service", ""),
                    item.get("request_hex", ""), item.get("response_hex", ""),
                    item.get("status", ""), item.get("latency_ms", ""),
                    item.get("note", ""),
                ]
                for item in document.get("request_response_logs", [])
            ],
            [usable_width * fraction for fraction in (0.13, 0.07, 0.15, 0.18, 0.12, 0.10, 0.25)],
        )
        append_table(
            "Statistics", ["Metric", "Value"],
            [[key, value] for key, value in document.get("statistics", {}).items()],
            [usable_width * 0.3, usable_width * 0.7],
        )
        append_table(
            "Screenshots",
            ["Timestamp", "Caption", "Path"],
            [
                [item.get("timestamp", ""), item.get("caption", ""), item.get("path", "")]
                for item in document.get("screenshots", [])
            ],
            [usable_width * fraction for fraction in (0.2, 0.35, 0.45)],
        )
        doc.build(story)
        return str(target)
