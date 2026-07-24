"""Generic reporting engine with multi-format renderers and extension points."""

from __future__ import annotations

import csv
import json
from abc import ABC, abstractmethod
from html import escape
from pathlib import Path
from typing import Any, Callable

from .base import ReportArtifact
from .schema import ReportDocument


class PDFExporterInterface(ABC):
    """Extension contract for future PDF export support."""

    @abstractmethod
    def export(self, document: ReportDocument, output_path: str) -> str:
        """Render report document into PDF and return output path."""


class ReportEngine:
    """Reporting engine that renders standardized report documents to multiple formats."""

    def __init__(self, output_dir: str, basename: str = "campaign_report") -> None:
        self.output_dir = Path(output_dir)
        self.basename = basename
        self._pdf_exporter: PDFExporterInterface | None = None
        self._renderers: dict[str, Callable[[ReportDocument], list[ReportArtifact]]] = {
            "json": self._render_json,
            "html": self._render_html,
            "markdown": self._render_markdown,
            "csv": self._render_csv,
        }

    def register_renderer(self, format_name: str, renderer: Callable[[ReportDocument], list[ReportArtifact]]) -> None:
        """Register or override a renderer function for a format."""
        self._renderers[format_name.lower()] = renderer

    def register_pdf_exporter(self, exporter: PDFExporterInterface) -> None:
        """Register PDF exporter implementation for future PDF support."""
        self._pdf_exporter = exporter

    def generate(self, document: ReportDocument, formats: list[str]) -> list[ReportArtifact]:
        """Generate artifacts for all requested output formats."""
        self.output_dir.mkdir(parents=True, exist_ok=True)

        artifacts: list[ReportArtifact] = []
        for requested in formats:
            fmt = requested.lower()
            if fmt == "pdf":
                artifacts.append(self._render_pdf(document))
                continue

            renderer = self._renderers.get(fmt)
            if renderer is None:
                raise ValueError(f"Unsupported report format: {requested}")
            artifacts.extend(renderer(document))

        return artifacts

    def _render_json(self, document: ReportDocument) -> list[ReportArtifact]:
        path = self.output_dir / f"{self.basename}.json"
        path.write_text(json.dumps(document, indent=2), encoding="utf-8")
        return [ReportArtifact(format_name="json", output_path=str(path))]

    def _render_html(self, document: ReportDocument) -> list[ReportArtifact]:
        path = self.output_dir / f"{self.basename}.html"
        html = self._build_html(document)
        path.write_text(html, encoding="utf-8")
        return [ReportArtifact(format_name="html", output_path=str(path))]

    def _render_markdown(self, document: ReportDocument) -> list[ReportArtifact]:
        path = self.output_dir / f"{self.basename}.md"
        markdown = self._build_markdown(document)
        path.write_text(markdown, encoding="utf-8")
        return [ReportArtifact(format_name="markdown", output_path=str(path))]

    def _render_csv(self, document: ReportDocument) -> list[ReportArtifact]:
        artifacts: list[ReportArtifact] = []

        findings_path = self.output_dir / f"{self.basename}_findings.csv"
        self._write_csv(
            findings_path,
            headers=[
                "finding_id",
                "title",
                "severity",
                "category",
                "status",
                "plugin_id",
                "timestamp",
            ],
            rows=[
                [
                    str(item.get("finding_id", "")),
                    str(item.get("title", "")),
                    str(item.get("severity", "")),
                    str(item.get("category", "")),
                    str(item.get("status", "")),
                    str(item.get("plugin_id", "")),
                    str(item.get("timestamp", "")),
                ]
                for item in document.get("findings", [])
            ],
        )
        artifacts.append(ReportArtifact(format_name="csv-findings", output_path=str(findings_path)))

        timeline_path = self.output_dir / f"{self.basename}_timeline.csv"
        self._write_csv(
            timeline_path,
            headers=["timestamp", "stage", "event", "severity", "details"],
            rows=[
                [
                    str(item.get("timestamp", "")),
                    str(item.get("stage", "")),
                    str(item.get("event", "")),
                    str(item.get("severity", "")),
                    str(item.get("details", "")),
                ]
                for item in document.get("timeline", [])
            ],
        )
        artifacts.append(ReportArtifact(format_name="csv-timeline", output_path=str(timeline_path)))

        logs_path = self.output_dir / f"{self.basename}_request_response_logs.csv"
        self._write_csv(
            logs_path,
            headers=["timestamp", "service", "request_hex", "response_hex", "status", "latency_ms", "note"],
            rows=[
                [
                    str(item.get("timestamp", "")),
                    str(item.get("service", "")),
                    str(item.get("request_hex", "")),
                    str(item.get("response_hex", "")),
                    str(item.get("status", "")),
                    str(item.get("latency_ms", "")),
                    str(item.get("note", "")),
                ]
                for item in document.get("request_response_logs", [])
            ],
        )
        artifacts.append(ReportArtifact(format_name="csv-request-response-logs", output_path=str(logs_path)))

        stats_path = self.output_dir / f"{self.basename}_statistics.csv"
        stats = document.get("statistics", {})
        self._write_csv(
            stats_path,
            headers=["metric", "value"],
            rows=[[str(key), str(value)] for key, value in stats.items()],
        )
        artifacts.append(ReportArtifact(format_name="csv-statistics", output_path=str(stats_path)))

        return artifacts

    def _render_pdf(self, document: ReportDocument) -> ReportArtifact:
        if self._pdf_exporter is None:
            raise ValueError("PDF format requested but no PDF exporter has been registered")

        path = self.output_dir / f"{self.basename}.pdf"
        rendered_path = self._pdf_exporter.export(document, str(path))
        return ReportArtifact(format_name="pdf", output_path=rendered_path)

    @staticmethod
    def _write_csv(path: Path, headers: list[str], rows: list[list[str]]) -> None:
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(headers)
            writer.writerows(rows)

    def _build_html(self, document: ReportDocument) -> str:
        summary = document.get("summary", {})
        findings = document.get("findings", [])
        timeline = document.get("timeline", [])
        logs = document.get("request_response_logs", [])
        screenshots = document.get("screenshots", [])
        stats = document.get("statistics", {})

        finding_rows = "".join(
            "<tr>"
            f"<td>{escape(str(item.get('finding_id', '')))}</td>"
            f"<td>{escape(str(item.get('title', '')))}</td>"
            f"<td>{escape(str(item.get('severity', '')))}</td>"
            f"<td>{escape(str(item.get('status', '')))}</td>"
            f"<td>{escape(str(item.get('category', '')))}</td>"
            "</tr>"
            for item in findings
        )

        timeline_rows = "".join(
            "<tr>"
            f"<td>{escape(str(item.get('timestamp', '')))}</td>"
            f"<td>{escape(str(item.get('stage', '')))}</td>"
            f"<td>{escape(str(item.get('event', '')))}</td>"
            f"<td>{escape(str(item.get('severity', '')))}</td>"
            "</tr>"
            for item in timeline
        )

        log_rows = "".join(
            "<tr>"
            f"<td>{escape(str(item.get('timestamp', '')))}</td>"
            f"<td>{escape(str(item.get('service', '')))}</td>"
            f"<td>{escape(str(item.get('request_hex', '')))}</td>"
            f"<td>{escape(str(item.get('response_hex', '')))}</td>"
            f"<td>{escape(str(item.get('status', '')))}</td>"
            f"<td>{escape(str(item.get('latency_ms', '')))}</td>"
            "</tr>"
            for item in logs
        )

        screenshot_items = "".join(
            "<li>"
            f"<strong>{escape(str(item.get('caption', 'screenshot')))}</strong>: "
            f"{escape(str(item.get('path', '')))}"
            "</li>"
            for item in screenshots
        )

        stat_rows = "".join(
            f"<tr><td>{escape(str(key))}</td><td>{escape(str(value))}</td></tr>"
            for key, value in stats.items()
        )

        return (
            "<!doctype html>\n"
            "<html lang=\"en\">\n"
            "<head>\n"
            "  <meta charset=\"utf-8\">\n"
            "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
            "  <title>Campaign Report</title>\n"
            "  <style>\n"
            "    body { font-family: 'Segoe UI', Tahoma, sans-serif; margin: 24px; background: #f6f8fb; color: #1f2937; }\n"
            "    .card { background: #fff; border: 1px solid #d7dee9; border-radius: 10px; padding: 18px; margin-bottom: 16px; }\n"
            "    table { width: 100%; border-collapse: collapse; }\n"
            "    th, td { padding: 8px 10px; border-bottom: 1px solid #e5e7eb; text-align: left; }\n"
            "    th { background: #eaf2ff; }\n"
            "  </style>\n"
            "</head>\n"
            "<body>\n"
            "  <div class=\"card\">\n"
            "    <h1>Campaign Report</h1>\n"
            f"    <p>Completed: {escape(str(summary.get('completed_stages', '-')))}, Failed: {escape(str(summary.get('failed_stages', '-')))}, Findings: {escape(str(summary.get('findings', '-')))}</p>\n"
            "  </div>\n"
            "  <div class=\"card\">\n"
            "    <h2>Findings</h2>\n"
            "    <table><thead><tr><th>ID</th><th>Title</th><th>Severity</th><th>Status</th><th>Category</th></tr></thead><tbody>"
            f"{finding_rows}"
            "</tbody></table>\n"
            "  </div>\n"
            "  <div class=\"card\">\n"
            "    <h2>Timeline</h2>\n"
            "    <table><thead><tr><th>Timestamp</th><th>Stage</th><th>Event</th><th>Severity</th></tr></thead><tbody>"
            f"{timeline_rows}"
            "</tbody></table>\n"
            "  </div>\n"
            "  <div class=\"card\">\n"
            "    <h2>Request/Response Logs</h2>\n"
            "    <table><thead><tr><th>Timestamp</th><th>Service</th><th>Request</th><th>Response</th><th>Status</th><th>Latency (ms)</th></tr></thead><tbody>"
            f"{log_rows}"
            "</tbody></table>\n"
            "  </div>\n"
            "  <div class=\"card\">\n"
            "    <h2>Screenshots</h2>\n"
            f"    <ul>{screenshot_items or '<li>None</li>'}</ul>\n"
            "  </div>\n"
            "  <div class=\"card\">\n"
            "    <h2>Statistics</h2>\n"
            "    <table><thead><tr><th>Metric</th><th>Value</th></tr></thead><tbody>"
            f"{stat_rows}"
            "</tbody></table>\n"
            "  </div>\n"
            "</body>\n"
            "</html>\n"
        )

    @staticmethod
    def _build_markdown(document: ReportDocument) -> str:
        summary = document.get("summary", {})
        findings = document.get("findings", [])
        timeline = document.get("timeline", [])
        logs = document.get("request_response_logs", [])
        screenshots = document.get("screenshots", [])
        stats = document.get("statistics", {})

        lines = [
            "# Campaign Report",
            "",
            "## Summary",
            f"- Completed Stages: {summary.get('completed_stages', '-')}",
            f"- Failed Stages: {summary.get('failed_stages', '-')}",
            f"- Findings: {summary.get('findings', '-')}",
            "",
            "## Findings",
            "| ID | Title | Severity | Status | Category |",
            "|---|---|---|---|---|",
        ]

        if findings:
            for item in findings:
                lines.append(
                    "| "
                    f"{item.get('finding_id', '')} | {item.get('title', '')} | {item.get('severity', '')} | "
                    f"{item.get('status', '')} | {item.get('category', '')} |"
                )
        else:
            lines.append("| - | - | - | - | - |")

        lines.extend([
            "",
            "## Timeline",
            "| Timestamp | Stage | Event | Severity |",
            "|---|---|---|---|",
        ])
        if timeline:
            for item in timeline:
                lines.append(
                    "| "
                    f"{item.get('timestamp', '')} | {item.get('stage', '')} | {item.get('event', '')} | {item.get('severity', '')} |"
                )
        else:
            lines.append("| - | - | - | - |")

        lines.extend([
            "",
            "## Request/Response Logs",
            "| Timestamp | Service | Request | Response | Status | Latency (ms) |",
            "|---|---|---|---|---|---|",
        ])
        if logs:
            for item in logs:
                lines.append(
                    "| "
                    f"{item.get('timestamp', '')} | {item.get('service', '')} | {item.get('request_hex', '')} | "
                    f"{item.get('response_hex', '')} | {item.get('status', '')} | {item.get('latency_ms', '')} |"
                )
        else:
            lines.append("| - | - | - | - | - | - |")

        lines.extend(["", "## Screenshots"])
        if screenshots:
            for item in screenshots:
                lines.append(f"- {item.get('caption', 'screenshot')}: {item.get('path', '')}")
        else:
            lines.append("- None")

        lines.extend(["", "## Statistics"])
        if stats:
            for key, value in stats.items():
                lines.append(f"- {key}: {value}")
        else:
            lines.append("- None")

        return "\n".join(lines) + "\n"
