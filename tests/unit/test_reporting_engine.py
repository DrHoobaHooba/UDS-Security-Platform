"""Unit tests for reporting engine multi-format generation and PDF extension support."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from uds_security_platform.reporting.engine import PDFExporterInterface, ReportEngine


class DummyPDFExporter(PDFExporterInterface):
    """Dummy PDF exporter used for extension hook tests."""

    def export(self, document: dict, output_path: str) -> str:
        path = Path(output_path)
        path.write_text("PDF PLACEHOLDER", encoding="utf-8")
        return str(path)


def _sample_document() -> dict:
    return {
        "summary": {
            "completed_stages": 12,
            "failed_stages": 1,
            "findings": 3,
        },
        "findings": [
            {
                "finding_id": "F-001",
                "title": "SecurityAccess brute-force possible",
                "severity": "high",
                "category": "security_access",
                "status": "open",
                "description": "No lockout after repeated invalid keys",
                "evidence": "NRC 0x35 without escalation",
                "recommendation": "Implement attempt lockout and delay",
                "plugin_id": "security_access.attack",
                "timestamp": "2026-07-23T10:00:00+00:00",
            }
        ],
        "timeline": [
            {
                "timestamp": "2026-07-23T09:58:00+00:00",
                "stage": "discovery",
                "event": "Session scan started",
                "severity": "info",
                "details": "Scanning default + extended sessions",
            }
        ],
        "request_response_logs": [
            {
                "timestamp": "2026-07-23T09:58:03+00:00",
                "service": "0x10",
                "request_hex": "1003",
                "response_hex": "500303E82710",
                "status": "supported",
                "latency_ms": 12.4,
                "note": "Extended diagnostic session",
            }
        ],
        "screenshots": [
            {
                "path": "artifacts/screen_001.png",
                "caption": "Dashboard anomaly view",
                "timestamp": "2026-07-23T09:59:00+00:00",
            }
        ],
        "statistics": {
            "total_requests": 100,
            "successful_requests": 92,
            "failed_requests": 8,
            "avg_latency_ms": 14.1,
            "max_latency_ms": 88.4,
            "min_latency_ms": 3.2,
        },
    }


def test_reporting_engine_generates_json_html_markdown_and_csv(tmp_path: Path) -> None:
    """Engine should generate all required output formats and CSV exports."""
    engine = ReportEngine(output_dir=str(tmp_path), basename="campaign")
    artifacts = engine.generate(_sample_document(), formats=["json", "html", "markdown", "csv"])

    format_names = sorted(item.format_name for item in artifacts)
    assert "json" in format_names
    assert "html" in format_names
    assert "markdown" in format_names
    assert "csv-findings" in format_names
    assert "csv-timeline" in format_names
    assert "csv-request-response-logs" in format_names
    assert "csv-statistics" in format_names

    json_path = tmp_path / "campaign.json"
    html_path = tmp_path / "campaign.html"
    md_path = tmp_path / "campaign.md"
    assert json_path.exists()
    assert html_path.exists()
    assert md_path.exists()

    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["summary"]["findings"] == 3
    assert payload["findings"][0]["finding_id"] == "F-001"

    html = html_path.read_text(encoding="utf-8")
    assert "Request/Response Logs" in html
    assert "Dashboard anomaly view" in html

    markdown = md_path.read_text(encoding="utf-8")
    assert "## Timeline" in markdown
    assert "## Screenshots" in markdown


def test_reporting_engine_pdf_extension_support(tmp_path: Path) -> None:
    """PDF should be generated when a PDF exporter is registered."""
    engine = ReportEngine(output_dir=str(tmp_path), basename="campaign")
    engine.register_pdf_exporter(DummyPDFExporter())

    artifacts = engine.generate(_sample_document(), formats=["pdf"])

    assert len(artifacts) == 1
    assert artifacts[0].format_name == "pdf"
    pdf_path = Path(artifacts[0].output_path)
    assert pdf_path.exists()
    assert pdf_path.read_text(encoding="utf-8") == "PDF PLACEHOLDER"


def test_reporting_engine_pdf_without_exporter_raises(tmp_path: Path) -> None:
    """Requesting PDF without exporter should fail explicitly."""
    engine = ReportEngine(output_dir=str(tmp_path), basename="campaign")
    with pytest.raises(ValueError, match="no PDF exporter"):
        engine.generate(_sample_document(), formats=["pdf"])
