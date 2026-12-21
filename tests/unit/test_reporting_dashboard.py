"""Offline tests for report dashboard normalization and export."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from uds_security_platform.reporting.dashboard import (
    export_report,
    normalize_report_document,
)


def assessment_report() -> dict:
    return {
        "run_id": "run-123",
        "mode": "simulation",
        "status": "completed",
        "target_health": "responsive",
        "stages": [
            {"name": "baseline", "status": "passed"},
            {"name": "cases", "status": "passed"},
            {"name": "cleanup", "status": "failed", "error": "close failed"},
        ],
        "results": [
            {
                "case_id": "case-1",
                "request_hex": "22F190",
                "response_hex": "62F1901234",
                "timing_ms": 3.5,
                "classification": "positive",
                "status": "supported",
            },
            {
                "case_id": "case-2",
                "request_hex": "22F191",
                "response_hex": None,
                "timing_ms": 100.0,
                "classification": "timeout",
                "status": "no_response",
            },
        ],
    }


def test_normalizes_assessment_evidence_without_inventing_findings() -> None:
    document = normalize_report_document(assessment_report())

    assert document["summary"]["completed_stages"] == 2
    assert document["summary"]["failed_stages"] == 1
    assert document["summary"]["findings"] == 0
    assert document["summary"]["source_status"] == "completed"
    assert document["findings"] == []
    assert document["request_response_logs"][0]["service"] == "0x22"
    assert document["request_response_logs"][0]["latency_ms"] == 3.5
    assert document["request_response_logs"][1]["response_hex"] == ""
    assert document["statistics"]["total_requests"] == 2
    assert document["statistics"]["successful_requests"] == 1
    assert document["statistics"]["failed_requests"] == 1
    assert document["timeline"][-1]["details"] == "close failed"


def test_exports_assessment_report_to_fresh_multiformat_folder(tmp_path: Path) -> None:
    source_path = tmp_path / "source report.json"
    original = json.dumps(assessment_report(), indent=2)
    source_path.write_text(original, encoding="utf-8")
    output_parent = tmp_path / "exports"

    artifacts = export_report(source_path, output_parent, ["json", "html", "markdown", "csv"])

    assert len(artifacts) == 7
    assert source_path.read_text(encoding="utf-8") == original
    output_dirs = list(output_parent.iterdir())
    assert len(output_dirs) == 1
    assert output_dirs[0].is_dir()
    generated_json = output_dirs[0] / "source_report.json"
    exported = json.loads(generated_json.read_text(encoding="utf-8"))
    assert exported["summary"]["source_mode"] == "simulation"
    assert exported["findings"] == []
    with (output_dirs[0] / "source_report_request_response_logs.csv").open(
        newline="", encoding="utf-8",
    ) as handle:
        rows = list(csv.DictReader(handle))
    assert [row["request_hex"] for row in rows] == ["22F190", "22F191"]


@pytest.mark.parametrize(
    "formats, error",
    [
        ([], "at least one"),
        (["docx"], "unsupported"),
        (["json", "JSON"], "duplicates"),
        ([1], "strings"),
    ],
)
def test_rejects_invalid_export_format_selections(
    tmp_path: Path, formats: list, error: str,
) -> None:
    source_path = tmp_path / "report.json"
    source_path.write_text("{}", encoding="utf-8")
    with pytest.raises((TypeError, ValueError), match=error):
        export_report(source_path, tmp_path / "exports", formats)
    assert not (tmp_path / "exports").exists()


def test_rejects_non_object_and_malformed_report_rows(tmp_path: Path) -> None:
    source_path = tmp_path / "report.json"
    source_path.write_text("[]", encoding="utf-8")
    with pytest.raises(TypeError, match="JSON object"):
        export_report(source_path, tmp_path / "exports", ["json"])

    with pytest.raises(TypeError, match="must contain objects"):
        normalize_report_document({"results": ["not an object"]})


def test_exports_pdf_when_optional_renderer_is_installed(tmp_path: Path) -> None:
    source_path = tmp_path / "source.json"
    source_path.write_text(json.dumps(assessment_report()), encoding="utf-8")

    artifacts = export_report(source_path, tmp_path / "exports", ["pdf"])

    assert len(artifacts) == 1
    assert artifacts[0].format_name == "pdf"
    assert Path(artifacts[0].output_path).read_bytes().startswith(b"%PDF-")
