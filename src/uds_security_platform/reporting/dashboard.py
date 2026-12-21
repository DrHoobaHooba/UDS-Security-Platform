"""Offline report normalization and export for the desktop reporting dashboard."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

from .base import ReportArtifact
from .engine import ReportEngine
from .pdf import ReportLabPDFExporter
from .result_reader import load_report_json
from .schema import (
    FindingRecord,
    ReportDocument,
    RequestResponseLog,
    ScreenshotRecord,
    StatisticsSection,
    SummarySection,
    TimelineEvent,
)

SUPPORTED_EXPORT_FORMATS = frozenset({"json", "html", "markdown", "csv", "pdf"})


def normalize_report_document(source: Mapping[str, Any]) -> ReportDocument:
    """Map report and assessment JSON into the shared report-engine schema."""
    findings = _records(source, "findings")
    stages = _records(source, "stages")
    source_timeline = _records(source, "timeline")
    results = _records(source, "results")
    request_logs = _records(source, "request_response_logs")
    if not request_logs:
        request_logs = [
            {
                "timestamp": result.get("timestamp", ""),
                "service": _service_name(result.get("request_hex")),
                "request_hex": result.get("request_hex", ""),
                "response_hex": (
                    "" if result.get("response_hex") is None else result["response_hex"]
                ),
                "status": result.get("status", result.get("classification", "")),
                "latency_ms": result.get("timing_ms", result.get("latency_ms", "")),
                "note": result.get("classification", result.get("case_id", "")),
            }
            for result in results
        ]
    timeline = list(source_timeline)
    timeline.extend(
        {
            "timestamp": stage.get("timestamp", ""),
            "stage": stage.get("name", ""),
            "event": stage.get("status", ""),
            "severity": "error" if stage.get("status") == "failed" else "info",
            "details": stage.get("error", ""),
        }
        for stage in stages
    )
    existing_summary = source.get("summary", {})
    summary_source = existing_summary if isinstance(existing_summary, Mapping) else {}
    summary: dict[str, Any] = {
        "completed_stages": sum(
            stage.get("status") in {"passed", "completed"} for stage in stages
        ),
        "failed_stages": sum(stage.get("status") == "failed" for stage in stages),
        "findings": len(findings),
        "source_status": source.get("status", ""),
        "source_mode": source.get("mode", ""),
        "target_health": source.get("target_health", ""),
        "run_id": source.get("run_id", ""),
    }
    summary.update({
        key: value for key, value in summary_source.items()
        if key not in {"completed_stages", "failed_stages", "findings"}
    })
    existing_statistics = source.get("statistics", {})
    statistics = dict(existing_statistics) if isinstance(existing_statistics, Mapping) else {}
    if "case_plan" in source:
        case_plan = source["case_plan"]
        if not isinstance(case_plan, Mapping):
            raise TypeError("report field 'case_plan' must be an object")
        for field in ("case_budget", "recorded_cases"):
            value = case_plan.get(field)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"case_plan.{field} must be a non-negative integer")
            statistics[f"assessment_{field}"] = value
        for field in ("scheduled_optional_requests", "omitted_optional_requests"):
            value = case_plan.get(field)
            if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
                raise TypeError(f"case_plan.{field} must be an array of strings")
            statistics[f"assessment_{field}"] = ", ".join(value)
    if "total_requests" not in statistics:
        statistics["total_requests"] = len(request_logs)
    if "successful_requests" not in statistics:
        statistics["successful_requests"] = sum(
            bool(item.get("response_hex")) for item in request_logs
        )
    if "failed_requests" not in statistics:
        success_count = statistics["successful_requests"]
        statistics["failed_requests"] = (
            len(request_logs) - success_count
            if isinstance(success_count, int) and not isinstance(success_count, bool)
            else sum(not bool(item.get("response_hex")) for item in request_logs)
        )

    document: ReportDocument = {
        "summary": cast(SummarySection, summary),
        "findings": cast(list[FindingRecord], findings),
        "timeline": cast(list[TimelineEvent], timeline),
        "request_response_logs": cast(list[RequestResponseLog], request_logs),
        "statistics": cast(StatisticsSection, statistics),
    }
    screenshots = _records(source, "screenshots")
    if screenshots:
        document["screenshots"] = cast(list[ScreenshotRecord], screenshots)
    return document


def export_report(
    source_path: Path,
    output_parent: Path,
    formats: Sequence[str],
) -> list[ReportArtifact]:
    """Load a bounded source report and export selected formats to a fresh folder."""
    if not formats:
        raise ValueError("select at least one report format")
    if any(not isinstance(fmt, str) for fmt in formats):
        raise TypeError("report formats must be strings")
    normalized_formats = [fmt.lower() for fmt in formats]
    unsupported = sorted(set(normalized_formats) - SUPPORTED_EXPORT_FORMATS)
    if unsupported:
        raise ValueError(f"unsupported dashboard format(s): {', '.join(unsupported)}")
    if len(set(normalized_formats)) != len(normalized_formats):
        raise ValueError("report formats must not contain duplicates")
    source = load_report_json(source_path)
    if not isinstance(source, Mapping):
        raise TypeError("dashboard source must be a JSON object")
    document = normalize_report_document(source)
    pdf_exporter = ReportLabPDFExporter() if "pdf" in normalized_formats else None
    output_parent.mkdir(parents=True, exist_ok=True)
    basename = _safe_basename(source_path.stem)
    output_dir = output_parent / f"{basename}-exports-{uuid4().hex[:8]}"
    output_dir.mkdir(exist_ok=False)
    engine = ReportEngine(str(output_dir), basename=basename)
    if pdf_exporter is not None:
        engine.register_pdf_exporter(pdf_exporter)
    return engine.generate(document, normalized_formats)


def _records(source: Mapping[str, Any], name: str) -> list[dict[str, Any]]:
    value = source.get(name, [])
    if not isinstance(value, list):
        raise TypeError(f"report field {name!r} must be an array")
    if any(not isinstance(item, Mapping) for item in value):
        raise TypeError(f"report field {name!r} must contain objects")
    return [dict(item) for item in value]


def _service_name(request_hex: Any) -> str:
    if not isinstance(request_hex, str):
        return ""
    try:
        request = bytes.fromhex(request_hex)
    except ValueError:
        return ""
    return f"0x{request[0]:02X}" if request else ""


def _safe_basename(value: str) -> str:
    safe = "".join(
        character if character.isalnum() or character in "-_" else "_"
        for character in value
    ).strip("_")
    return safe or "report"
