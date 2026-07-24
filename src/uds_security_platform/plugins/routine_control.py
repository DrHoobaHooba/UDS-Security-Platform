"""RoutineControl attack plugin for routine enumeration and execution testing."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from typing import Any

from uds_security_platform.attacks.routine_control import (
    RoutineCaptureStore,
    RoutineControlTestEngine,
    RoutineResultPersistence,
    run_async_blocking,
)
from uds_security_platform.core.models import PluginResult
from uds_security_platform.plugins.base import PluginContext, PluginMetadata
from uds_security_platform.plugins.interfaces import AttackPlugin


@dataclass(slots=True)
class RoutineControlTestConfig:
    """Configuration for RoutineControl testing campaigns."""

    use_common_routine_ids: bool = True
    common_routine_ids: list[int] = field(default_factory=lambda: [0x0001, 0x0002, 0x1000, 0xFF00])
    custom_ranges: list[tuple[int, int]] = field(default_factory=list)
    explicit_routine_ids: list[int] = field(default_factory=list)
    sub_functions: list[int] = field(default_factory=lambda: [0x01, 0x02, 0x03])
    routine_option_records: dict[int, bytes] = field(default_factory=dict)
    requests_per_second: float = 0.0
    output_dir: str = "reports"
    report_basename: str = "routine_control_test_report"
    findings_filename: str = "routine_control_findings.json"
    capture_filename: str = "routine_control_captures.json"


class RoutineControlAttackPlugin(AttackPlugin):
    """Attack plugin to test UDS RoutineControl behavior and compatibility."""

    metadata = PluginMetadata(
        plugin_id="routine_control.attack",
        version="1.0.0",
        capabilities=[
            "enumerate-routine-ids",
            "execute-routines",
            "capture-routine-responses",
            "categorize-routines",
            "custom-routine-ranges",
            "structured-findings",
            "exportable-report",
        ],
    )

    def __init__(self, config: RoutineControlTestConfig | None = None) -> None:
        self.config = config or RoutineControlTestConfig()

    def validate(self, context: PluginContext) -> None:
        sender = context.values.get("request_sender")
        if sender is None:
            raise ValueError("PluginContext.values must include 'request_sender'")
        if not callable(sender):
            raise ValueError("PluginContext.values['request_sender'] must be callable")

        for sub_function in self.config.sub_functions:
            if sub_function not in (0x01, 0x02, 0x03):
                raise ValueError(f"Invalid sub-function in config: {sub_function}")

    def setup(self, context: PluginContext) -> None:
        self._resolve_output_dir(context).mkdir(parents=True, exist_ok=True)

    def teardown(self, context: PluginContext) -> None:
        """No-op teardown."""

    def execute(self, context: PluginContext) -> PluginResult:
        self.validate(context)
        self.setup(context)

        sender = context.values["request_sender"]
        output_dir = self._resolve_output_dir(context)

        engine = RoutineControlTestEngine(
            request_sender=sender,
            requests_per_second=self.config.requests_per_second,
        )

        routine_ids = RoutineControlTestEngine.enumerate_routine_ids(
            common_ids=self.config.common_routine_ids if self.config.use_common_routine_ids else [],
            custom_ranges=self.config.custom_ranges,
            explicit_ids=self.config.explicit_routine_ids,
        )

        findings, records = run_async_blocking(
            engine.run_campaign(
                routine_ids=routine_ids,
                sub_functions=list(self.config.sub_functions),
                routine_option_records=dict(self.config.routine_option_records),
            )
        )

        finding_store = RoutineResultPersistence(storage_path=output_dir / self.config.findings_filename)
        capture_store = RoutineCaptureStore(storage_path=output_dir / self.config.capture_filename)
        finding_store.save(findings)
        capture_store.save(records)

        report = {
            "plugin_id": self.metadata.plugin_id,
            "plugin_version": self.metadata.version,
            "generated_at": datetime.now(UTC).isoformat(),
            "configuration": {
                "routine_ids": [f"0x{value:04X}" for value in routine_ids],
                "sub_functions": [f"0x{value:02X}" for value in self.config.sub_functions],
                "requests_per_second": self.config.requests_per_second,
            },
            "summary": self._summarize(findings, records),
            "findings": [
                {
                    "routine_id": finding.routine_id,
                    "routine_hex": finding.routine_hex,
                    "categories": finding.categories,
                    "supported_subfunctions": [f"0x{sub:02X}" for sub in finding.supported_subfunctions],
                    "records": [
                        {
                            "sub_function": f"0x{record.sub_function:02X}",
                            "status": record.status,
                            "classification": record.classification,
                            "negative_response_code": (
                                f"0x{record.negative_response_code:02X}"
                                if record.negative_response_code is not None
                                else None
                            ),
                            "timing_ms": record.timing_ms,
                            "response_hex": record.response_hex,
                            "result_hex": record.result_hex,
                        }
                        for record in finding.records
                    ],
                }
                for finding in findings
            ],
        }

        json_path, html_path = self._write_reports(report, output_dir)
        warnings = self._build_warnings(findings)

        return PluginResult(
            plugin_id=self.metadata.plugin_id,
            success=True,
            data={
                "report": report,
                "artifacts": {
                    "json": str(json_path),
                    "html": str(html_path),
                    "findings": str(finding_store.storage_path),
                    "captures": str(capture_store.storage_path),
                },
            },
            warnings=warnings,
        )

    def _resolve_output_dir(self, context: PluginContext) -> Path:
        override = context.values.get("output_dir")
        return Path(str(override or self.config.output_dir))

    def _write_reports(self, report: dict[str, Any], output_dir: Path) -> tuple[Path, Path]:
        json_path = output_dir / f"{self.config.report_basename}.json"
        html_path = output_dir / f"{self.config.report_basename}.html"
        json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        html_path.write_text(self._build_html(report), encoding="utf-8")
        return json_path, html_path

    @staticmethod
    def _summarize(findings: list[Any], records: list[Any]) -> dict[str, Any]:
        category_counts: dict[str, int] = {}
        for finding in findings:
            for category in finding.categories:
                category_counts[category] = category_counts.get(category, 0) + 1

        timings = [record.timing_ms for record in records]
        return {
            "total_routines": len(findings),
            "total_exchanges": len(records),
            "category_counts": category_counts,
            "timing": {
                "samples": len(timings),
                "min_ms": round(min(timings), 3) if timings else None,
                "max_ms": round(max(timings), 3) if timings else None,
                "avg_ms": round(sum(timings) / len(timings), 3) if timings else None,
            },
        }

    @staticmethod
    def _build_warnings(findings: list[Any]) -> list[str]:
        warnings: list[str] = []
        unsupported = [finding for finding in findings if "unsupported" in finding.categories]
        conditional = [finding for finding in findings if "conditional" in finding.categories]

        if unsupported:
            warnings.append(f"Unsupported routines detected: {len(unsupported)}")
        if conditional:
            warnings.append(f"Conditional routines detected: {len(conditional)}")
        return warnings

    @staticmethod
    def _build_html(report: dict[str, Any]) -> str:
        summary = report["summary"]
        rows: list[str] = []
        for finding in report["findings"]:
            rows.append(
                "<tr>"
                f"<td>{escape(finding['routine_hex'])}</td>"
                f"<td>{escape(', '.join(finding['categories']))}</td>"
                f"<td>{escape(', '.join(finding['supported_subfunctions']))}</td>"
                f"<td>{escape(str(len(finding['records'])))}</td>"
                "</tr>"
            )

        rows_html = "\n".join(rows)

        return (
            "<!doctype html>\n"
            "<html lang=\"en\">\n"
            "<head>\n"
            "  <meta charset=\"utf-8\">\n"
            "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
            "  <title>RoutineControl Test Report</title>\n"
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
            "    <h1>RoutineControl Testing</h1>\n"
            f"    <p>Total routines: {summary['total_routines']}, exchanges: {summary['total_exchanges']}</p>\n"
            "  </div>\n"
            "  <div class=\"card\">\n"
            "    <h2>Findings</h2>\n"
            "    <table>\n"
            "      <thead><tr><th>Routine ID</th><th>Categories</th><th>Supported Sub-functions</th><th>Captured Responses</th></tr></thead>\n"
            "      <tbody>\n"
            f"{rows_html}\n"
            "      </tbody>\n"
            "    </table>\n"
            "  </div>\n"
            "</body>\n"
            "</html>\n"
        )
