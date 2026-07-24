"""Service discovery attack plugin for UDS capability enumeration."""

from __future__ import annotations

import asyncio
import inspect
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from threading import Thread
from time import perf_counter
from typing import Any, Awaitable, Callable

from uds_security_platform.core.models import PluginResult
from uds_security_platform.plugins.base import PluginContext, PluginMetadata
from uds_security_platform.plugins.interfaces import AttackPlugin
from uds_security_platform.protocol.uds.base import UDSResponse
from uds_security_platform.protocol.uds.constants import UDSServiceId
from uds_security_platform.protocol.uds.exceptions import UDSNegativeResponseError


RequestSender = Callable[[bytes], bytes | Awaitable[bytes]]


@dataclass(slots=True)
class ServiceDiscoveryConfig:
    """Configuration for service discovery scan behavior."""

    service_ids: list[int] = field(
        default_factory=lambda: sorted(int(service_id) for service_id in UDSServiceId),
    )
    subfunction_scan_services: list[int] = field(
        default_factory=lambda: [0x10, 0x11, 0x27, 0x28, 0x31, 0x3E],
    )
    subfunction_range: tuple[int, int] = (0x00, 0x1F)
    compatibility_core_services: list[int] = field(default_factory=lambda: [0x10, 0x22, 0x3E])
    include_subfunction_scan: bool = True
    output_dir: str = "reports"
    report_basename: str = "service_discovery_report"


class ServiceDiscoveryAttackPlugin(AttackPlugin):
    """Attack-compatible plugin that discovers UDS service compatibility."""

    metadata = PluginMetadata(
        plugin_id="service_discovery.attack",
        version="1.0.0",
        capabilities=[
            "scan-uds-services",
            "scan-uds-subfunctions",
            "collect-response-timing",
            "generate-json-report",
            "generate-html-report",
        ],
    )

    def __init__(self, config: ServiceDiscoveryConfig | None = None) -> None:
        """Initialize service discovery plugin."""
        self.config = config or ServiceDiscoveryConfig()

    def validate(self, context: PluginContext) -> None:
        """Validate discovery prerequisites."""
        sender = context.values.get("request_sender")
        if sender is None:
            raise ValueError("PluginContext.values must include 'request_sender'")
        if not callable(sender):
            raise ValueError("PluginContext.values['request_sender'] must be callable")

    def setup(self, context: PluginContext) -> None:
        """Prepare report output directory."""
        output_dir = self._resolve_output_dir(context)
        output_dir.mkdir(parents=True, exist_ok=True)

    def teardown(self, context: PluginContext) -> None:
        """No-op teardown for stateless plugin."""

    def execute(self, context: PluginContext) -> PluginResult:
        """Execute service and sub-function compatibility scan."""
        self.validate(context)

        sender = context.values["request_sender"]
        started_at = datetime.now(UTC)

        services: list[dict[str, Any]] = []
        timing_samples_ms: list[float] = []

        for service_id in self.config.service_ids:
            service_result = self._probe_service(sender, service_id)
            timing_samples_ms.append(service_result["timing_ms"])

            if self.config.include_subfunction_scan and service_id in self.config.subfunction_scan_services:
                service_result["subfunctions"] = self._probe_subfunctions(sender, service_id)

            services.append(service_result)

        compatibility = self._build_compatibility(services)
        report = {
            "plugin_id": self.metadata.plugin_id,
            "plugin_version": self.metadata.version,
            "generated_at": started_at.isoformat(),
            "scan": {
                "services": services,
                "timing": self._summarize_timing(timing_samples_ms),
            },
            "compatibility": compatibility,
        }

        json_path, html_path = self._write_reports(report, context)
        warnings = self._build_warnings(compatibility)

        return PluginResult(
            plugin_id=self.metadata.plugin_id,
            success=True,
            data={
                "report": report,
                "artifacts": {
                    "json": str(json_path),
                    "html": str(html_path),
                },
            },
            warnings=warnings,
        )

    def _probe_service(self, sender: RequestSender, service_id: int) -> dict[str, Any]:
        request = bytes([service_id])
        response, timing_ms = self._send_timed(sender, request)
        parsed = self._classify_response(service_id, response)

        return {
            "service_id": service_id,
            "service_hex": f"0x{service_id:02X}",
            "supported": parsed["supported"],
            "status": parsed["status"],
            "positive_response": parsed["positive_response"],
            "negative_response_code": parsed["negative_response_code"],
            "negative_response_name": parsed["negative_response_name"],
            "timing_ms": timing_ms,
        }

    def _probe_subfunctions(self, sender: RequestSender, service_id: int) -> list[dict[str, Any]]:
        start, end = self.config.subfunction_range
        results: list[dict[str, Any]] = []

        for subfunction in range(start, end + 1):
            request = bytes([service_id, subfunction])
            response, timing_ms = self._send_timed(sender, request)
            parsed = self._classify_response(service_id, response)

            sub_supported = parsed["supported"] and parsed["negative_response_code"] not in (0x12,)
            status = "supported" if sub_supported else "unsupported"

            if parsed["negative_response_code"] not in (None, 0x11, 0x12) and parsed["supported"]:
                status = "conditional"

            results.append(
                {
                    "subfunction": subfunction,
                    "subfunction_hex": f"0x{subfunction:02X}",
                    "supported": sub_supported,
                    "status": status,
                    "positive_response": parsed["positive_response"],
                    "negative_response_code": parsed["negative_response_code"],
                    "negative_response_name": parsed["negative_response_name"],
                    "timing_ms": timing_ms,
                }
            )

        return results

    def _send_timed(self, sender: RequestSender, request: bytes) -> tuple[bytes, float]:
        started = perf_counter()
        response = sender(request)
        if inspect.isawaitable(response):
            response = self._run_awaitable_blocking(response)
        elapsed_ms = round((perf_counter() - started) * 1000.0, 3)
        return response, elapsed_ms

    @staticmethod
    def _run_awaitable_blocking(awaitable: Awaitable[bytes]) -> bytes:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(awaitable)

        box: dict[str, Any] = {}

        def _runner() -> None:
            local_loop = asyncio.new_event_loop()
            try:
                box["result"] = local_loop.run_until_complete(awaitable)
            except Exception as exc:  # pragma: no cover - defensive thread bridge
                box["error"] = exc
            finally:
                local_loop.close()

        thread = Thread(target=_runner, daemon=True)
        thread.start()
        thread.join()

        error = box.get("error")
        if error is not None:
            raise error
        return box["result"]

    @staticmethod
    def _classify_response(service_id: int, response: bytes) -> dict[str, Any]:
        try:
            _ = UDSResponse.from_bytes(response)
            return {
                "supported": True,
                "status": "supported",
                "positive_response": True,
                "negative_response_code": None,
                "negative_response_name": None,
            }
        except UDSNegativeResponseError as exc:
            supported = exc.response_code != 0x11
            status = "unsupported" if exc.response_code == 0x11 else "supported"
            return {
                "supported": supported,
                "status": status,
                "positive_response": False,
                "negative_response_code": exc.response_code,
                "negative_response_name": exc.code_name,
            }
        except Exception as exc:
            return {
                "supported": False,
                "status": "error",
                "positive_response": False,
                "negative_response_code": None,
                "negative_response_name": type(exc).__name__,
            }

    def _build_compatibility(self, services: list[dict[str, Any]]) -> dict[str, Any]:
        supported_service_ids = [item["service_id"] for item in services if item["supported"]]
        total_services = len(services)
        supported_count = len(supported_service_ids)
        support_ratio = (supported_count / total_services) if total_services else 0.0

        missing_core = [
            service_id
            for service_id in self.config.compatibility_core_services
            if service_id not in supported_service_ids
        ]

        if support_ratio >= 0.8:
            grade = "A"
        elif support_ratio >= 0.6:
            grade = "B"
        elif support_ratio >= 0.4:
            grade = "C"
        else:
            grade = "D"

        compatible = support_ratio >= 0.5 and not missing_core

        return {
            "compatible": compatible,
            "grade": grade,
            "supported_services": supported_count,
            "total_services_scanned": total_services,
            "support_ratio": round(support_ratio, 4),
            "core_services_required": [f"0x{service_id:02X}" for service_id in self.config.compatibility_core_services],
            "core_services_missing": [f"0x{service_id:02X}" for service_id in missing_core],
        }

    @staticmethod
    def _summarize_timing(samples_ms: list[float]) -> dict[str, Any]:
        if not samples_ms:
            return {
                "samples": 0,
                "min_ms": None,
                "max_ms": None,
                "avg_ms": None,
            }

        return {
            "samples": len(samples_ms),
            "min_ms": round(min(samples_ms), 3),
            "max_ms": round(max(samples_ms), 3),
            "avg_ms": round(sum(samples_ms) / len(samples_ms), 3),
        }

    def _write_reports(self, report: dict[str, Any], context: PluginContext) -> tuple[Path, Path]:
        output_dir = self._resolve_output_dir(context)
        output_dir.mkdir(parents=True, exist_ok=True)

        basename = self.config.report_basename
        json_path = output_dir / f"{basename}.json"
        html_path = output_dir / f"{basename}.html"

        json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        html_path.write_text(self._build_html(report), encoding="utf-8")

        return json_path, html_path

    def _resolve_output_dir(self, context: PluginContext) -> Path:
        override = context.values.get("output_dir")
        output_dir = Path(str(override or self.config.output_dir))
        return output_dir

    @staticmethod
    def _build_warnings(compatibility: dict[str, Any]) -> list[str]:
        warnings: list[str] = []
        missing_core = compatibility.get("core_services_missing", [])
        if missing_core:
            warnings.append(
                f"Missing core services: {', '.join(missing_core)}"
            )
        if not compatibility.get("compatible", False):
            warnings.append("Target marked as partially compatible for advanced attack workflows")
        return warnings

    @staticmethod
    def _build_html(report: dict[str, Any]) -> str:
        compatibility = report["compatibility"]
        timing = report["scan"]["timing"]
        services = report["scan"]["services"]

        rows: list[str] = []
        for service in services:
            rows.append(
                "<tr>"
                f"<td>{escape(service['service_hex'])}</td>"
                f"<td>{escape(service['status'])}</td>"
                f"<td>{escape(str(service['negative_response_name'] or '-'))}</td>"
                f"<td>{escape(str(service['timing_ms']))}</td>"
                "</tr>"
            )

        services_table = "\n".join(rows)

        return (
            "<!doctype html>\n"
            "<html lang=\"en\">\n"
            "<head>\n"
            "  <meta charset=\"utf-8\">\n"
            "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
            "  <title>UDS Service Discovery Report</title>\n"
            "  <style>\n"
            "    :root { color-scheme: light; }\n"
            "    body { font-family: 'Segoe UI', Tahoma, sans-serif; margin: 24px; background: #f5f7fb; color: #1f2937; }\n"
            "    .card { background: #ffffff; border: 1px solid #d7dee9; border-radius: 10px; padding: 18px; margin-bottom: 16px; }\n"
            "    h1, h2 { margin: 0 0 12px 0; }\n"
            "    table { width: 100%; border-collapse: collapse; }\n"
            "    th, td { padding: 8px 10px; border-bottom: 1px solid #e5e7eb; text-align: left; }\n"
            "    th { background: #eef2ff; }\n"
            "    .ok { color: #0f766e; font-weight: 600; }\n"
            "    .warn { color: #b45309; font-weight: 600; }\n"
            "  </style>\n"
            "</head>\n"
            "<body>\n"
            "  <div class=\"card\">\n"
            "    <h1>UDS Service Discovery</h1>\n"
            f"    <p>Generated at: {escape(report['generated_at'])}</p>\n"
            f"    <p>Compatibility: <span class=\"{'ok' if compatibility['compatible'] else 'warn'}\">{escape(str(compatibility['compatible']))}</span></p>\n"
            f"    <p>Grade: {escape(compatibility['grade'])}, Support Ratio: {escape(str(compatibility['support_ratio']))}</p>\n"
            "  </div>\n"
            "  <div class=\"card\">\n"
            "    <h2>Timing Summary (ms)</h2>\n"
            f"    <p>samples={escape(str(timing['samples']))}, min={escape(str(timing['min_ms']))}, max={escape(str(timing['max_ms']))}, avg={escape(str(timing['avg_ms']))}</p>\n"
            "  </div>\n"
            "  <div class=\"card\">\n"
            "    <h2>Service Scan</h2>\n"
            "    <table>\n"
            "      <thead><tr><th>Service</th><th>Status</th><th>Negative Response</th><th>Timing (ms)</th></tr></thead>\n"
            "      <tbody>\n"
            f"{services_table}\n"
            "      </tbody>\n"
            "    </table>\n"
            "  </div>\n"
            "</body>\n"
            "</html>\n"
        )