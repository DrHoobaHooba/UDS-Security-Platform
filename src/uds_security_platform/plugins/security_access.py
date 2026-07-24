"""SecurityAccess attack plugin wrapper for orchestration and report generation."""

from __future__ import annotations

import asyncio
import inspect
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from threading import Thread
from typing import Any

from uds_security_platform.attacks.security_access import (
    KeyCalculationPluginInterface,
    KeyCalculationPluginRegistry,
    SecurityAccessAttackEngine,
    SeedCaptureModule,
)
from uds_security_platform.core.models import PluginResult
from uds_security_platform.plugins.base import PluginContext, PluginMetadata
from uds_security_platform.plugins.interfaces import AttackPlugin


@dataclass(slots=True)
class SecurityAccessFrameworkConfig:
    """Configuration for SecurityAccess campaign execution."""

    levels: list[int] = field(default_factory=lambda: [1])
    seed_samples_per_level: int = 8
    replay_per_level: int = 4
    unlock_attempts: int = 2
    key_plugin_id: str = "xor.default"
    requests_per_second: float = 0.0
    output_dir: str = "reports"
    report_basename: str = "security_access_framework_report"
    seed_store_filename: str = "security_access_seed_capture.json"
    resume_seed_capture: bool = True


class SecurityAccessAttackPlugin(AttackPlugin):
    """Attack plugin that runs SecurityAccess orchestration campaigns."""

    metadata = PluginMetadata(
        plugin_id="security_access.attack",
        version="1.0.0",
        capabilities=[
            "seed-capture",
            "key-calculation-plugin-interface",
            "security-level-abstraction",
            "attack-orchestration-engine",
            "collect-seeds",
            "replay-requests",
            "timing-measurements",
            "seed-pattern-analysis",
            "json-report",
            "html-report",
        ],
    )

    def __init__(self, config: SecurityAccessFrameworkConfig | None = None) -> None:
        self.config = config or SecurityAccessFrameworkConfig()

    def validate(self, context: PluginContext) -> None:
        sender = context.values.get("request_sender")
        if sender is None:
            raise ValueError("PluginContext.values must include 'request_sender'")
        if not callable(sender):
            raise ValueError("PluginContext.values['request_sender'] must be callable")

        if self.config.seed_samples_per_level < 1:
            raise ValueError("seed_samples_per_level must be >= 1")
        if self.config.replay_per_level < 0:
            raise ValueError("replay_per_level must be >= 0")
        if self.config.unlock_attempts < 0:
            raise ValueError("unlock_attempts must be >= 0")

    def setup(self, context: PluginContext) -> None:
        self._resolve_output_dir(context).mkdir(parents=True, exist_ok=True)

    def teardown(self, context: PluginContext) -> None:
        """No-op teardown."""

    def execute(self, context: PluginContext) -> PluginResult:
        self.validate(context)
        self.setup(context)

        sender = context.values["request_sender"]
        registry = self._build_registry(context)

        capture_module = SeedCaptureModule(storage_path=self._resolve_seed_store_path(context))
        if self.config.resume_seed_capture:
            capture_module.load()

        async def async_sender(payload: bytes) -> bytes:
            response = sender(payload)
            if inspect.isawaitable(response):
                return await response
            return response

        engine = SecurityAccessAttackEngine(
            send_request=async_sender,
            seed_capture=capture_module,
            plugin_registry=registry,
            requests_per_second=self.config.requests_per_second,
        )

        report_data = self._run_async_blocking(
            engine.execute_campaign(
                levels=self.config.levels,
                seed_samples_per_level=self.config.seed_samples_per_level,
                replay_per_level=self.config.replay_per_level,
                unlock_attempts=self.config.unlock_attempts,
                plugin_id=self.config.key_plugin_id,
            )
        )

        report = {
            "plugin_id": self.metadata.plugin_id,
            "plugin_version": self.metadata.version,
            "generated_at": datetime.now(UTC).isoformat(),
            "configuration": {
                "levels": self.config.levels,
                "seed_samples_per_level": self.config.seed_samples_per_level,
                "replay_per_level": self.config.replay_per_level,
                "unlock_attempts": self.config.unlock_attempts,
                "key_plugin_id": self.config.key_plugin_id,
                "requests_per_second": self.config.requests_per_second,
            },
            "campaign": report_data,
        }

        json_path, html_path = self._write_reports(report, context)
        warnings = self._build_warnings(report)

        return PluginResult(
            plugin_id=self.metadata.plugin_id,
            success=True,
            data={
                "report": report,
                "artifacts": {
                    "json": str(json_path),
                    "html": str(html_path),
                    "seed_capture": str(capture_module.storage_path),
                },
            },
            warnings=warnings,
        )

    def _build_registry(self, context: PluginContext) -> KeyCalculationPluginRegistry:
        registry = KeyCalculationPluginRegistry()
        custom_plugins = context.values.get("key_plugins", [])

        if not isinstance(custom_plugins, list):
            raise ValueError("PluginContext.values['key_plugins'] must be a list when provided")

        for plugin in custom_plugins:
            if not isinstance(plugin, KeyCalculationPluginInterface):
                raise ValueError("All key_plugins items must implement KeyCalculationPluginInterface")
            registry.register(plugin)

        if self.config.key_plugin_id not in registry.plugins:
            raise ValueError(f"Configured key plugin not found: {self.config.key_plugin_id}")

        return registry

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
        return Path(str(override or self.config.output_dir))

    def _resolve_seed_store_path(self, context: PluginContext) -> Path:
        explicit = context.values.get("seed_store_path")
        if explicit:
            return Path(str(explicit))
        return self._resolve_output_dir(context) / self.config.seed_store_filename

    @staticmethod
    def _build_warnings(report: dict[str, Any]) -> list[str]:
        warnings: list[str] = []
        levels = report["campaign"]["levels"]
        for level_key, result in levels.items():
            unlocks = result.get("unlock_attempts", [])
            if unlocks and not any(item["status"] == "unlocked" for item in unlocks):
                warnings.append(f"No successful unlock for level {level_key}")
        return warnings

    @staticmethod
    def _run_async_blocking(coro: Any) -> Any:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(coro)

        box: dict[str, Any] = {}

        def _runner() -> None:
            local_loop = asyncio.new_event_loop()
            try:
                box["result"] = local_loop.run_until_complete(coro)
            except Exception as exc:  # pragma: no cover - defensive loop bridge
                box["error"] = exc
            finally:
                local_loop.close()

        thread = Thread(target=_runner, daemon=True)
        thread.start()
        thread.join()

        if "error" in box:
            raise box["error"]
        return box["result"]

    @staticmethod
    def _build_html(report: dict[str, Any]) -> str:
        levels = report["campaign"]["levels"]
        rows: list[str] = []

        for level_key, result in levels.items():
            seed_stats = result["seed_collection"]
            pattern = result["pattern_analysis"]
            unlocks = result["unlock_attempts"]
            unlock_success = any(item["status"] == "unlocked" for item in unlocks)
            rows.append(
                "<tr>"
                f"<td>{escape(level_key)}</td>"
                f"<td>{escape(str(seed_stats['captured']))}</td>"
                f"<td>{escape(str(pattern['unique']))}</td>"
                f"<td>{escape(str(pattern['entropy_bits']))}</td>"
                f"<td>{escape(str(unlock_success))}</td>"
                "</tr>"
            )

        table_rows = "\n".join(rows)
        return (
            "<!doctype html>\n"
            "<html lang=\"en\">\n"
            "<head>\n"
            "  <meta charset=\"utf-8\">\n"
            "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
            "  <title>SecurityAccess Framework Report</title>\n"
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
            "    <h1>SecurityAccess Framework Campaign</h1>\n"
            f"    <p>Generated at: {escape(report['generated_at'])}</p>\n"
            f"    <p>Key plugin: {escape(report['configuration']['key_plugin_id'])}</p>\n"
            "  </div>\n"
            "  <div class=\"card\">\n"
            "    <h2>Per-Level Summary</h2>\n"
            "    <table>\n"
            "      <thead><tr><th>Level</th><th>Seed Captures</th><th>Unique Seeds</th><th>Entropy (bits)</th><th>Unlock Success</th></tr></thead>\n"
            "      <tbody>\n"
            f"{table_rows}\n"
            "      </tbody>\n"
            "    </table>\n"
            "  </div>\n"
            "</body>\n"
            "</html>\n"
        )