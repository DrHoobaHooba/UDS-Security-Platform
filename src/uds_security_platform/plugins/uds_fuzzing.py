"""Attack plugin wrapper for the generic UDS fuzzing framework."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from typing import Any

from uds_security_platform.attacks.fuzzing import (
    CorpusStorage,
    MutationEngine,
    PayloadFuzzer,
    ResponseClassifier,
    ResultPersistence,
    SequenceFuzzer,
    ServiceFuzzer,
    SubfunctionFuzzer,
)
from uds_security_platform.core.models import PluginResult
from uds_security_platform.plugins.base import PluginContext, PluginMetadata
from uds_security_platform.plugins.interfaces import AttackPlugin


@dataclass(slots=True)
class UDSFuzzingConfig:
    """Configuration for selecting and running fuzzing modes."""

    fuzzer_type: str = "service"
    output_dir: str = "reports"
    report_basename: str = "uds_fuzzing_report"
    corpus_filename: str = "uds_fuzzing_corpus.json"
    result_filename: str = "uds_fuzzing_results.json"

    service_ids: list[int] = field(default_factory=lambda: list(range(0x10, 0x3F)))
    include_out_of_range_services: bool = True

    service_id: int = 0x22
    subfunction_start: int = 0x00
    subfunction_end: int = 0xFF

    payload_iterations: int = 100
    payload_mutation_rounds: int = 1
    payload_base_corpus: list[bytes] = field(default_factory=lambda: [b"\x22\x00\x00"])

    sequence_payloads: list[list[bytes]] = field(default_factory=lambda: [[b"\x10\x03", b"\x27\x01"]])
    mutate_sequences: bool = True

    mutation_seed: int | None = None


class UDSFuzzingAttackPlugin(AttackPlugin):
    """Plugin that runs one selected UDS fuzzer and persists campaign artifacts."""

    metadata = PluginMetadata(
        plugin_id="uds_fuzzing.attack",
        version="1.0.0",
        capabilities=[
            "base-fuzzer",
            "service-fuzzer",
            "subfunction-fuzzer",
            "payload-fuzzer",
            "sequence-fuzzer",
            "corpus-storage",
            "mutation-engine",
            "response-classification",
            "crash-detection-hooks",
            "result-persistence",
        ],
    )

    def __init__(self, config: UDSFuzzingConfig | None = None) -> None:
        self.config = config or UDSFuzzingConfig()

    def validate(self, context: PluginContext) -> None:
        sender = context.values.get("request_sender")
        if sender is None:
            raise ValueError("PluginContext.values must include 'request_sender'")
        if not callable(sender):
            raise ValueError("PluginContext.values['request_sender'] must be callable")

        allowed = {"service", "subfunction", "payload", "sequence"}
        if self.config.fuzzer_type not in allowed:
            raise ValueError(f"fuzzer_type must be one of {sorted(allowed)}")

    def setup(self, context: PluginContext) -> None:
        self._resolve_output_dir(context).mkdir(parents=True, exist_ok=True)

    def teardown(self, context: PluginContext) -> None:
        """No-op teardown."""

    def execute(self, context: PluginContext) -> PluginResult:
        self.validate(context)
        self.setup(context)

        sender = context.values["request_sender"]
        output_dir = self._resolve_output_dir(context)

        corpus = CorpusStorage(storage_path=output_dir / self.config.corpus_filename)
        corpus.load()

        classifier = ResponseClassifier()
        mutator = MutationEngine(seed=self.config.mutation_seed)
        persistence = ResultPersistence(storage_path=output_dir / self.config.result_filename)

        fuzzer = self._build_fuzzer(
            request_sender=sender,
            corpus=corpus,
            classifier=classifier,
            mutator=mutator,
            persistence=persistence,
        )

        campaign = fuzzer.fuzz()
        report = {
            "plugin_id": self.metadata.plugin_id,
            "plugin_version": self.metadata.version,
            "generated_at": datetime.now(UTC).isoformat(),
            "configuration": {
                "fuzzer_type": self.config.fuzzer_type,
                "report_basename": self.config.report_basename,
                "result_filename": self.config.result_filename,
                "corpus_filename": self.config.corpus_filename,
            },
            "campaign": {
                "fuzzer_name": campaign.fuzzer_name,
                "started_at": campaign.started_at,
                "finished_at": campaign.finished_at,
                "results": [asdict(item) for item in campaign.results],
            },
            "summary": self._summarize(campaign),
        }

        json_path, html_path = self._write_reports(report, output_dir)

        return PluginResult(
            plugin_id=self.metadata.plugin_id,
            success=True,
            data={
                "report": report,
                "artifacts": {
                    "json": str(json_path),
                    "html": str(html_path),
                    "results": str(persistence.storage_path),
                    "corpus": str(corpus.storage_path),
                },
            },
            warnings=self._build_warnings(campaign),
        )

    def _build_fuzzer(
        self,
        request_sender: Any,
        corpus: CorpusStorage,
        classifier: ResponseClassifier,
        mutator: MutationEngine,
        persistence: ResultPersistence,
    ) -> Any:
        kwargs = {
            "request_sender": request_sender,
            "corpus": corpus,
            "classifier": classifier,
            "mutation_engine": mutator,
            "persistence": persistence,
        }

        if self.config.fuzzer_type == "service":
            return ServiceFuzzer(
                service_ids=self.config.service_ids,
                include_out_of_range=self.config.include_out_of_range_services,
                **kwargs,
            )

        if self.config.fuzzer_type == "subfunction":
            return SubfunctionFuzzer(
                service_id=self.config.service_id,
                subfunction_start=self.config.subfunction_start,
                subfunction_end=self.config.subfunction_end,
                **kwargs,
            )

        if self.config.fuzzer_type == "payload":
            return PayloadFuzzer(
                service_id=self.config.service_id,
                iterations=self.config.payload_iterations,
                base_payloads=self.config.payload_base_corpus,
                mutation_rounds=self.config.payload_mutation_rounds,
                **kwargs,
            )

        return SequenceFuzzer(
            sequences=self.config.sequence_payloads,
            mutate_sequences=self.config.mutate_sequences,
            **kwargs,
        )

    def _resolve_output_dir(self, context: PluginContext) -> Path:
        override = context.values.get("output_dir")
        return Path(str(override or self.config.output_dir))

    def _write_reports(self, report: dict[str, Any], output_dir: Path) -> tuple[Path, Path]:
        basename = self.config.report_basename
        json_path = output_dir / f"{basename}.json"
        html_path = output_dir / f"{basename}.html"

        json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        html_path.write_text(self._build_html(report), encoding="utf-8")
        return json_path, html_path

    @staticmethod
    def _summarize(campaign: Any) -> dict[str, Any]:
        supported = sum(1 for item in campaign.results if item.status == "supported")
        conditional = sum(1 for item in campaign.results if item.status == "conditional")
        unsupported = sum(1 for item in campaign.results if item.status == "unsupported")
        errors = sum(1 for item in campaign.results if item.status == "error")
        crashes = sum(1 for item in campaign.results if item.is_crash)

        timings = [float(item.timing_ms) for item in campaign.results]
        timing_summary = {
            "samples": len(timings),
            "min_ms": round(min(timings), 3) if timings else None,
            "max_ms": round(max(timings), 3) if timings else None,
            "avg_ms": round(sum(timings) / len(timings), 3) if timings else None,
        }

        return {
            "total_cases": len(campaign.results),
            "supported": supported,
            "conditional": conditional,
            "unsupported": unsupported,
            "errors": errors,
            "crashes": crashes,
            "timing": timing_summary,
        }

    @staticmethod
    def _build_warnings(campaign: Any) -> list[str]:
        warnings: list[str] = []
        crash_count = sum(1 for item in campaign.results if item.is_crash)
        if crash_count > 0:
            warnings.append(f"Crash-like events detected: {crash_count}")
        return warnings

    @staticmethod
    def _build_html(report: dict[str, Any]) -> str:
        summary = report["summary"]
        rows: list[str] = []

        for item in report["campaign"]["results"]:
            rows.append(
                "<tr>"
                f"<td>{escape(item['request_hex'])}</td>"
                f"<td>{escape(item['classification'])}</td>"
                f"<td>{escape(item['status'])}</td>"
                f"<td>{escape(str(item['negative_response_code'] or '-'))}</td>"
                f"<td>{escape(str(item['timing_ms']))}</td>"
                f"<td>{escape(str(item['is_crash']))}</td>"
                "</tr>"
            )

        rows_html = "\n".join(rows)

        return (
            "<!doctype html>\n"
            "<html lang=\"en\">\n"
            "<head>\n"
            "  <meta charset=\"utf-8\">\n"
            "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
            "  <title>UDS Fuzzing Report</title>\n"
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
            "    <h1>UDS Fuzzing Campaign</h1>\n"
            f"    <p>Fuzzer: {escape(report['campaign']['fuzzer_name'])}</p>\n"
            f"    <p>Total: {summary['total_cases']}, Supported: {summary['supported']}, Conditional: {summary['conditional']}, Unsupported: {summary['unsupported']}, Errors: {summary['errors']}, Crashes: {summary['crashes']}</p>\n"
            "  </div>\n"
            "  <div class=\"card\">\n"
            "    <h2>Results</h2>\n"
            "    <table>\n"
            "      <thead><tr><th>Request</th><th>Classification</th><th>Status</th><th>NRC</th><th>Timing (ms)</th><th>Crash</th></tr></thead>\n"
            "      <tbody>\n"
            f"{rows_html}\n"
            "      </tbody>\n"
            "    </table>\n"
            "  </div>\n"
            "</body>\n"
            "</html>\n"
        )