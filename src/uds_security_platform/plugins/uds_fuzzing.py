"""Attack plugin wrapper for the generic UDS fuzzing framework."""

from __future__ import annotations

import inspect
import json
import math
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from typing import Any

from uds_security_platform.attacks.fuzzing import (
    BaseFuzzer,
    CorpusStorage,
    MutationEngine,
    PayloadFuzzer,
    SequenceFuzzer,
    ServiceFuzzer,
    SubfunctionFuzzer,
)
from uds_security_platform.client import ECUClient, IsoTpTransportAdapter
from uds_security_platform.client.isotp_adapter import run_transport_io
from uds_security_platform.core.models import PluginResult
from uds_security_platform.fuzzing.async_runner import AsyncCampaignRunner, Exchange
from uds_security_platform.fuzzing.campaign import (
    Campaign,
    CampaignConfig,
    CampaignManager,
    CampaignStatus,
    FuzzCase,
)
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
    max_cases: int = 1000
    timeout_per_case_ms: float = 5000.0
    max_duration_s: float = 300.0
    inter_request_delay_ms: float = 0.0


class UDSFuzzingAttackPlugin(AttackPlugin):
    """Plugin that runs one selected UDS fuzzer and persists campaign artifacts."""

    metadata = PluginMetadata(
        plugin_id="uds_fuzzing.attack",
        version="1.1.0",
        capabilities=[
            "base-fuzzer",
            "service-fuzzer",
            "subfunction-fuzzer",
            "payload-fuzzer",
            "sequence-fuzzer",
            "corpus-storage",
            "mutation-engine",
            "response-classification",
            "result-persistence",
            "async-campaign-execution",
        ],
    )

    def __init__(self, config: UDSFuzzingConfig | None = None) -> None:
        self.config = config or UDSFuzzingConfig()

    def validate(self, context: PluginContext) -> None:
        sender = context.values.get("request_sender")
        client = context.values.get("ecu_client")
        if sender is not None and client is not None:
            raise ValueError("Supply either 'ecu_client' or 'request_sender', not both")
        if client is None and sender is None:
            raise ValueError("PluginContext.values must include 'ecu_client' or 'request_sender'")
        if sender is not None and not callable(sender):
            raise ValueError("PluginContext.values['request_sender'] must be callable")
        if client is not None:
            if not isinstance(client, ECUClient) or not isinstance(client.transport, IsoTpTransportAdapter):
                raise ValueError("'ecu_client' must use IsoTpTransportAdapter")
            if not client.is_connected():
                raise ValueError("'ecu_client' must already be connected on the calling event loop")
        mode = context.values.get("mode")
        if mode not in {None, "simulation", "hardware"}:
            raise ValueError("mode must be simulation or hardware")
        if client is not None and mode is None:
            raise ValueError("Client-backed fuzzing requires explicit mode")
        if mode == "hardware":
            if client is None:
                raise ValueError("Hardware fuzzing requires an explicit transaction-backed ecu_client")
            if context.values.get("authorize_active") is not True:
                raise ValueError("Hardware fuzzing requires authorize_active=True")
            allowed_services = context.values.get("allowed_service_ids")
            if (
                not isinstance(allowed_services, list) or not allowed_services
                or any(type(sid) is not int or not 0 <= sid <= 0xBF for sid in allowed_services)
            ):
                raise ValueError("Hardware fuzzing requires an explicit allowed_service_ids list")

        allowed = {"service", "subfunction", "payload", "sequence"}
        if self.config.fuzzer_type not in allowed:
            raise ValueError(f"fuzzer_type must be one of {sorted(allowed)}")
        if type(self.config.max_cases) is not int or not 1 <= self.config.max_cases <= 10000:
            raise ValueError("max_cases must be in [1, 10000]")
        for name in ("timeout_per_case_ms", "max_duration_s"):
            value = getattr(self.config, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be finite and positive")
        if not math.isfinite(self.config.inter_request_delay_ms) or self.config.inter_request_delay_ms < 0:
            raise ValueError("inter_request_delay_ms must be finite and non-negative")
        if self.config.fuzzer_type == "payload" and (
            type(self.config.payload_iterations) is not int
            or not 1 <= self.config.payload_iterations <= self.config.max_cases
        ):
            raise ValueError("payload_iterations must be in [1, max_cases]")
        if (
            type(self.config.payload_mutation_rounds) is not int
            or not 1 <= self.config.payload_mutation_rounds <= 100
        ):
            raise ValueError("payload_mutation_rounds must be in [1, 100]")
        if (
            len(self.config.service_ids) > 10000
            or any(type(sid) is not int or not 0 <= sid <= 255 for sid in self.config.service_ids)
            or type(self.config.service_id) is not int or not 0 <= self.config.service_id <= 255
        ):
            raise ValueError("service IDs must be bytes, with at most 10000 service cases")
        if (
            type(self.config.subfunction_start) is not int
            or type(self.config.subfunction_end) is not int
            or not 0 <= self.config.subfunction_start <= self.config.subfunction_end <= 255
        ):
            raise ValueError("subfunction range must be ordered bytes")
        payloads = [*self.config.payload_base_corpus, *(payload for sequence in self.config.sequence_payloads for payload in sequence)]
        if len(payloads) > 10000 or any(not isinstance(payload, bytes) or len(payload) > 4095 for payload in payloads):
            raise ValueError("corpus and sequence inputs must be at most 10000 classic ISO-TP byte payloads")

    def setup(self, context: PluginContext) -> None:
        self._resolve_output_dir(context).mkdir(parents=True, exist_ok=True)

    def teardown(self, context: PluginContext) -> None:
        """No-op teardown."""

    async def execute_async(self, context: PluginContext) -> PluginResult:
        """Run on the caller's loop; injected client lifecycle remains caller-owned."""
        self.validate(context)
        self.setup(context)
        output_dir = self._resolve_output_dir(context)

        corpus = CorpusStorage(storage_path=output_dir / self.config.corpus_filename)
        corpus.load()
        if len(corpus.seeds) > 10000 or any(len(seed) > 4095 for seed in corpus.seeds):
            raise ValueError("stored corpus exceeds classic ISO-TP input limits")

        mutator = MutationEngine(seed=self.config.mutation_seed)
        fuzzer = self._build_fuzzer(
            corpus=corpus,
            mutator=mutator,
        )
        cases = [
            FuzzCase(
                payload=case.payload, case_id=f"case-{index:06d}",
                service_id=case.payload[0] if case.payload else None,
                metadata={**case.metadata, "case_index": index, "generator": fuzzer.name},
            )
            for index, case in enumerate(fuzzer.generate_cases()[:self.config.max_cases])
        ]
        if context.values.get("mode") == "hardware":
            allowlist = set(context.values["allowed_service_ids"])
            if any(not case.payload or case.payload[0] not in allowlist for case in cases):
                raise ValueError("Generated cases exceed allowed_service_ids; no requests were sent")
        manager = CampaignManager(output_dir / "campaigns")
        campaign = manager.create_campaign(CampaignConfig(
            name=fuzzer.name, max_cases=self.config.max_cases,
            timeout_per_case_ms=self.config.timeout_per_case_ms,
            inter_request_delay_ms=self.config.inter_request_delay_ms,
            enable_state_awareness=False, seed=self.config.mutation_seed,
            target_services=sorted({case.payload[0] for case in cases if case.payload}),
            target_sessions=[], mutation_rounds=self.config.payload_mutation_rounds,
            extra={
                "plugin_id": self.metadata.plugin_id,
                "mode": context.values.get("mode") or "external_unverified",
                "sender_kind": "transaction_client" if context.values.get("ecu_client") is not None else "external_callable",
                "configuration": self._configuration(),
                "generated_cases": len(cases),
            },
        ))
        campaign.corpus = list(corpus.seeds)
        runner = AsyncCampaignRunner(
            self._exchange(context), max_duration_s=self.config.max_duration_s,
            suppression_aware=context.values.get("ecu_client") is not None,
        )
        try:
            await runner.run(campaign, manager, cases)
        finally:
            try:
                # Canonical state is saved by the runner, including on cancellation.
                if campaign.status != CampaignStatus.PENDING:
                    self._persist_reports(campaign, corpus, output_dir)
            finally:
                self.teardown(context)

        report = self._report(campaign)
        return PluginResult(
            plugin_id=self.metadata.plugin_id,
            success=campaign.status == CampaignStatus.COMPLETED,
            data={"report": report, "artifacts": self._artifacts(campaign, output_dir)},
            warnings=self._build_warnings(campaign),
        )

    def _configuration(self) -> dict[str, Any]:
        data = asdict(self.config)
        data["payload_base_corpus"] = [value.hex().upper() for value in self.config.payload_base_corpus]
        data["sequence_payloads"] = [[value.hex().upper() for value in sequence] for sequence in self.config.sequence_payloads]
        return data

    @staticmethod
    def _exchange(context: PluginContext) -> Exchange:
        client = context.values.get("ecu_client")
        if isinstance(client, ECUClient):
            return client.exchange
        sender: Callable[[bytes], bytes | None | Awaitable[bytes | None]] = context.values["request_sender"]

        async def exchange(payload: bytes, timeout_s: float) -> bytes | None:
            response: bytes | None | Awaitable[bytes | None]
            if inspect.iscoroutinefunction(sender):
                response = sender(payload)
            else:
                response = await run_transport_io(lambda: sender(payload))
            if inspect.isawaitable(response):
                return await response
            return response

        return exchange

    def _report(self, campaign: Campaign) -> dict[str, Any]:
        report = {
            "schema_version": 2,
            "plugin_id": self.metadata.plugin_id,
            "plugin_version": self.metadata.version,
            "generated_at": datetime.now(UTC).isoformat(),
            "configuration": self._configuration(),
            "mode": campaign.config.extra["mode"],
            "sender_kind": campaign.config.extra["sender_kind"],
            "campaign": {
                "campaign_id": campaign.campaign_id,
                "fuzzer_name": campaign.config.name,
                "status": campaign.status.value,
                "error_message": campaign.error_message,
                "started_at": campaign.started_at,
                "finished_at": campaign.finished_at,
                "results": [
                    {
                        **asdict(item), "negative_response_code": item.nrc,
                        "is_crash": False, "crash_reason": None,
                        "crash_assessment": "not_performed",
                        "error": item.metadata.get("error"),
                    }
                    for item in campaign.results
                ],
                "coverage": campaign.coverage.to_dict(),
            },
            "summary": self._summarize(campaign),
            "limitations": [
                "Timeouts and transport exceptions are not confirmed ECU crashes.",
                "Ordered sequence execution is not session recovery or exact stateful resume.",
                "External sender mode and wire behavior cannot be independently verified.",
            ],
        }
        return report

    def _persist_reports(self, campaign: Campaign, corpus: CorpusStorage, output_dir: Path) -> None:
        corpus.seeds = list(campaign.corpus)
        corpus.save()
        report = self._report(campaign)
        (output_dir / self.config.result_filename).write_text(
            json.dumps(report["campaign"], indent=2), encoding="utf-8",
        )
        self._write_reports(report, output_dir)

    def _artifacts(self, campaign: Campaign, output_dir: Path) -> dict[str, str]:
        return {
            "json": str(output_dir / f"{self.config.report_basename}.json"),
            "html": str(output_dir / f"{self.config.report_basename}.html"),
            "results": str(output_dir / self.config.result_filename),
            "corpus": str(output_dir / self.config.corpus_filename),
            "campaign": str(output_dir / "campaigns" / f"{campaign.campaign_id}.json"),
            "campaign_events": str(
                output_dir / "campaigns" / f"{campaign.campaign_id}.events.jsonl"
            ),
        }

    def _build_fuzzer(
        self,
        corpus: CorpusStorage,
        mutator: MutationEngine,
    ) -> BaseFuzzer:
        def generation_only(payload: bytes) -> bytes:
            raise RuntimeError("Generator execution must use the async campaign runtime")

        kwargs = {
            "corpus": corpus,
            "mutation_engine": mutator,
        }

        if self.config.fuzzer_type == "service":
            return ServiceFuzzer(
                request_sender=generation_only,
                service_ids=self.config.service_ids,
                include_out_of_range=self.config.include_out_of_range_services,
                **kwargs,
            )

        if self.config.fuzzer_type == "subfunction":
            return SubfunctionFuzzer(
                request_sender=generation_only,
                service_id=self.config.service_id,
                subfunction_start=self.config.subfunction_start,
                subfunction_end=self.config.subfunction_end,
                **kwargs,
            )

        if self.config.fuzzer_type == "payload":
            return PayloadFuzzer(
                request_sender=generation_only,
                service_id=self.config.service_id,
                iterations=self.config.payload_iterations,
                base_payloads=self.config.payload_base_corpus,
                mutation_rounds=self.config.payload_mutation_rounds,
                **kwargs,
            )

        return SequenceFuzzer(
            request_sender=generation_only,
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
    def _summarize(campaign: Campaign) -> dict[str, Any]:
        supported = sum(1 for item in campaign.results if item.status == "supported")
        conditional = sum(1 for item in campaign.results if item.status == "conditional")
        unsupported = sum(1 for item in campaign.results if item.status == "unsupported")
        errors = sum(1 for item in campaign.results if item.status in {
            "timeout", "protocol_error", "transport_error", "exception", "input_error", "no_response", "pending",
        })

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
            "crashes": 0,
            "crash_assessment": "not_performed",
            "status": campaign.status.value,
            "timing": timing_summary,
        }

    @staticmethod
    def _build_warnings(campaign: Campaign) -> list[str]:
        warnings: list[str] = []
        if campaign.status != CampaignStatus.COMPLETED:
            warnings.append(f"Campaign {campaign.status.value}: {campaign.error_message}")
        if campaign.config.extra["sender_kind"] == "external_callable":
            warnings.append("External sender supplied without verified simulation/hardware provenance")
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
            f"    <p>Mode: {escape(str(report['mode']))}; Status: {escape(report['campaign']['status'])}</p>\n"
            f"    <p>{escape(str(report['campaign']['error_message'] or ''))}</p>\n"
            f"    <p>Fuzzer: {escape(report['campaign']['fuzzer_name'])}</p>\n"
            f"    <p>Total: {summary['total_cases']}, Supported: {summary['supported']}, Conditional: {summary['conditional']}, Unsupported: {summary['unsupported']}, Errors: {summary['errors']}, Confirmed crashes: {summary['crashes']} (not independently assessed)</p>\n"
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