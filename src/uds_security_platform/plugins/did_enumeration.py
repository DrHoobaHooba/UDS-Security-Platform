"""DID enumeration attack plugin for UDS ReadDataByIdentifier capability mapping."""

from __future__ import annotations

import asyncio
import inspect
import json
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from threading import Thread
from time import monotonic, perf_counter, sleep
from typing import Any, Awaitable, Callable

from uds_security_platform.core.models import PluginResult
from uds_security_platform.plugins.base import PluginContext, PluginMetadata
from uds_security_platform.plugins.interfaces import AttackPlugin
from uds_security_platform.protocol.uds.base import UDSResponse
from uds_security_platform.protocol.uds.exceptions import UDSNegativeResponseError


RequestSender = Callable[[bytes], bytes | Awaitable[bytes]]
DIDDecoder = Callable[[bytes], Any]


@dataclass(slots=True)
class DIDEnumerationConfig:
    """Configuration for DID enumeration behavior."""

    common_dids: list[int] = field(
        default_factory=lambda: [
            0xF186,  # Active diagnostic session
            0xF187,  # Vehicle manufacturer spare part number
            0xF189,  # ECU software version
            0xF18A,  # ECU hardware number
            0xF18B,  # ECU manufacturing date
            0xF190,  # VIN
            0xF191,  # ECU serial number
            0xF194,  # System supplier ECU software number
            0xF195,  # System supplier ECU software version number
            0xF1A0,  # ODX file reference
        ]
    )
    use_common_dids: bool = True
    explicit_dids: list[int] = field(default_factory=list)
    custom_did_ranges: list[tuple[int, int]] = field(default_factory=list)
    requests_per_second: float = 0.0
    max_workers: int = 1
    enable_resume: bool = True
    output_dir: str = "reports"
    report_basename: str = "did_enumeration_report"
    state_filename: str = "did_enumeration_state.json"


def decode_ascii(data: bytes) -> str:
    """Decode bytes into printable ASCII text where possible."""
    return data.decode("ascii", errors="replace")


def decode_uint16_be(data: bytes) -> int:
    """Decode big-endian uint16 values from two bytes."""
    if len(data) < 2:
        raise ValueError("Need at least 2 bytes for uint16 decoding")
    return int.from_bytes(data[:2], byteorder="big")


class DIDEnumerationAttackPlugin(AttackPlugin):
    """Attack-compatible plugin for UDS DID capability enumeration."""

    metadata = PluginMetadata(
        plugin_id="did_enumeration.attack",
        version="1.0.0",
        capabilities=[
            "enumerate-common-dids",
            "enumerate-custom-did-ranges",
            "classify-did-responses",
            "decode-did-data",
            "persist-did-responses",
            "rate-limited-scan",
            "resume-did-scan",
            "optional-multithread-scan",
            "reporting-integration",
            "generate-json-report",
            "generate-html-report",
        ],
    )

    def __init__(
        self,
        config: DIDEnumerationConfig | None = None,
        did_decoders: dict[int, DIDDecoder] | None = None,
        now_func: Callable[[], float] = monotonic,
        sleep_func: Callable[[float], None] = sleep,
    ) -> None:
        """Initialize DID enumeration plugin."""
        self.config = config or DIDEnumerationConfig()
        self._did_decoders: dict[int, DIDDecoder] = {
            0xF186: decode_uint16_be,
            0xF190: decode_ascii,
            0xF191: decode_ascii,
        }
        if did_decoders:
            self._did_decoders.update(did_decoders)

        self._now_func = now_func
        self._sleep_func = sleep_func
        self._rate_lock = threading.Lock()
        self._next_allowed_ts = 0.0
        self._persist_lock = threading.Lock()

    def register_decoder(self, did: int, decoder: DIDDecoder) -> None:
        """Register a custom decoder for a specific DID."""
        self._did_decoders[did] = decoder

    def validate(self, context: PluginContext) -> None:
        """Validate plugin prerequisites and scan configuration."""
        sender = context.values.get("request_sender")
        if sender is None:
            raise ValueError("PluginContext.values must include 'request_sender'")
        if not callable(sender):
            raise ValueError("PluginContext.values['request_sender'] must be callable")

        if self.config.requests_per_second < 0:
            raise ValueError("requests_per_second must be >= 0")
        if self.config.max_workers < 1:
            raise ValueError("max_workers must be >= 1")

        for did in self.config.explicit_dids:
            self._validate_did_value(did)

        for did_start, did_end in self.config.custom_did_ranges:
            self._validate_did_value(did_start)
            self._validate_did_value(did_end)
            if did_start > did_end:
                raise ValueError("custom_did_ranges entries must be (start <= end)")

    def setup(self, context: PluginContext) -> None:
        """Prepare report output directory and persistence location."""
        output_dir = self._resolve_output_dir(context)
        output_dir.mkdir(parents=True, exist_ok=True)

    def teardown(self, context: PluginContext) -> None:
        """No-op teardown for stateless plugin execution."""

    def execute(self, context: PluginContext) -> PluginResult:
        """Execute DID scan and generate artifacts for reporting."""
        self.validate(context)

        sender = context.values["request_sender"]
        started_at = datetime.now(UTC)

        dids = self._build_did_targets()
        state_path = self._resolve_state_path(context)
        persisted = self._load_state(state_path) if self.config.enable_resume else {}

        results_by_did: dict[int, dict[str, Any]] = {did: dict(item) for did, item in persisted.items()}
        pending_dids = [did for did in dids if did not in results_by_did]

        if self.config.max_workers > 1 and len(pending_dids) > 1:
            self._scan_multithreaded(sender, pending_dids, results_by_did, state_path)
        else:
            self._scan_sequential(sender, pending_dids, results_by_did, state_path)

        ordered_results = [results_by_did[did] for did in sorted(results_by_did.keys())]
        summary = self._build_summary(ordered_results)
        report = {
            "plugin_id": self.metadata.plugin_id,
            "plugin_version": self.metadata.version,
            "generated_at": started_at.isoformat(),
            "scan": {
                "requested_dids": [f"0x{did:04X}" for did in dids],
                "results": ordered_results,
                "summary": summary,
            },
        }

        json_path, html_path = self._write_reports(report, context)
        report_document = {
            "summary": {
                "completed_stages": summary["total_scanned"],
                "failed_stages": summary["errors"],
                "findings": summary["unsupported"],
            }
        }

        warnings = self._build_warnings(summary)

        return PluginResult(
            plugin_id=self.metadata.plugin_id,
            success=True,
            data={
                "report": report,
                "report_document": report_document,
                "artifacts": {
                    "json": str(json_path),
                    "html": str(html_path),
                    "state": str(state_path),
                },
            },
            warnings=warnings,
        )

    def _build_did_targets(self) -> list[int]:
        dids: set[int] = set()

        if self.config.use_common_dids:
            dids.update(self.config.common_dids)

        dids.update(self.config.explicit_dids)

        for did_start, did_end in self.config.custom_did_ranges:
            dids.update(range(did_start, did_end + 1))

        for did in dids:
            self._validate_did_value(did)

        return sorted(dids)

    def _scan_sequential(
        self,
        sender: RequestSender,
        pending_dids: list[int],
        results_by_did: dict[int, dict[str, Any]],
        state_path: Path,
    ) -> None:
        for did in pending_dids:
            record = self._scan_one_did(sender, did)
            results_by_did[did] = record
            if self.config.enable_resume:
                self._persist_state(state_path, results_by_did)

    def _scan_multithreaded(
        self,
        sender: RequestSender,
        pending_dids: list[int],
        results_by_did: dict[int, dict[str, Any]],
        state_path: Path,
    ) -> None:
        with ThreadPoolExecutor(max_workers=self.config.max_workers) as executor:
            futures = [executor.submit(self._scan_one_did, sender, did) for did in pending_dids]

            for future in as_completed(futures):
                record = future.result()
                did = int(record["did"])
                results_by_did[did] = record
                if self.config.enable_resume:
                    self._persist_state(state_path, results_by_did)

    def _scan_one_did(self, sender: RequestSender, did: int) -> dict[str, Any]:
        self._rate_limit_wait()

        request = b"\x22" + did.to_bytes(2, byteorder="big")
        response_bytes, timing_ms = self._send_timed(sender, request)
        response_hex = response_bytes.hex().upper()

        try:
            parsed = UDSResponse.from_bytes(response_bytes)
            if parsed.service_id != 0x22:
                return {
                    "did": did,
                    "did_hex": f"0x{did:04X}",
                    "status": "error",
                    "supported": False,
                    "classification": "unexpected_response_service",
                    "negative_response_code": None,
                    "negative_response_name": "UnexpectedServiceId",
                    "request_hex": request.hex().upper(),
                    "response_hex": response_hex,
                    "timing_ms": timing_ms,
                    "decoded": None,
                }

            payload = parsed.payload
            data_bytes = payload[3:] if len(payload) >= 3 else b""
            decoded = self._decode_payload(did, data_bytes)

            return {
                "did": did,
                "did_hex": f"0x{did:04X}",
                "status": "supported",
                "supported": True,
                "classification": "positive",
                "negative_response_code": None,
                "negative_response_name": None,
                "request_hex": request.hex().upper(),
                "response_hex": response_hex,
                "timing_ms": timing_ms,
                "decoded": decoded,
            }
        except UDSNegativeResponseError as exc:
            status = self._classify_negative_status(exc.response_code)
            return {
                "did": did,
                "did_hex": f"0x{did:04X}",
                "status": status,
                "supported": status != "unsupported",
                "classification": "negative",
                "negative_response_code": exc.response_code,
                "negative_response_name": exc.code_name,
                "request_hex": request.hex().upper(),
                "response_hex": response_hex,
                "timing_ms": timing_ms,
                "decoded": None,
            }
        except Exception as exc:
            return {
                "did": did,
                "did_hex": f"0x{did:04X}",
                "status": "error",
                "supported": False,
                "classification": "exception",
                "negative_response_code": None,
                "negative_response_name": type(exc).__name__,
                "request_hex": request.hex().upper(),
                "response_hex": response_hex,
                "timing_ms": timing_ms,
                "decoded": None,
            }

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

    def _rate_limit_wait(self) -> None:
        if self.config.requests_per_second <= 0:
            return

        interval = 1.0 / self.config.requests_per_second

        with self._rate_lock:
            now_ts = self._now_func()
            wait_for = self._next_allowed_ts - now_ts
            if wait_for > 0:
                self._sleep_func(wait_for)
                now_ts = self._now_func()
            self._next_allowed_ts = now_ts + interval

    def _persist_state(self, state_path: Path, results_by_did: dict[int, dict[str, Any]]) -> None:
        with self._persist_lock:
            payload = {
                "plugin_id": self.metadata.plugin_id,
                "updated_at": datetime.now(UTC).isoformat(),
                "completed_dids": sorted(results_by_did.keys()),
                "results": [results_by_did[did] for did in sorted(results_by_did.keys())],
            }
            state_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def _load_state(self, state_path: Path) -> dict[int, dict[str, Any]]:
        if not state_path.exists():
            return {}

        try:
            payload = json.loads(state_path.read_text(encoding="utf-8"))
            results = payload.get("results", [])
            mapped: dict[int, dict[str, Any]] = {}
            for item in results:
                did = int(item["did"])
                mapped[did] = item
            return mapped
        except Exception:
            # Ignore corrupt persistence state and start fresh.
            return {}

    def _decode_payload(self, did: int, data_bytes: bytes) -> dict[str, Any]:
        decoder = self._did_decoders.get(did)
        if decoder is None:
            return {
                "decoder": "raw_hex",
                "value": data_bytes.hex().upper(),
            }

        try:
            decoded = decoder(data_bytes)
            return {
                "decoder": getattr(decoder, "__name__", "custom_decoder"),
                "value": decoded,
            }
        except Exception as exc:
            return {
                "decoder": getattr(decoder, "__name__", "custom_decoder"),
                "error": type(exc).__name__,
                "value": data_bytes.hex().upper(),
            }

    @staticmethod
    def _classify_negative_status(response_code: int) -> str:
        if response_code in (0x11, 0x31):
            return "unsupported"
        if response_code in (0x13, 0x22, 0x33, 0x78):
            return "conditional"
        return "error"

    @staticmethod
    def _validate_did_value(did: int) -> None:
        if not isinstance(did, int) or not 0x0000 <= did <= 0xFFFF:
            raise ValueError(f"Invalid DID value: {did}")

    @staticmethod
    def _build_summary(results: list[dict[str, Any]]) -> dict[str, Any]:
        supported = sum(1 for item in results if item["status"] == "supported")
        unsupported = sum(1 for item in results if item["status"] == "unsupported")
        conditional = sum(1 for item in results if item["status"] == "conditional")
        errors = sum(1 for item in results if item["status"] == "error")

        timing = [float(item["timing_ms"]) for item in results]
        if timing:
            timing_summary = {
                "samples": len(timing),
                "min_ms": round(min(timing), 3),
                "max_ms": round(max(timing), 3),
                "avg_ms": round(sum(timing) / len(timing), 3),
            }
        else:
            timing_summary = {
                "samples": 0,
                "min_ms": None,
                "max_ms": None,
                "avg_ms": None,
            }

        return {
            "total_scanned": len(results),
            "supported": supported,
            "unsupported": unsupported,
            "conditional": conditional,
            "errors": errors,
            "timing": timing_summary,
        }

    def _write_reports(self, report: dict[str, Any], context: PluginContext) -> tuple[Path, Path]:
        output_dir = self._resolve_output_dir(context)
        output_dir.mkdir(parents=True, exist_ok=True)

        json_path = output_dir / f"{self.config.report_basename}.json"
        html_path = output_dir / f"{self.config.report_basename}.html"

        json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        html_path.write_text(self._build_html(report), encoding="utf-8")

        return json_path, html_path

    def _resolve_output_dir(self, context: PluginContext) -> Path:
        override = context.values.get("output_dir")
        return Path(str(override or self.config.output_dir))

    def _resolve_state_path(self, context: PluginContext) -> Path:
        output_dir = self._resolve_output_dir(context)
        output_dir.mkdir(parents=True, exist_ok=True)

        explicit = context.values.get("state_file")
        if explicit:
            return Path(str(explicit))
        return output_dir / self.config.state_filename

    @staticmethod
    def _build_warnings(summary: dict[str, Any]) -> list[str]:
        warnings: list[str] = []
        if summary["unsupported"] > 0:
            warnings.append(f"Unsupported DIDs discovered: {summary['unsupported']}")
        if summary["errors"] > 0:
            warnings.append(f"DID scan errors captured: {summary['errors']}")
        return warnings

    @staticmethod
    def _build_html(report: dict[str, Any]) -> str:
        summary = report["scan"]["summary"]
        rows: list[str] = []

        for item in report["scan"]["results"]:
            decoded = item.get("decoded")
            decoded_text = "-"
            if isinstance(decoded, dict):
                if "error" in decoded:
                    decoded_text = f"{decoded.get('decoder', 'decoder')}: error {decoded['error']}"
                else:
                    decoded_text = f"{decoded.get('decoder', 'decoder')}: {decoded.get('value')}"

            rows.append(
                "<tr>"
                f"<td>{escape(item['did_hex'])}</td>"
                f"<td>{escape(item['status'])}</td>"
                f"<td>{escape(str(item['negative_response_name'] or '-'))}</td>"
                f"<td>{escape(str(item['timing_ms']))}</td>"
                f"<td>{escape(decoded_text)}</td>"
                "</tr>"
            )

        table_rows = "\n".join(rows)

        return (
            "<!doctype html>\n"
            "<html lang=\"en\">\n"
            "<head>\n"
            "  <meta charset=\"utf-8\">\n"
            "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
            "  <title>UDS DID Enumeration Report</title>\n"
            "  <style>\n"
            "    :root { color-scheme: light; }\n"
            "    body { font-family: 'Segoe UI', Tahoma, sans-serif; margin: 24px; background: #f6f8fb; color: #1f2937; }\n"
            "    .card { background: #ffffff; border: 1px solid #d7dee9; border-radius: 10px; padding: 18px; margin-bottom: 16px; }\n"
            "    h1, h2 { margin: 0 0 10px 0; }\n"
            "    table { width: 100%; border-collapse: collapse; }\n"
            "    th, td { padding: 8px 10px; border-bottom: 1px solid #e5e7eb; text-align: left; }\n"
            "    th { background: #eaf2ff; }\n"
            "  </style>\n"
            "</head>\n"
            "<body>\n"
            "  <div class=\"card\">\n"
            "    <h1>UDS DID Enumeration</h1>\n"
            f"    <p>Generated at: {escape(report['generated_at'])}</p>\n"
            f"    <p>Total: {summary['total_scanned']}, Supported: {summary['supported']}, Unsupported: {summary['unsupported']}, Conditional: {summary['conditional']}, Errors: {summary['errors']}</p>\n"
            "  </div>\n"
            "  <div class=\"card\">\n"
            "    <h2>Results</h2>\n"
            "    <table>\n"
            "      <thead><tr><th>DID</th><th>Status</th><th>Negative Response</th><th>Timing (ms)</th><th>Decoded</th></tr></thead>\n"
            "      <tbody>\n"
            f"{table_rows}\n"
            "      </tbody>\n"
            "    </table>\n"
            "  </div>\n"
            "</body>\n"
            "</html>\n"
        )