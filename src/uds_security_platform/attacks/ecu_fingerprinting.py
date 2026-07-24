"""ECU fingerprinting engine for UDS capability and identifier profiling."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from threading import Thread
from time import perf_counter
from typing import Any, Awaitable, Callable

from uds_security_platform.protocol.uds.constants import UDSServiceId


RequestSender = Callable[[bytes], bytes | Awaitable[bytes]]


@dataclass(slots=True)
class FingerprintProbeRecord:
    """Captured request/response pair used during fingerprint collection."""

    probe_type: str
    target: str
    request_hex: str
    response_hex: str | None
    status: str
    timing_ms: float
    negative_response_code: int | None


@dataclass(slots=True)
class ECUFingerprintProfile:
    """Generated ECU fingerprint profile."""

    fingerprint_id: str
    generated_at: str
    supported_sessions: list[str]
    supported_services: list[str]
    software_identifiers: dict[str, str]
    hardware_identifiers: dict[str, str]
    bootloader_indicators: dict[str, bool | str]
    timing: dict[str, float | int | None]
    probes: list[FingerprintProbeRecord] = field(default_factory=list)


class ECUFingerprintEngine:
    """Collects ECU capabilities and identifiers to build fingerprint profiles."""

    def __init__(
        self,
        request_sender: RequestSender,
        session_types: list[int] | None = None,
        service_ids: list[int] | None = None,
        software_dids: dict[int, str] | None = None,
        hardware_dids: dict[int, str] | None = None,
    ) -> None:
        self.request_sender = request_sender
        self.session_types = session_types or [0x01, 0x03, 0x04, 0x10]
        self.service_ids = service_ids or sorted(int(item) for item in UDSServiceId)
        self.software_dids = software_dids or {
            0xF189: "ecu_software_version",
            0xF195: "supplier_software_version",
            0xF1A0: "odx_reference",
        }
        self.hardware_dids = hardware_dids or {
            0xF18A: "ecu_hardware_number",
            0xF191: "ecu_serial_number",
            0xF187: "spare_part_number",
        }

    def generate_profile(self) -> ECUFingerprintProfile:
        """Run complete fingerprint collection and return normalized profile."""
        probes: list[FingerprintProbeRecord] = []

        supported_sessions = self._probe_sessions(probes)
        supported_services = self._probe_services(probes)
        software_ids = self._read_identifiers(self.software_dids, probes)
        hardware_ids = self._read_identifiers(self.hardware_dids, probes)

        bootloader = self._infer_bootloader_indicators(
            supported_sessions=supported_sessions,
            supported_services=supported_services,
            software_ids=software_ids,
        )

        timing = self._timing_summary(probes)
        signature = {
            "supported_sessions": supported_sessions,
            "supported_services": supported_services,
            "software_identifiers": software_ids,
            "hardware_identifiers": hardware_ids,
            "bootloader_indicators": bootloader,
        }
        fingerprint_id = hashlib.sha256(json.dumps(signature, sort_keys=True).encode("utf-8")).hexdigest()[:16]

        return ECUFingerprintProfile(
            fingerprint_id=fingerprint_id,
            generated_at=datetime.now(UTC).isoformat(),
            supported_sessions=[f"0x{value:02X}" for value in supported_sessions],
            supported_services=[f"0x{value:02X}" for value in supported_services],
            software_identifiers=software_ids,
            hardware_identifiers=hardware_ids,
            bootloader_indicators=bootloader,
            timing=timing,
            probes=probes,
        )

    def _probe_sessions(self, probes: list[FingerprintProbeRecord]) -> list[int]:
        supported: list[int] = []
        for session_type in self.session_types:
            request = bytes([0x10, session_type])
            response, timing_ms, error = self._send_timed(request)
            status, nrc = self._classify_response(expected_positive_sid=0x50, response=response, error=error)

            if status == "supported":
                supported.append(session_type)

            probes.append(
                FingerprintProbeRecord(
                    probe_type="session",
                    target=f"0x{session_type:02X}",
                    request_hex=request.hex().upper(),
                    response_hex=response.hex().upper() if response is not None else None,
                    status=status,
                    timing_ms=timing_ms,
                    negative_response_code=nrc,
                )
            )

        return supported

    def _probe_services(self, probes: list[FingerprintProbeRecord]) -> list[int]:
        supported: list[int] = []
        for service_id in self.service_ids:
            request = bytes([service_id])
            response, timing_ms, error = self._send_timed(request)
            status, nrc = self._classify_service_probe(service_id=service_id, response=response, error=error)

            if status in ("supported", "conditional"):
                supported.append(service_id)

            probes.append(
                FingerprintProbeRecord(
                    probe_type="service",
                    target=f"0x{service_id:02X}",
                    request_hex=request.hex().upper(),
                    response_hex=response.hex().upper() if response is not None else None,
                    status=status,
                    timing_ms=timing_ms,
                    negative_response_code=nrc,
                )
            )

        return supported

    def _read_identifiers(self, did_map: dict[int, str], probes: list[FingerprintProbeRecord]) -> dict[str, str]:
        values: dict[str, str] = {}

        for did, name in did_map.items():
            request = bytes([0x22, (did >> 8) & 0xFF, did & 0xFF])
            response, timing_ms, error = self._send_timed(request)
            status, nrc = self._classify_response(expected_positive_sid=0x62, response=response, error=error)

            decoded = None
            if status == "supported" and response is not None and len(response) >= 4:
                payload = response[3:]
                decoded = self._decode_identifier(payload)
                values[name] = decoded

            probes.append(
                FingerprintProbeRecord(
                    probe_type="identifier",
                    target=f"{name}(0x{did:04X})",
                    request_hex=request.hex().upper(),
                    response_hex=response.hex().upper() if response is not None else None,
                    status=status,
                    timing_ms=timing_ms,
                    negative_response_code=nrc,
                )
            )

        return values

    @staticmethod
    def _infer_bootloader_indicators(
        supported_sessions: list[int],
        supported_services: list[int],
        software_ids: dict[str, str],
    ) -> dict[str, bool | str]:
        programming_session = 0x10 in supported_sessions
        request_download = 0x34 in supported_services
        transfer_data = 0x36 in supported_services
        transfer_exit = 0x37 in supported_services

        software_blob = " ".join(value.lower() for value in software_ids.values())
        software_hint = any(token in software_blob for token in ("boot", "bl", "loader"))

        probable = programming_session and (request_download or transfer_data or transfer_exit)
        confidence = "high" if probable and software_hint else "medium" if probable else "low"

        return {
            "programming_session_supported": programming_session,
            "download_services_supported": request_download and transfer_data and transfer_exit,
            "software_identifier_boot_hint": software_hint,
            "probable_bootloader_present": probable,
            "confidence": confidence,
        }

    @staticmethod
    def _decode_identifier(payload: bytes) -> str:
        text = payload.decode("ascii", errors="ignore").strip("\x00\r\n\t ")
        if text:
            return text
        return payload.hex().upper()

    @staticmethod
    def _classify_response(
        expected_positive_sid: int,
        response: bytes | None,
        error: Exception | None,
    ) -> tuple[str, int | None]:
        if error is not None:
            return "error", None
        if response is None or not response:
            return "error", None

        if response[0] == expected_positive_sid:
            return "supported", None
        if response[0] == 0x7F and len(response) >= 3:
            nrc = response[2]
            if nrc in (0x11, 0x12, 0x31):
                return "unsupported", nrc
            if nrc in (0x13, 0x22, 0x24, 0x33, 0x78):
                return "conditional", nrc
            return "error", nrc

        return "error", None

    @staticmethod
    def _classify_service_probe(
        service_id: int,
        response: bytes | None,
        error: Exception | None,
    ) -> tuple[str, int | None]:
        expected_positive_sid = 0x40 + service_id
        return ECUFingerprintEngine._classify_response(expected_positive_sid, response, error)

    def _send_timed(self, request: bytes) -> tuple[bytes | None, float, Exception | None]:
        started = perf_counter()
        response: bytes | None = None
        error: Exception | None = None
        try:
            result = self.request_sender(request)
            if inspect.isawaitable(result):
                response = self._run_awaitable_blocking(result)
            else:
                response = result
        except Exception as exc:  # pragma: no cover - defensive path
            error = exc

        timing_ms = round((perf_counter() - started) * 1000.0, 3)
        return response, timing_ms, error

    @staticmethod
    def _timing_summary(probes: list[FingerprintProbeRecord]) -> dict[str, float | int | None]:
        timings = [probe.timing_ms for probe in probes]
        if not timings:
            return {"samples": 0, "min_ms": None, "max_ms": None, "avg_ms": None}

        return {
            "samples": len(timings),
            "min_ms": round(min(timings), 3),
            "max_ms": round(max(timings), 3),
            "avg_ms": round(sum(timings) / len(timings), 3),
        }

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
            except Exception as exc:  # pragma: no cover - defensive bridge
                box["error"] = exc
            finally:
                local_loop.close()

        thread = Thread(target=_runner, daemon=True)
        thread.start()
        thread.join()

        if "error" in box:
            raise box["error"]
        return box["result"]


def profile_to_dict(profile: ECUFingerprintProfile) -> dict[str, Any]:
    """Convert profile dataclass to serializable dictionary."""
    return {
        "fingerprint_id": profile.fingerprint_id,
        "generated_at": profile.generated_at,
        "supported_sessions": list(profile.supported_sessions),
        "supported_services": list(profile.supported_services),
        "software_identifiers": dict(profile.software_identifiers),
        "hardware_identifiers": dict(profile.hardware_identifiers),
        "bootloader_indicators": dict(profile.bootloader_indicators),
        "timing": dict(profile.timing),
        "probes": [asdict(item) for item in profile.probes],
    }
