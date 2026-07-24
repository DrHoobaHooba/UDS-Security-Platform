"""Advanced ECU reconnaissance: DID, routine, service, and privilege mapping."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from time import perf_counter
from typing import Any, Callable, Awaitable


RequestSender = Callable[[bytes], bytes | Awaitable[bytes]]


@dataclass
class DiscoveredDID:
    """A discovered Data Identifier."""
    did: int
    session: int
    readable: bool
    writable: bool
    response_hex: str | None
    data_length: int | None
    timing_ms: float


@dataclass
class DiscoveredRoutine:
    """A discovered Routine Control identifier."""
    routine_id: int
    session: int
    start_supported: bool
    stop_supported: bool
    results_supported: bool
    timing_ms: float


@dataclass
class ECUCapabilityMap:
    """Full map of ECU capabilities discovered through enumeration."""
    target_id: str = "unknown"
    scan_timestamp: str = ""
    sessions: list[int] = field(default_factory=list)
    services: dict[int, list[int]] = field(default_factory=dict)  # {session: [service_ids]}
    dids: list[DiscoveredDID] = field(default_factory=list)
    routines: list[DiscoveredRoutine] = field(default_factory=list)
    security_levels: list[int] = field(default_factory=list)
    memory_access_supported: bool = False
    download_supported: bool = False
    programming_session_accessible: bool = False
    extended_session_accessible: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_id": self.target_id,
            "scan_timestamp": self.scan_timestamp,
            "sessions": [f"0x{s:02X}" for s in self.sessions],
            "services_per_session": {
                f"0x{sess:02X}": [f"0x{s:02X}" for s in svcs]
                for sess, svcs in self.services.items()
            },
            "did_count": len(self.dids),
            "readable_dids": [
                {"did": f"0x{d.did:04X}", "length": d.data_length, "session": f"0x{d.session:02X}"}
                for d in self.dids if d.readable
            ],
            "writable_dids": [
                {"did": f"0x{d.did:04X}", "session": f"0x{d.session:02X}"}
                for d in self.dids if d.writable
            ],
            "routine_count": len(self.routines),
            "routines": [
                {"routine_id": f"0x{r.routine_id:04X}", "session": f"0x{r.session:02X}"}
                for r in self.routines
            ],
            "security_levels": [f"0x{lvl:02X}" for lvl in self.security_levels],
            "memory_access_supported": self.memory_access_supported,
            "download_supported": self.download_supported,
            "programming_session_accessible": self.programming_session_accessible,
            "extended_session_accessible": self.extended_session_accessible,
            "attack_surface_score": self._compute_attack_surface_score(),
        }

    def _compute_attack_surface_score(self) -> int:
        """Compute a 0–100 attack surface score based on discovered capabilities."""
        score = 0
        score += min(len(self.dids) // 5, 20)
        score += min(len(self.routines) // 2, 20)
        score += len(self.security_levels) * 5
        if self.download_supported:
            score += 20
        if self.programming_session_accessible:
            score += 15
        if any(d.writable for d in self.dids):
            score += 10
        if self.memory_access_supported:
            score += 10
        return min(score, 100)


def _send(sender: RequestSender, payload: bytes) -> tuple[bytes | None, float, Exception | None]:
    """Synchronous send helper."""
    import asyncio
    import inspect
    from threading import Thread

    start = perf_counter()
    response = None
    error = None
    try:
        raw = sender(payload)
        if inspect.isawaitable(raw):
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                raw = asyncio.run(raw)
            else:
                box: dict[str, Any] = {}
                def _runner() -> None:
                    loop = asyncio.new_event_loop()
                    try:
                        box["result"] = loop.run_until_complete(raw)
                    except Exception as exc:
                        box["error"] = exc
                    finally:
                        loop.close()
                t = Thread(target=_runner, daemon=True)
                t.start()
                t.join()
                raw = box.get("result")
        response = raw
    except Exception as exc:
        error = exc
    return response, round((perf_counter() - start) * 1000.0, 3), error


class DIDEnumerator:
    """Enumerate readable and writable DIDs by probing RDBI/WDBI services."""

    def __init__(
        self,
        sender: RequestSender,
        session: int = 0x03,
        did_start: int = 0x0000,
        did_end: int = 0x00FF,
        inter_request_delay_ms: float = 10.0,
    ) -> None:
        self._sender = sender
        self._session = session
        self._did_start = did_start
        self._did_end = did_end
        self._delay = inter_request_delay_ms / 1000.0

    def enumerate(self) -> list[DiscoveredDID]:
        results: list[DiscoveredDID] = []
        for did in range(self._did_start, self._did_end + 1):
            did_high = (did >> 8) & 0xFF
            did_low = did & 0xFF

            # ReadDataByIdentifier
            request = bytes([0x22, did_high, did_low])
            response, timing_ms, error = _send(self._sender, request)

            readable = False
            writable = False
            response_hex = None
            data_length = None

            if error is None and response:
                if response[0] == 0x62:  # Positive RDBI response
                    readable = True
                    response_hex = response.hex().upper()
                    # Response: 0x62 + DID (2 bytes) + data
                    data_length = max(0, len(response) - 3)
                elif response[0] == 0x7F:
                    nrc = response[2] if len(response) >= 3 else None
                    if nrc not in (0x11, 0x31):
                        # Service exists but has other condition
                        response_hex = response.hex().upper()

            # Check write capability with a zero-length write probe
            write_request = bytes([0x2E, did_high, did_low])
            write_response, _, write_error = _send(self._sender, write_request)
            if write_error is None and write_response:
                if write_response[0] == 0x7F:
                    nrc = write_response[2] if len(write_response) >= 3 else None
                    # NRC 0x13 (wrong length) means service understood the request
                    if nrc in (0x13, 0x22):
                        writable = True
                elif write_response[0] == 0x6E:
                    writable = True

            if readable or response_hex or writable:
                results.append(DiscoveredDID(
                    did=did,
                    session=self._session,
                    readable=readable,
                    writable=writable,
                    response_hex=response_hex,
                    data_length=data_length,
                    timing_ms=timing_ms,
                ))

            if self._delay > 0:
                time.sleep(self._delay)

        return results


class RoutineEnumerator:
    """Enumerate supported RoutineControl identifiers."""

    def __init__(
        self,
        sender: RequestSender,
        session: int = 0x03,
        routine_start: int = 0x0000,
        routine_end: int = 0x00FF,
        inter_request_delay_ms: float = 15.0,
    ) -> None:
        self._sender = sender
        self._session = session
        self._routine_start = routine_start
        self._routine_end = routine_end
        self._delay = inter_request_delay_ms / 1000.0

    def enumerate(self) -> list[DiscoveredRoutine]:
        results: list[DiscoveredRoutine] = []

        for rid in range(self._routine_start, self._routine_end + 1):
            rid_high = (rid >> 8) & 0xFF
            rid_low = rid & 0xFF

            start_req = bytes([0x31, 0x01, rid_high, rid_low])
            response, timing_ms, error = _send(self._sender, start_req)

            start_ok = False
            stop_ok = False
            results_ok = False

            if error is None and response:
                if response[0] == 0x71:
                    start_ok = True
                elif response[0] == 0x7F:
                    nrc = response[2] if len(response) >= 3 else None
                    if nrc not in (0x11, 0x31):
                        start_ok = False  # Exists but conditions not met

                if start_ok:
                    # Probe stop and results
                    stop_resp, _, _ = _send(self._sender, bytes([0x31, 0x02, rid_high, rid_low]))
                    if stop_resp and stop_resp[0] in (0x71, 0x7F):
                        stop_ok = stop_resp[0] == 0x71

                    res_resp, _, _ = _send(self._sender, bytes([0x31, 0x03, rid_high, rid_low]))
                    if res_resp and res_resp[0] == 0x71:
                        results_ok = True

                if start_ok or (response[0] == 0x7F and response[2] not in (0x11, 0x31)):
                    results.append(DiscoveredRoutine(
                        routine_id=rid,
                        session=self._session,
                        start_supported=start_ok,
                        stop_supported=stop_ok,
                        results_supported=results_ok,
                        timing_ms=timing_ms,
                    ))

            if self._delay > 0:
                time.sleep(self._delay)

        return results


class ECURecon:
    """Full ECU reconnaissance orchestrator."""

    def __init__(
        self,
        sender: RequestSender,
        target_id: str = "unknown",
        did_scan_range: tuple[int, int] = (0x0000, 0x00FF),
        routine_scan_range: tuple[int, int] = (0x0000, 0x00FF),
        inter_request_delay_ms: float = 10.0,
    ) -> None:
        self._sender = sender
        self._target_id = target_id
        self._did_range = did_scan_range
        self._routine_range = routine_scan_range
        self._delay_ms = inter_request_delay_ms

    def run(self, sessions: list[int] | None = None) -> ECUCapabilityMap:
        """Execute full reconnaissance and return capability map."""
        from datetime import UTC, datetime

        capability_map = ECUCapabilityMap(
            target_id=self._target_id,
            scan_timestamp=datetime.now(UTC).isoformat(),
        )

        probe_sessions = sessions or [0x01, 0x02, 0x03]
        capability_map.sessions = probe_sessions

        for session in probe_sessions:
            # Establish session
            _send(self._sender, bytes([0x10, session]))
            time.sleep(0.1)

            if session == 0x02:
                capability_map.programming_session_accessible = True
            if session == 0x03:
                capability_map.extended_session_accessible = True

            # Service availability
            available_services = []
            for sid in [0x10, 0x11, 0x22, 0x27, 0x28, 0x2E, 0x31, 0x34, 0x36, 0x37, 0x3D, 0x3E]:
                resp, _, err = _send(self._sender, bytes([sid]))
                if err is None and resp:
                    if resp[0] == 0x7F and len(resp) >= 3:
                        if resp[2] not in (0x11,):
                            available_services.append(sid)
                    elif resp[0] >= 0x40:
                        available_services.append(sid)

                    if sid == 0x34:
                        capability_map.download_supported = True
                    if sid in (0x23, 0x3D):
                        capability_map.memory_access_supported = True

            capability_map.services[session] = available_services

            # DID enumeration (only in extended session for discovery)
            if session == 0x03:
                enumerator = DIDEnumerator(
                    self._sender,
                    session=session,
                    did_start=self._did_range[0],
                    did_end=self._did_range[1],
                    inter_request_delay_ms=self._delay_ms,
                )
                capability_map.dids.extend(enumerator.enumerate())

            # Routine enumeration
            if session in (0x02, 0x03):
                routine_enum = RoutineEnumerator(
                    self._sender,
                    session=session,
                    routine_start=self._routine_range[0],
                    routine_end=self._routine_range[1],
                    inter_request_delay_ms=self._delay_ms,
                )
                capability_map.routines.extend(routine_enum.enumerate())

            # Return to default session
            _send(self._sender, bytes([0x10, 0x01]))
            time.sleep(0.1)

        return capability_map
