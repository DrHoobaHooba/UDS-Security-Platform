"""Session transition discovery and hidden state identification."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from time import perf_counter
from typing import Any, Callable, Awaitable

from .model import ECUStateGraph, SecurityNode, SessionNode, TransitionEdge


RequestSender = Callable[[bytes], bytes | Awaitable[bytes]]


@dataclass
class DiscoveryConfig:
    """Configuration for session and state discovery."""

    session_range: tuple[int, int] = (0x01, 0x7F)
    security_level_range: tuple[int, int] = (0x01, 0x3F)
    inter_request_delay_ms: float = 20.0
    probe_services: list[int] = field(default_factory=lambda: [
        0x10, 0x11, 0x22, 0x27, 0x28, 0x2E, 0x31, 0x34, 0x36, 0x37, 0x3E,
    ])
    probe_subfunctions: bool = True
    subfunction_range: tuple[int, int] = (0x00, 0x1F)
    timeout_s: float = 1.0


class SessionDiscovery:
    """Discover valid session types and transitions by probing the ECU."""

    # Known standard sessions
    _STANDARD_SESSIONS = {
        0x01: "DefaultSession",
        0x02: "ProgrammingSession",
        0x03: "ExtendedDiagnosticSession",
        0x04: "SafetySystemDiagnosticSession",
    }

    def __init__(self, sender: RequestSender, config: DiscoveryConfig | None = None) -> None:
        self._sender = sender
        self._config = config or DiscoveryConfig()

    def discover_sessions(self) -> dict[int, dict[str, Any]]:
        """Probe all session IDs and return those that got a positive or conditional response."""
        discovered: dict[int, dict[str, Any]] = {}
        start, end = self._config.session_range

        for session in range(start, end + 1):
            request = bytes([0x10, session])
            response, timing_ms, error = self._send_timed(request)

            if error is None and response:
                if response[0] == 0x50:
                    label = self._STANDARD_SESSIONS.get(session, f"OEM-Session-0x{session:02X}")
                    discovered[session] = {
                        "session_id": session,
                        "label": label,
                        "positive": True,
                        "timing_ms": timing_ms,
                        "response_hex": response.hex().upper(),
                    }
                elif response[0] == 0x7F:
                    nrc = response[2] if len(response) >= 3 else None
                    if nrc not in (0x11, 0x12):
                        # Exists but has preconditions
                        discovered[session] = {
                            "session_id": session,
                            "label": f"Conditional-0x{session:02X}",
                            "positive": False,
                            "nrc": nrc,
                            "timing_ms": timing_ms,
                        }

            if self._config.inter_request_delay_ms > 0:
                time.sleep(self._config.inter_request_delay_ms / 1000.0)

        return discovered

    def discover_transitions(self, known_sessions: list[int]) -> list[TransitionEdge]:
        """Test all session-to-session transitions to build the transition graph."""
        edges: list[TransitionEdge] = []

        for from_session in known_sessions:
            # First, establish the from_session
            self._send_timed(bytes([0x10, from_session]))
            time.sleep(self._config.inter_request_delay_ms / 1000.0)

            for to_session in known_sessions:
                if from_session == to_session:
                    continue

                request = bytes([0x10, to_session])
                response, timing_ms, error = self._send_timed(request)

                confirmed = (
                    error is None
                    and response is not None
                    and response[0] == 0x50
                )

                edges.append(TransitionEdge(
                    from_session=from_session,
                    to_session=to_session,
                    service_id=0x10,
                    subfunction=to_session,
                    confirmed=confirmed,
                    response_code=response[0] if response else None,
                    timing_ms=timing_ms,
                ))

                # Return to from_session
                self._send_timed(bytes([0x10, from_session]))
                time.sleep(self._config.inter_request_delay_ms / 1000.0)

        return edges

    def _send_timed(self, payload: bytes) -> tuple[bytes | None, float, Exception | None]:
        import asyncio, inspect
        from threading import Thread
        start = perf_counter()
        response = None
        error = None
        try:
            raw = self._sender(payload)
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
                    raw = box.get("result", None)
            response = raw
        except Exception as exc:
            error = exc
        timing_ms = round((perf_counter() - start) * 1000.0, 3)
        return response, timing_ms, error


class SecurityLevelDiscovery:
    """Discover active SecurityAccess levels by probing seed requests."""

    def __init__(self, sender: RequestSender, config: DiscoveryConfig | None = None) -> None:
        self._sender = sender
        self._config = config or DiscoveryConfig()

    def discover_security_levels(
        self,
        session_context: int = 0x03,
    ) -> list[SecurityNode]:
        """Probe all odd subfunctions (seed requests) for 0x27 service."""
        discovered: list[SecurityNode] = []
        start_level, end_level = self._config.security_level_range

        # Establish extended session first
        self._sender(bytes([0x10, session_context]))
        time.sleep(self._config.inter_request_delay_ms / 1000.0)

        for level in range(start_level, end_level + 1):
            seed_sub = (level * 2) - 1
            if seed_sub > 0xFF:
                break

            request = bytes([0x27, seed_sub])
            timings: list[float] = []

            # Probe twice to check timing consistency
            for _ in range(3):
                response, timing_ms, error = self._send_timed(request)
                timings.append(timing_ms)
                time.sleep(self._config.inter_request_delay_ms / 1000.0)

            if response is None:
                continue

            if response[0] == 0x67:
                # Positive: seed returned
                mean_timing = sum(timings) / len(timings)
                discovered.append(SecurityNode(
                    level=level,
                    seed_subfunction=seed_sub,
                    key_subfunction=level * 2,
                    label=f"SecurityLevel-0x{level:02X}",
                    required_session=session_context,
                    timing_ms_mean=round(mean_timing, 3),
                ))
            elif response[0] == 0x7F:
                nrc = response[2] if len(response) >= 3 else None
                if nrc not in (0x11, 0x12):
                    # Service exists but has preconditions
                    discovered.append(SecurityNode(
                        level=level,
                        seed_subfunction=seed_sub,
                        key_subfunction=level * 2,
                        label=f"SecurityLevel-0x{level:02X}-Conditional",
                        required_session=None,
                    ))

        return discovered

    def _send_timed(self, payload: bytes) -> tuple[bytes | None, float, Exception | None]:
        start = perf_counter()
        response = None
        error = None
        try:
            response = self._sender(payload)
        except Exception as exc:
            error = exc
        return response, round((perf_counter() - start) * 1000.0, 3), error


class ServiceAvailabilityMapper:
    """Map which services are available in each session."""

    def __init__(self, sender: RequestSender, config: DiscoveryConfig | None = None) -> None:
        self._sender = sender
        self._config = config or DiscoveryConfig()

    def map_session(self, session_id: int) -> dict[int, list[int]]:
        """Return {service_id: [supported_subfunctions]} for a session."""
        # Establish the session
        self._sender(bytes([0x10, session_id]))
        time.sleep(0.05)

        available: dict[int, list[int]] = {}

        for service_id in self._config.probe_services:
            response, _, error = self._send_timed(bytes([service_id]))

            if error is not None:
                continue

            if response is None:
                continue

            if response[0] == 0x7F and len(response) >= 3:
                nrc = response[2]
                if nrc == 0x11:  # serviceNotSupported
                    continue
                # Other NRCs mean service exists
                available[service_id] = []
            elif response[0] >= 0x40:
                available[service_id] = []

            # Probe subfunctions if enabled
            if self._config.probe_subfunctions and service_id in available:
                supported_subs = self._probe_subfunctions(service_id)
                available[service_id] = supported_subs

            if self._config.inter_request_delay_ms > 0:
                time.sleep(self._config.inter_request_delay_ms / 1000.0)

        return available

    def _probe_subfunctions(self, service_id: int) -> list[int]:
        supported = []
        start, end = self._config.subfunction_range
        for sub in range(start, end + 1):
            response, _, error = self._send_timed(bytes([service_id, sub]))
            if error is None and response and response[0] != 0x7F:
                supported.append(sub)
            elif response and response[0] == 0x7F and len(response) >= 3:
                if response[2] not in (0x11, 0x12):
                    supported.append(sub)
        return supported

    def _send_timed(self, payload: bytes) -> tuple[bytes | None, float, Exception | None]:
        start = perf_counter()
        response = None
        error = None
        try:
            response = self._sender(payload)
        except Exception as exc:
            error = exc
        return response, round((perf_counter() - start) * 1000.0, 3), error


class ECUStateDiscovery:
    """Orchestrates full ECU state graph construction through automated probing."""

    def __init__(self, sender: RequestSender, config: DiscoveryConfig | None = None) -> None:
        self._sender = sender
        self._config = config or DiscoveryConfig()
        self._session_disc = SessionDiscovery(sender, config)
        self._security_disc = SecurityLevelDiscovery(sender, config)
        self._service_mapper = ServiceAvailabilityMapper(sender, config)

    def build_state_graph(self) -> ECUStateGraph:
        """Run full discovery and construct the ECU state graph."""
        graph = ECUStateGraph()

        # 1. Discover sessions
        session_data = self._session_disc.discover_sessions()
        for sid, data in session_data.items():
            graph.add_session(SessionNode(
                session_id=sid,
                label=data["label"],
                is_oem_specific=sid >= 0x40,
            ))

        known_sessions = list(session_data.keys())
        if not known_sessions:
            known_sessions = [0x01]

        # 2. Discover session transitions
        transitions = self._session_disc.discover_transitions(known_sessions)
        for edge in transitions:
            graph.add_transition(edge)

        # 3. Discover security levels (in extended session)
        if 0x03 in session_data:
            security_levels = self._security_disc.discover_security_levels(0x03)
        else:
            security_levels = self._security_disc.discover_security_levels(0x01)

        for node in security_levels:
            graph.add_security_level(node)

        # 4. Map service availability per session
        for session_id in known_sessions:
            availability = self._service_mapper.map_session(session_id)
            for service_id, subfunctions in availability.items():
                graph.record_service_availability(session_id, service_id, subfunctions)

        return graph
