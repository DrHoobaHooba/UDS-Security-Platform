"""Deterministic, read-only virtual ECU at the CAN frame boundary."""

from __future__ import annotations

import time
from collections import deque

from uds_security_platform.config.models import AppConfig, SimulationScenario
from uds_security_platform.core.exceptions import ConfigurationError
from uds_security_platform.protocol.uds.description import UdsDescription
from uds_security_platform.transport.base import TransportFrame, TransportInterface
from uds_security_platform.transport.exceptions import (
    ConnectionStateError,
    FrameFormatError,
)
from uds_security_platform.transport.models import IsoTpChannelConfig


def simulation_did_values(
    config: AppConfig, description: UdsDescription | None,
) -> dict[int, bytes] | None:
    """Resolve explicit values or ODX-generated values without opening a transport."""
    values = config.simulation.decoded_did_values()
    if values is not None and description is not None:
        raise ConfigurationError(
            "simulation.did_values cannot be combined with an ODX/PDX description"
        )
    if description is not None:
        return description.simulation_values(config.assessment.dids)
    return values


class SimulatedEcuTransport(TransportInterface):
    """Small ISO-TP peer for offline assessment, not an ECU conformance model."""

    def __init__(
        self, channel: IsoTpChannelConfig, *, did_values: dict[int, bytes] | None = None,
        dtcs: list[tuple[int, int, int]] | None = None,
        scenarios: list[SimulationScenario] | None = None,
    ) -> None:
        self.channel = channel
        self.connected = False
        self._incoming: deque[tuple[float, TransportFrame]] = deque()
        self._continuations: deque[bytes] = deque()
        self._history: deque[bytes] = deque(maxlen=16)
        self._counts: dict[bytes, int] = {}
        self.scenarios = list(scenarios or [])
        self._scenario_requests = {rule.request for rule in self.scenarios}
        self.dids = (
            {0xF190: b"SIMULATED-ECU-001"} if did_values is None else dict(did_values)
        )
        self.dtcs = [] if dtcs is None else list(dtcs)

    def connect(self) -> None:
        self.connected = True

    def disconnect(self) -> None:
        self.connected = False
        self._incoming.clear()
        self._continuations.clear()
        self._history.clear()
        self._counts.clear()

    def send(self, frame: TransportFrame) -> None:
        if not self.connected:
            raise ConnectionStateError("simulation is not connected")
        if (
            frame.arbitration_id != self.channel.tx_id
            or frame.is_extended_id != self.channel.is_extended_id
        ):
            raise FrameFormatError("simulation target mismatch")
        tx_offset = 0 if self.channel.tx_address is None else 1
        rx_offset = 0 if self.channel.rx_address is None else 1
        if self.channel.tx_address is not None and (
            not frame.payload or frame.payload[0] != self.channel.tx_address
        ):
            raise FrameFormatError("simulation transmit address mismatch")
        if len(frame.payload) >= tx_offset + 3 and frame.payload[tx_offset] == 0x30:
            count = frame.payload[tx_offset + 1] or len(self._continuations)
            for _ in range(min(count, len(self._continuations))):
                self._enqueue(self._continuations.popleft())
            return
        if len(frame.payload) <= tx_offset or frame.payload[tx_offset] >> 4 != 0:
            raise FrameFormatError("simulation accepts single-frame requests only")
        length = frame.payload[tx_offset] & 0x0F
        request = frame.payload[tx_offset + 1 : tx_offset + 1 + length]
        if not request or length > 7 - tx_offset or len(request) != length:
            raise FrameFormatError("invalid simulated request")
        override, response, delay_s = self._scenario(request)
        if override and response is None:
            return
        if override:
            assert response is not None
        elif request[0] == 0x22:
            if len(request) != 3:
                response = b"\x7f\x22\x13"
            else:
                did = int.from_bytes(request[1:3], "big")
                value = self.dids.get(did)
                response = (
                    b"\x62" + request[1:3] + value
                    if value is not None
                    else b"\x7f\x22\x31"
                )
        elif request[0] == 0x24:
            if len(request) != 3:
                response = b"\x7f\x24\x13"
            else:
                did = int.from_bytes(request[1:3], "big")
                response = (
                    b"\x64" + request[1:3] + b"\x00"
                    if did in self.dids
                    else b"\x7f\x24\x31"
                )
        elif request[0] == 0x19:
            subfunction = request[1] if len(request) > 1 else 0
            valid_shapes = {
                0x01: len(request) == 3,
                0x02: len(request) == 3,
                0x07: len(request) == 4,
                0x0A: len(request) == 2,
            }
            if subfunction not in valid_shapes:
                response = b"\x7f\x19\x12"
            elif not valid_shapes[subfunction]:
                response = b"\x7f\x19\x13"
            else:
                response = bytes([0x59, subfunction, 0xFF])
                selected = self.dtcs
                if subfunction in (0x01, 0x02):
                    selected = [item for item in selected if item[1] & request[2]]
                elif subfunction == 0x07:
                    selected = [
                        item for item in selected
                        if item[2] & request[2] and item[1] & request[3]
                    ]
                if subfunction in (0x01, 0x07):
                    response += b"\x01" + len(selected).to_bytes(2, "big")
                else:
                    response += b"".join(
                        code.to_bytes(3, "big") + bytes([status])
                        for code, status, _ in selected
                    )
        elif request == b"\x3e\x80":
            return
        elif request == b"\x3e\x00":
            response = b"\x7e\x00"
        else:
            response = bytes([0x7F, request[0], 0x11])
        if len(response) <= 7 - rx_offset:
            self._enqueue(bytes([len(response)]) + response, delay_s=delay_s)
        else:
            self._enqueue(
                bytes([0x10 | (len(response) >> 8), len(response) & 0xFF])
                + response[:6 - rx_offset],
                delay_s=delay_s,
            )
            self._continuations = deque(
                bytes([0x20 | (index & 0x0F)])
                + response[offset : offset + 7 - rx_offset]
                for index, offset in enumerate(
                    range(6 - rx_offset, len(response), 7 - rx_offset), start=1
                )
            )

    def _scenario(self, request: bytes) -> tuple[bool, bytes | None, float]:
        history = tuple(self._history)
        self._history.append(request)
        if request not in self._scenario_requests:
            return False, None, 0.0
        count = self._counts.get(request, 0) + 1
        self._counts[request] = count
        for rule in self.scenarios:
            if (
                rule.request != request
                or (rule.occurrence is not None and rule.occurrence != count)
                or (rule.after and history[-len(rule.after):] != rule.after)
            ):
                continue
            return rule.action != "delay", rule.response, rule.delay_ms / 1000.0
        return False, None, 0.0

    def _enqueue(self, payload: bytes, *, delay_s: float = 0.0) -> None:
        self._incoming.append(
            (time.monotonic() + delay_s, TransportFrame(
                self.channel.rx_id,
                (
                    (b"" if self.channel.rx_address is None else bytes([self.channel.rx_address]))
                    + payload
                ).ljust(8, b"\x00"),
                self.channel.is_extended_id,
            ))
        )

    def receive(self, timeout_s: float) -> TransportFrame | None:
        if not self.connected:
            raise ConnectionStateError("simulation is not connected")
        if self._incoming:
            ready_at, frame = self._incoming[0]
            remaining = max(0.0, ready_at - time.monotonic())
            if remaining <= timeout_s:
                if remaining:
                    time.sleep(remaining)
                self._incoming.popleft()
                return frame
        if timeout_s > 0:
            time.sleep(timeout_s)
        return None
