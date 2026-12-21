"""Deterministic, read-only virtual ECU at the CAN frame boundary."""

from __future__ import annotations

import time
from collections import deque

from uds_security_platform.config.models import AppConfig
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
    ) -> None:
        self.channel = channel
        self.connected = False
        self._incoming: deque[TransportFrame] = deque()
        self._continuations: deque[bytes] = deque()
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
        if request[0] == 0x22:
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
            self._enqueue(bytes([len(response)]) + response)
        else:
            self._enqueue(
                bytes([0x10 | (len(response) >> 8), len(response) & 0xFF])
                + response[:6 - rx_offset]
            )
            self._continuations = deque(
                bytes([0x20 | (index & 0x0F)])
                + response[offset : offset + 7 - rx_offset]
                for index, offset in enumerate(
                    range(6 - rx_offset, len(response), 7 - rx_offset), start=1
                )
            )

    def _enqueue(self, payload: bytes) -> None:
        self._incoming.append(
            TransportFrame(
                self.channel.rx_id,
                (
                    (b"" if self.channel.rx_address is None else bytes([self.channel.rx_address]))
                    + payload
                ).ljust(8, b"\x00"),
                self.channel.is_extended_id,
            )
        )

    def receive(self, timeout_s: float) -> TransportFrame | None:
        if not self.connected:
            raise ConnectionStateError("simulation is not connected")
        if self._incoming:
            return self._incoming.popleft()
        if timeout_s > 0:
            time.sleep(timeout_s)
        return None
