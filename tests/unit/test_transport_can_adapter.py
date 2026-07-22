"""Unit tests for python-can transport adapter."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from uds_security_platform.transport.base import TransportFrame
from uds_security_platform.transport.can.adapter import PythonCanTransport
from uds_security_platform.transport.exceptions import ConnectionStateError, TransportConfigurationError
from uds_security_platform.transport.models import CanConnectionConfig


@dataclass
class _FakeCanMessage:
    arbitration_id: int
    data: bytes
    is_extended_id: bool = False
    timestamp: float | None = None


class _FakeBus:
    def __init__(self) -> None:
        self.sent: list[_FakeCanMessage] = []
        self.to_receive: list[_FakeCanMessage] = []
        self.closed = False

    def send(self, msg: _FakeCanMessage, timeout: float | None = None) -> None:
        self.sent.append(msg)

    def recv(self, timeout: float | None = None) -> _FakeCanMessage | None:
        if not self.to_receive:
            return None
        return self.to_receive.pop(0)

    def shutdown(self) -> None:
        self.closed = True


def test_can_adapter_rejects_unsupported_interface() -> None:
    with pytest.raises(TransportConfigurationError):
        PythonCanTransport(CanConnectionConfig(interface="unknown", channel="x", bitrate=500000))


def test_can_adapter_send_receive_roundtrip() -> None:
    fake_bus = _FakeBus()

    def bus_factory(**_: object) -> _FakeBus:
        return fake_bus

    transport = PythonCanTransport(
        CanConnectionConfig(interface="socketcan", channel="can0", bitrate=500000),
        bus_factory=bus_factory,
    )
    transport.connect()

    tx_frame = TransportFrame(arbitration_id=0x123, payload=b"\x01\x02\x03")
    transport.send(tx_frame)
    assert len(fake_bus.sent) == 1
    assert fake_bus.sent[0].arbitration_id == 0x123

    fake_bus.to_receive.append(_FakeCanMessage(arbitration_id=0x456, data=b"\xAA\xBB"))
    rx_frame = transport.receive(timeout_s=0.1)
    assert rx_frame is not None
    assert rx_frame.arbitration_id == 0x456
    assert rx_frame.payload == b"\xAA\xBB"

    transport.disconnect()
    assert fake_bus.closed is True


def test_can_adapter_send_without_connect_raises() -> None:
    transport = PythonCanTransport(
        CanConnectionConfig(interface="socketcan", channel="can0", bitrate=500000),
        bus_factory=lambda **_: _FakeBus(),
    )
    with pytest.raises(ConnectionStateError):
        transport.send(TransportFrame(arbitration_id=0x111, payload=b"\x00"))
