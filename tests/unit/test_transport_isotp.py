"""Unit tests for ISO-TP segmentation and reassembly implementation."""

from __future__ import annotations

from collections import deque

import pytest

from uds_security_platform.transport.base import TransportFrame, TransportInterface
from uds_security_platform.transport.exceptions import IsoTpTimeoutError
from uds_security_platform.transport.isotp.transport import IsoTpTransport
from uds_security_platform.transport.models import IsoTpChannelConfig


class _FakeTransport(TransportInterface):
    def __init__(self) -> None:
        self.sent: list[TransportFrame] = []
        self.incoming: deque[TransportFrame] = deque()

    def connect(self) -> None:
        return None

    def disconnect(self) -> None:
        return None

    def send(self, frame: TransportFrame) -> None:
        self.sent.append(frame)

    def receive(self, timeout_s: float) -> TransportFrame | None:
        if not self.incoming:
            return None
        return self.incoming.popleft()


def test_isotp_send_single_frame() -> None:
    transport = _FakeTransport()
    isotp = IsoTpTransport(transport)
    channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708)

    isotp.send_payload(channel, b"\xDE\xAD\xBE")

    assert len(transport.sent) == 1
    sent = transport.sent[0]
    assert sent.arbitration_id == 0x700
    assert sent.payload[0] == 0x03
    assert sent.payload[1:4] == b"\xDE\xAD\xBE"


def test_isotp_send_multiframe_requires_flow_control() -> None:
    transport = _FakeTransport()
    isotp = IsoTpTransport(transport)
    channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708, timeout_s=0.1)

    transport.incoming.append(TransportFrame(arbitration_id=0x708, payload=bytes([0x30, 0x00, 0x00, 0, 0, 0, 0, 0])))
    payload = bytes(range(20))
    isotp.send_payload(channel, payload)

    # First frame + 2 consecutive frames
    assert len(transport.sent) == 3
    assert (transport.sent[0].payload[0] >> 4) == 0x1
    assert (transport.sent[1].payload[0] >> 4) == 0x2


def test_isotp_receive_multiframe_reassembles() -> None:
    transport = _FakeTransport()
    isotp = IsoTpTransport(transport)
    channel = IsoTpChannelConfig(tx_id=0x600, rx_id=0x650)

    # First frame length 10, first 6 bytes
    transport.incoming.append(TransportFrame(arbitration_id=0x650, payload=bytes([0x10, 0x0A, 1, 2, 3, 4, 5, 6])))
    transport.incoming.append(TransportFrame(arbitration_id=0x650, payload=bytes([0x21, 7, 8, 9, 10, 0, 0, 0])))

    data = isotp.receive_payload(channel, timeout_s=0.2)
    assert data == bytes([1, 2, 3, 4, 5, 6, 7, 8, 9, 10])

    # FC must be sent by receiver
    assert len(transport.sent) == 1
    assert transport.sent[0].arbitration_id == 0x600
    assert transport.sent[0].payload[0] == 0x30


def test_isotp_send_multiframe_timeout_without_fc() -> None:
    transport = _FakeTransport()
    isotp = IsoTpTransport(transport)
    channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708, timeout_s=0.01)

    with pytest.raises(IsoTpTimeoutError):
        isotp.send_payload(channel, bytes(range(16)))
