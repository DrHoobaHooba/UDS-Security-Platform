"""Unit tests for connection and channel managers plus tx/rx wrappers."""

from __future__ import annotations

from collections import deque

import pytest

from uds_security_platform.transport.base import TransportFrame, TransportInterface
from uds_security_platform.transport.channel_manager import ChannelManager
from uds_security_platform.transport.connection_manager import ConnectionManager
from uds_security_platform.transport.exceptions import ChannelAlreadyExistsError, ChannelNotFoundError
from uds_security_platform.transport.isotp.transport import IsoTpTransport
from uds_security_platform.transport.models import IsoTpChannelConfig
from uds_security_platform.transport.receiver import MessageReceiver
from uds_security_platform.transport.transmitter import MessageTransmitter


class _FakeTransport(TransportInterface):
    def __init__(self) -> None:
        self.connected = False
        self.sent: list[TransportFrame] = []
        self.rx: deque[TransportFrame] = deque()

    def connect(self) -> None:
        self.connected = True

    def disconnect(self) -> None:
        self.connected = False

    def send(self, frame: TransportFrame) -> None:
        self.sent.append(frame)

    def receive(self, timeout_s: float) -> TransportFrame | None:
        if not self.rx:
            return None
        return self.rx.popleft()


def test_connection_manager_lifecycle() -> None:
    transport = _FakeTransport()
    manager = ConnectionManager(transport)

    manager.open()
    assert manager.is_connected is True
    assert transport.connected is True

    manager.close()
    assert manager.is_connected is False
    assert transport.connected is False


def test_channel_manager_create_get_remove() -> None:
    base_transport = _FakeTransport()
    isotp = IsoTpTransport(base_transport)
    manager = ChannelManager(isotp)
    config = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708)

    channel = manager.create_channel("ecu", config)
    assert manager.get_channel("ecu") is channel

    with pytest.raises(ChannelAlreadyExistsError):
        manager.create_channel("ecu", config)

    manager.remove_channel("ecu")
    with pytest.raises(ChannelNotFoundError):
        manager.get_channel("ecu")


def test_transmitter_receiver_with_channel() -> None:
    base_transport = _FakeTransport()
    isotp = IsoTpTransport(base_transport)
    channels = ChannelManager(isotp)
    channels.create_channel("ecu", IsoTpChannelConfig(tx_id=0x600, rx_id=0x650))

    tx = MessageTransmitter(channels)
    rx = MessageReceiver(channels)

    tx.send("ecu", b"\x12\x34")
    assert len(base_transport.sent) == 1
    assert base_transport.sent[0].arbitration_id == 0x600

    base_transport.rx.append(TransportFrame(arbitration_id=0x650, payload=bytes([0x02, 0xAB, 0xCD])))
    payload = rx.receive("ecu", timeout_s=0.2)
    assert payload == b"\xAB\xCD"
