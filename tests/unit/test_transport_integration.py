"""Integration tests for transport layer components."""

from __future__ import annotations

from collections import deque
from typing import Any

import pytest

from uds_security_platform.transport.base import TransportFrame, TransportInterface
from uds_security_platform.transport.can.adapter import PythonCanTransport
from uds_security_platform.transport.channel_manager import ChannelManager
from uds_security_platform.transport.connection_manager import ConnectionManager
from uds_security_platform.transport.exceptions import (
    ChannelAlreadyExistsError,
    ChannelNotFoundError,
    ConnectionStateError,
    IsoTpTimeoutError,
    ReceiveError,
    TransmitError,
    TransportConfigurationError,
)
from uds_security_platform.transport.frame_logger import FrameLogger
from uds_security_platform.transport.isotp.transport import IsoTpTransport
from uds_security_platform.transport.models import CanConnectionConfig, IsoTpChannelConfig
from uds_security_platform.transport.receiver import MessageReceiver
from uds_security_platform.transport.transmitter import MessageTransmitter


class _MockBus:
    """Mock python-can Bus for integration testing."""

    def __init__(self) -> None:
        self.sent: list[Any] = []
        self.to_receive: deque[Any] = deque()
        self.should_fail_send = False
        self.should_fail_recv = False
        self.closed = False

    def send(self, msg: Any, timeout: float | None = None) -> None:
        if self.should_fail_send:
            raise RuntimeError("simulated send failure")
        self.sent.append(msg)

    def recv(self, timeout: float | None = None) -> Any | None:
        if self.should_fail_recv:
            raise RuntimeError("simulated recv failure")
        if self.to_receive:
            return self.to_receive.popleft()
        return None

    def shutdown(self) -> None:
        self.closed = True


def _create_can_message(arbitration_id: int, data: bytes, is_extended_id: bool = False) -> Any:
    """Helper to create a message-like object."""

    class Message:
        pass

    msg = Message()
    msg.arbitration_id = arbitration_id
    msg.data = data
    msg.is_extended_id = is_extended_id
    msg.timestamp = None
    return msg


class TestFullTransportStack:
    """Integration tests for complete transport layer stack."""

    def test_can_transport_lifecycle(self) -> None:
        """Test complete CAN transport connection lifecycle."""
        bus = _MockBus()
        config = CanConnectionConfig(interface="socketcan", channel="can0", bitrate=500000)
        transport = PythonCanTransport(config, bus_factory=lambda **_: bus)

        assert not transport._bus
        transport.connect()
        assert transport._bus is bus

        transport.disconnect()
        assert bus.closed

    def test_can_transport_with_logger(self) -> None:
        """Test CAN transport with frame logging enabled."""
        bus = _MockBus()
        logger = FrameLogger()
        config = CanConnectionConfig(interface="socketcan", channel="can0", bitrate=500000)
        transport = PythonCanTransport(
            config,
            bus_factory=lambda **_: bus,
            frame_logger=logger,
        )

        transport.connect()
        frame = TransportFrame(arbitration_id=0x123, payload=b"\x01\x02")
        transport.send(frame)
        assert len(bus.sent) == 1

        bus.to_receive.append(_create_can_message(0x456, b"\xAA"))
        received = transport.receive(timeout_s=0.1)
        assert received is not None
        transport.disconnect()

    def test_isotp_over_can_single_frame(self) -> None:
        """Test ISO-TP single frame send/receive over CAN."""
        bus = _MockBus()

        def bus_factory(**_: object) -> _MockBus:
            return bus

        can_config = CanConnectionConfig(interface="socketcan", channel="can0", bitrate=500000)
        can_transport = PythonCanTransport(can_config, bus_factory=bus_factory)
        can_transport.connect()

        isotp = IsoTpTransport(can_transport)
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708)

        isotp.send_payload(channel, b"\x62\x00")
        assert len(bus.sent) == 1

        can_transport.disconnect()

    def test_isotp_multiframe_with_flow_control(self) -> None:
        """Test ISO-TP multiframe with flow control negotiation."""
        bus = _MockBus()

        def bus_factory(**_: object) -> _MockBus:
            return bus

        can_config = CanConnectionConfig(interface="socketcan", channel="can0", bitrate=500000)
        can_transport = PythonCanTransport(can_config, bus_factory=bus_factory)
        can_transport.connect()

        isotp = IsoTpTransport(can_transport)
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708, timeout_s=1.0)

        # Prepare flow control response
        bus.to_receive.append(_create_can_message(0x708, bytes([0x30, 0x00, 0x00, 0, 0, 0, 0, 0])))

        payload = bytes(range(20))
        isotp.send_payload(channel, payload)

        # First frame + consecutive frames
        assert len(bus.sent) >= 2
        can_transport.disconnect()

    def test_channel_manager_integration(self) -> None:
        """Test channel manager with multiple channels."""
        bus = _MockBus()

        def bus_factory(**_: object) -> _MockBus:
            return bus

        can_config = CanConnectionConfig(interface="socketcan", channel="can0", bitrate=500000)
        can_transport = PythonCanTransport(can_config, bus_factory=bus_factory)
        can_transport.connect()

        isotp = IsoTpTransport(can_transport)
        channels = ChannelManager(isotp)

        # Create multiple channels
        ecu_channel = channels.create_channel(
            "ecu",
            IsoTpChannelConfig(tx_id=0x700, rx_id=0x708),
        )
        gateway_channel = channels.create_channel(
            "gateway",
            IsoTpChannelConfig(tx_id=0x710, rx_id=0x718),
        )

        assert len(channels.list_channels()) == 2
        assert channels.get_channel("ecu") is ecu_channel
        assert channels.get_channel("gateway") is gateway_channel

        channels.remove_channel("ecu")
        with pytest.raises(ChannelNotFoundError):
            channels.get_channel("ecu")

        can_transport.disconnect()

    def test_connection_manager_state_tracking(self) -> None:
        """Test connection manager tracks state correctly."""
        bus = _MockBus()

        def bus_factory(**_: object) -> _MockBus:
            return bus

        can_config = CanConnectionConfig(interface="socketcan", channel="can0", bitrate=500000)
        can_transport = PythonCanTransport(can_config, bus_factory=bus_factory)
        conn_mgr = ConnectionManager(can_transport)

        assert not conn_mgr.is_connected
        conn_mgr.open()
        assert conn_mgr.is_connected

        # Idempotent
        conn_mgr.open()
        assert conn_mgr.is_connected

        conn_mgr.close()
        assert not conn_mgr.is_connected

        # Idempotent
        conn_mgr.close()
        assert not conn_mgr.is_connected

    def test_transmitter_receiver_integration(self) -> None:
        """Test message transmitter/receiver high-level API."""
        bus = _MockBus()

        def bus_factory(**_: object) -> _MockBus:
            return bus

        can_config = CanConnectionConfig(interface="socketcan", channel="can0", bitrate=500000)
        can_transport = PythonCanTransport(can_config, bus_factory=bus_factory)
        can_transport.connect()

        isotp = IsoTpTransport(can_transport)
        channels = ChannelManager(isotp)
        channels.create_channel("ecu", IsoTpChannelConfig(tx_id=0x700, rx_id=0x708))

        tx = MessageTransmitter(channels)
        rx = MessageReceiver(channels)

        # Send message
        tx.send("ecu", b"\x22\x00\x01")
        assert len(bus.sent) >= 1

        # Simulate receive
        bus.to_receive.append(_create_can_message(0x708, bytes([0x03, 0x62, 0x00, 0x01])))
        received = rx.receive("ecu", timeout_s=0.1)
        assert received == b"\x62\x00\x01"

        can_transport.disconnect()

    def test_error_handling_integration(self) -> None:
        """Test error handling across integrated stack."""
        bus = _MockBus()

        def bus_factory(**_: object) -> _MockBus:
            return bus

        can_config = CanConnectionConfig(interface="socketcan", channel="can0", bitrate=500000)
        can_transport = PythonCanTransport(can_config, bus_factory=bus_factory)

        # Should raise when not connected
        with pytest.raises(ConnectionStateError):
            can_transport.send(TransportFrame(arbitration_id=0x123, payload=b"\x00"))

        can_transport.connect()

        # Simulate send failure
        bus.should_fail_send = True
        with pytest.raises(TransmitError):
            can_transport.send(TransportFrame(arbitration_id=0x123, payload=b"\x00"))

        # Reset and simulate receive failure
        bus.should_fail_send = False
        bus.should_fail_recv = True
        with pytest.raises(ReceiveError):
            can_transport.receive(timeout_s=0.1)

        can_transport.disconnect()

    def test_concurrent_channel_operations(self) -> None:
        """Test thread-safe operations on channels."""
        import threading

        bus = _MockBus()

        def bus_factory(**_: object) -> _MockBus:
            return bus

        can_config = CanConnectionConfig(interface="socketcan", channel="can0", bitrate=500000)
        can_transport = PythonCanTransport(can_config, bus_factory=bus_factory)
        can_transport.connect()

        isotp = IsoTpTransport(can_transport)
        channels = ChannelManager(isotp)
        errors = []

        def create_and_use_channel(channel_id: int) -> None:
            try:
                name = f"channel_{channel_id}"
                config = IsoTpChannelConfig(tx_id=0x700 + channel_id, rx_id=0x708 + channel_id)
                channel = channels.create_channel(name, config)
                assert channel is not None
                assert channels.get_channel(name) is channel
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [
            threading.Thread(target=create_and_use_channel, args=(i,))
            for i in range(10)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert not errors
        assert len(channels.list_channels()) == 10

        can_transport.disconnect()

    def test_payload_validation_integration(self) -> None:
        """Test payload validation through the stack."""
        bus = _MockBus()

        def bus_factory(**_: object) -> _MockBus:
            return bus

        can_config = CanConnectionConfig(interface="socketcan", channel="can0", bitrate=500000)
        can_transport = PythonCanTransport(can_config, bus_factory=bus_factory)
        can_transport.connect()

        # Should reject non-bytes payload
        with pytest.raises(ValueError):
            can_transport.send(TransportFrame(arbitration_id=0x123, payload="not bytes"))  # type: ignore

        # Should reject payload exceeding CAN frame size
        large_payload = b"\x00" * 65
        with pytest.raises(ValueError):
            can_transport.send(TransportFrame(arbitration_id=0x123, payload=large_payload))

        can_transport.disconnect()

    def test_configuration_validation(self) -> None:
        """Test configuration validation at transport creation."""
        # Invalid interface
        with pytest.raises(TransportConfigurationError):
            PythonCanTransport(
                CanConnectionConfig(interface="unknown", channel="x", bitrate=500000),
            )

        # Invalid bitrate
        with pytest.raises(TransportConfigurationError):
            PythonCanTransport(
                CanConnectionConfig(interface="socketcan", channel="can0", bitrate=-1),
            )

        # Empty channel
        with pytest.raises(TransportConfigurationError):
            PythonCanTransport(
                CanConnectionConfig(interface="socketcan", channel="", bitrate=500000),
            )

    def test_isotp_timeout_behavior(self) -> None:
        """Test ISO-TP timeout handling."""
        bus = _MockBus()

        def bus_factory(**_: object) -> _MockBus:
            return bus

        can_config = CanConnectionConfig(interface="socketcan", channel="can0", bitrate=500000)
        can_transport = PythonCanTransport(can_config, bus_factory=bus_factory)
        can_transport.connect()

        isotp = IsoTpTransport(can_transport)
        # Channel with short timeout
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708, timeout_s=0.01)

        # Send multiframe without flow control should timeout
        with pytest.raises(IsoTpTimeoutError):
            isotp.send_payload(channel, bytes(range(20)))

        can_transport.disconnect()
