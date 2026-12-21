"""Passive monitor tests using an injected transport, never hardware."""

from __future__ import annotations

from threading import Event
from unittest.mock import Mock

import pytest

from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import ConfigurationError
from uds_security_platform.gui.can_monitor import observe_passive_can
from uds_security_platform.transport.base import TransportFrame
from uds_security_platform.transport.exceptions import ReceiveError


def test_monitor_requests_passive_pcan_and_forwards_frames() -> None:
    config = AppConfig()
    stop = Event()
    frame = TransportFrame(0x123, b"\x01\x02", timestamp=42.0)
    transport = Mock()
    transport.receive.return_value = frame
    factory = Mock(return_value=transport)
    received = []
    connected = Event()

    def on_frame(item: TransportFrame) -> None:
        received.append(item)
        stop.set()

    observe_passive_can(
        config, stop, on_frame, transport_factory=factory, on_connected=connected.set,
    )
    connection = factory.call_args.args[0]
    assert connection.passive is True
    assert connection.interface == "pcan"
    assert received == [frame]
    assert connected.is_set()
    transport.connect.assert_called_once()
    transport.disconnect.assert_called_once()
    transport.send.assert_not_called()


def test_monitor_closes_and_propagates_receive_failure() -> None:
    transport = Mock()
    transport.receive.side_effect = ReceiveError("adapter disconnected")
    with pytest.raises(ReceiveError, match="adapter disconnected"):
        observe_passive_can(
            AppConfig(), Event(), lambda frame: None,
            transport_factory=Mock(return_value=transport),
        )
    transport.disconnect.assert_called_once()


def test_monitor_cleans_up_if_connection_fails() -> None:
    transport = Mock()
    transport.connect.side_effect = ConfigurationError("cannot connect")
    connected = Event()
    with pytest.raises(ConfigurationError, match="cannot connect"):
        observe_passive_can(
            AppConfig(), Event(), lambda frame: None,
            transport_factory=Mock(return_value=transport), on_connected=connected.set,
        )
    assert not connected.is_set()
    transport.disconnect.assert_called_once()


def test_monitor_rejects_non_pcan_and_precancel_does_not_open() -> None:
    config = AppConfig()
    config.transport.can_interface = "virtual"
    factory = Mock()
    with pytest.raises(ConfigurationError, match="PCAN"):
        observe_passive_can(config, Event(), lambda frame: None, transport_factory=factory)
    config.transport.can_interface = "pcan"
    stop = Event()
    stop.set()
    observe_passive_can(config, stop, lambda frame: None, transport_factory=factory)
    factory.assert_not_called()
