"""Passive CAN monitor using a single, explicitly started receive path."""

from __future__ import annotations

from collections.abc import Callable
from threading import Event

from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import ConfigurationError
from uds_security_platform.transport.base import TransportFrame, TransportInterface
from uds_security_platform.transport.can.adapter import PythonCanTransport
from uds_security_platform.transport.models import CanConnectionConfig

TransportFactory = Callable[[CanConnectionConfig], TransportInterface]


def observe_passive_can(
    config: AppConfig,
    stop: Event,
    on_frame: Callable[[TransportFrame], None],
    *,
    transport_factory: TransportFactory = PythonCanTransport,
    on_connected: Callable[[], None] | None = None,
) -> None:
    """Receive only on a PCAN listen-only connection until cancellation."""
    if config.transport.can_interface != "pcan":
        raise ConfigurationError("passive monitoring currently requires the PCAN backend")
    connection = CanConnectionConfig(
        interface=config.transport.can_interface,
        channel=config.transport.channel,
        bitrate=config.transport.bitrate,
        passive=True,
    )
    if stop.is_set():
        return
    transport = transport_factory(connection)
    try:
        transport.connect()
        if on_connected is not None:
            on_connected()
        while not stop.is_set():
            frame = transport.receive(0.1)
            if frame is not None:
                on_frame(frame)
    finally:
        transport.disconnect()
