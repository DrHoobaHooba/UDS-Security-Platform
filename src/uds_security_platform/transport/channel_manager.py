"""Thread-safe manager for logical ISO-TP channels."""

from __future__ import annotations

from threading import RLock

from uds_security_platform.transport.exceptions import ChannelAlreadyExistsError, ChannelNotFoundError
from uds_security_platform.transport.isotp.channel import IsoTpChannel
from uds_security_platform.transport.isotp.transport import IsoTpTransport
from uds_security_platform.transport.models import IsoTpChannelConfig


class ChannelManager:
    """Registers and resolves named ISO-TP channels."""

    def __init__(self, isotp_transport: IsoTpTransport) -> None:
        """Initialize channel manager with injected shared ISO-TP transport."""
        self._transport = isotp_transport
        self._lock = RLock()
        self._channels: dict[str, IsoTpChannel] = {}

    def create_channel(self, name: str, config: IsoTpChannelConfig) -> IsoTpChannel:
        """Create and register a named channel."""
        with self._lock:
            if name in self._channels:
                raise ChannelAlreadyExistsError(f"channel '{name}' already exists")
            channel = IsoTpChannel(config=config, transport=self._transport)
            self._channels[name] = channel
            return channel

    def remove_channel(self, name: str) -> None:
        """Remove a named channel."""
        with self._lock:
            if name not in self._channels:
                raise ChannelNotFoundError(f"channel '{name}' not found")
            del self._channels[name]

    def get_channel(self, name: str) -> IsoTpChannel:
        """Get a named channel or raise if missing."""
        with self._lock:
            channel = self._channels.get(name)
            if channel is None:
                raise ChannelNotFoundError(f"channel '{name}' not found")
            return channel

    def list_channels(self) -> list[str]:
        """Return sorted list of registered channel names."""
        with self._lock:
            return sorted(self._channels.keys())
