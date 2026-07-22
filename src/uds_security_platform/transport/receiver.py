"""Message receiver service for named channel payload intake."""

from __future__ import annotations

from uds_security_platform.transport.channel_manager import ChannelManager


class MessageReceiver:
    """Receives ISO-TP payloads through channel manager lookups."""

    def __init__(self, channels: ChannelManager) -> None:
        """Initialize with injected channel manager."""
        self._channels = channels

    def receive(self, channel_name: str, timeout_s: float) -> bytes | None:
        """Receive one payload from named channel or return None on timeout."""
        return self._channels.get_channel(channel_name).receive_payload(timeout_s)
