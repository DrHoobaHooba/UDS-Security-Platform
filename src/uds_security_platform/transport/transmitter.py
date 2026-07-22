"""Message transmitter service for named channel payload dispatch."""

from __future__ import annotations

from uds_security_platform.transport.channel_manager import ChannelManager


class MessageTransmitter:
    """Sends ISO-TP payloads through channel manager lookups."""

    def __init__(self, channels: ChannelManager) -> None:
        """Initialize with injected channel manager."""
        self._channels = channels

    def send(self, channel_name: str, payload: bytes) -> None:
        """Send payload over named channel."""
        self._channels.get_channel(channel_name).send_payload(payload)
