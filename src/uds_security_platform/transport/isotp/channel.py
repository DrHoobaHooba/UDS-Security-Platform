"""ISO-TP channel implementation bound to channel configuration."""

from __future__ import annotations

from uds_security_platform.transport.isotp.interfaces import IsoTpChannelInterface
from uds_security_platform.transport.isotp.transport import IsoTpTransport
from uds_security_platform.transport.models import IsoTpChannelConfig


class IsoTpChannel(IsoTpChannelInterface):
    """Concrete ISO-TP channel built from a config and shared transport."""

    def __init__(self, config: IsoTpChannelConfig, transport: IsoTpTransport) -> None:
        """Initialize channel with immutable configuration and transport dependency."""
        self._config = config
        self._transport = transport

    @property
    def config(self) -> IsoTpChannelConfig:
        """Return the channel configuration."""
        return self._config

    def send_payload(self, payload: bytes) -> None:
        """Send a complete payload over ISO-TP segmentation."""
        self._transport.send_payload(self._config, payload)

    def receive_payload(self, timeout_s: float) -> bytes | None:
        """Receive a complete payload reassembled from ISO-TP frames."""
        return self._transport.receive_payload(self._config, timeout_s)
