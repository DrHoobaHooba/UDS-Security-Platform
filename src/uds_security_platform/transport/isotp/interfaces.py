"""ISO-TP specific channel contract definitions."""

from __future__ import annotations

from abc import ABC, abstractmethod


class IsoTpChannelInterface(ABC):
    """Contract for ISO-TP segmented message exchange."""

    @abstractmethod
    def send_payload(self, payload: bytes) -> None:
        """Send a complete payload over ISO-TP segmentation."""

    @abstractmethod
    def receive_payload(self, timeout_s: float) -> bytes | None:
        """Receive a complete payload reassembled from ISO-TP frames."""
