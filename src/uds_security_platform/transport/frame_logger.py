"""Structured frame logger for transport-level telemetry."""

from __future__ import annotations

from dataclasses import asdict
from threading import RLock
from typing import Any

from uds_security_platform.transport.base import TransportFrame
from uds_security_platform.utils.logging import get_logger


class FrameLogger:
    """Logs transport frames using structured payload fields.

    The logger is intentionally lightweight and thread-safe so it can be called
    from sender/receiver paths without cross-thread corruption.
    """

    def __init__(self, name: str = "uds_security_platform.transport.frames") -> None:
        """Initialize a frame logger.

        Args:
            name: Logger name used for all frame events.
        """
        self._logger = get_logger(name)
        self._lock = RLock()

    def log_tx(self, frame: TransportFrame, metadata: dict[str, Any] | None = None) -> None:
        """Log a transmitted frame."""
        self._log("transport.tx", frame, metadata)

    def log_rx(self, frame: TransportFrame, metadata: dict[str, Any] | None = None) -> None:
        """Log a received frame."""
        self._log("transport.rx", frame, metadata)

    def _log(self, event: str, frame: TransportFrame, metadata: dict[str, Any] | None) -> None:
        """Emit one structured frame event."""
        with self._lock:
            payload = {
                "event": event,
                "frame": asdict(frame),
                "metadata": metadata or {},
            }
            self._logger.debug("frame_event", extra={"structured": payload})
