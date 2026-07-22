"""Connection manager for transport lifecycle coordination."""

from __future__ import annotations

from threading import RLock

from uds_security_platform.transport.base import TransportInterface
from uds_security_platform.transport.exceptions import ConnectionStateError


class ConnectionManager:
    """Manages transport connection state in a thread-safe manner."""

    def __init__(self, transport: TransportInterface) -> None:
        """Initialize manager with dependency-injected transport implementation."""
        self._transport = transport
        self._lock = RLock()
        self._connected = False

    def open(self) -> None:
        """Open transport connection if not already connected."""
        with self._lock:
            if self._connected:
                return
            self._transport.connect()
            self._connected = True

    def close(self) -> None:
        """Close transport connection if connected."""
        with self._lock:
            if not self._connected:
                return
            self._transport.disconnect()
            self._connected = False

    def ensure_connected(self) -> None:
        """Raise if transport is not connected."""
        with self._lock:
            if not self._connected:
                raise ConnectionStateError("transport connection is not open")

    @property
    def is_connected(self) -> bool:
        """Return connection state snapshot."""
        with self._lock:
            return self._connected
