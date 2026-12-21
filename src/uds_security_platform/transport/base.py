"""Base transport contracts shared by concrete adapter implementations.

This module defines the core abstraction for transport backends, allowing multiple
implementations (python-can, direct socket APIs, etc.) to be used interchangeably.
All concrete implementations must inherit from TransportInterface.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


def validate_payload(payload: bytes, max_size: int = 64) -> None:
    """Validate transport payload bytes.

    Ensures payload is bytes-like and does not exceed the maximum size for the
    transport medium (typically 64 bytes for classic CAN frames).

    Args:
        payload: Raw payload bytes to validate.
        max_size: Maximum payload size supported by the transport path. Defaults to
            64 bytes for classic CAN.

    Raises:
        ValueError: If payload is not bytes-like (str, int, etc.) or exceeds max_size.

    Example:
        >>> validate_payload(b"\x00\x01\x02")  # OK
        >>> validate_payload(b"\x00" * 64)  # OK
        >>> validate_payload("not bytes")  # Raises ValueError
        >>> validate_payload(b"\x00" * 65, max_size=64)  # Raises ValueError
    """
    if not isinstance(payload, (bytes, bytearray)):
        raise ValueError(f"payload must be bytes-like, got {type(payload)!r}")
    if len(payload) > max_size:
        raise ValueError(f"payload length {len(payload)} exceeds max size {max_size}")


@dataclass(slots=True)
class TransportFrame:
    """Represents a transport frame exchanged with the target bus.

    This is the internal representation for frames passing through the transport
    layer. It abstracts away backend-specific message types (can.Message, etc.)
    to enable testability and backend swapping.

    Attributes:
        arbitration_id: CAN arbitration identifier for the frame. For standard
            frames, typically 11 bits (0x000-0x7FF). For extended frames, 29 bits.
        payload: Raw payload bytes (0-64 bytes for classic CAN, 0-64 for CAN FD).
        is_extended_id: Whether the frame uses 29-bit extended CAN IDs. Defaults to
            False (11-bit standard ID).
        timestamp: Receive timestamp in seconds since epoch, if available. Only
            populated for received frames; None for transmitted frames.

    Example:
        >>> frame = TransportFrame(arbitration_id=0x123, payload=b"\x01\x02\x03")
        >>> frame.arbitration_id
        291
        >>> len(frame.payload)
        3
    """

    arbitration_id: int
    payload: bytes
    is_extended_id: bool = False
    timestamp: float | None = None
    is_error_frame: bool = False
    is_remote_frame: bool = False
    is_fd: bool = False


class TransportInterface(ABC):
    """Abstract transport interface for send/receive lifecycle and telemetry.

    All transport implementations (CAN, UART, Ethernet, etc.) must inherit from
    this interface. The interface defines a simple, bus-agnostic contract:
    - Establish and teardown connections
    - Send and receive frames with timeout
    - Handle errors through exception propagation

    Thread Safety: Implementations must be thread-safe for concurrent send/receive
    calls from multiple threads. This typically involves internal locking or
    thread-safe queue mechanisms.

    Typical Usage:
        transport = SomeTransportImpl(config)
        transport.connect()
        try:
            tx_frame = TransportFrame(arbitration_id=0x123, payload=b"\\x01\\x02")
            transport.send(tx_frame)
            rx_frame = transport.receive(timeout_s=1.0)
        finally:
            transport.disconnect()
    """

    @abstractmethod
    def connect(self) -> None:
        """Establish connectivity to the underlying transport.

        This method initializes the transport backend (opens a socket, bus connection,
        serial port, etc.). Should be idempotent—calling connect() when already
        connected should be safe.

        Raises:
            TransportConfigurationError: If the transport cannot be configured
                (invalid device, missing dependencies, etc.).
        """

    @abstractmethod
    def disconnect(self) -> None:
        """Close connectivity to the underlying transport.

        Releases all resources (closes sockets, ports, etc.). Should be idempotent—
        calling disconnect() when not connected should be safe.
        """

    @abstractmethod
    def send(self, frame: TransportFrame) -> None:
        """Transmit a frame over the configured transport.

        Args:
            frame: TransportFrame to send.

        Raises:
            ConnectionStateError: If transport is not connected.
            TransmitError: If the frame cannot be sent (bus error, timeout, etc.).
            ValueError: If frame payload is invalid (wrong type, size, etc.).
        """

    @abstractmethod
    def receive(self, timeout_s: float) -> TransportFrame | None:
        """Receive one frame or return None on timeout.

        Args:
            timeout_s: Maximum time to wait for a frame in seconds. Must be
                non-negative. A timeout of 0.0 is valid (poll without blocking).

        Returns:
            TransportFrame if a frame arrives before timeout, None otherwise.

        Raises:
            ConnectionStateError: If transport is not connected.
            ReceiveError: If the receive operation fails (bus error, etc.).
            ValueError: If timeout_s is negative.
        """
