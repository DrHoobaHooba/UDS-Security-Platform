"""python-can transport adapter with SocketCAN and PCAN support."""

from __future__ import annotations

from dataclasses import dataclass
from threading import RLock
from typing import Any, Callable, Protocol

from uds_security_platform.transport.base import TransportFrame, TransportInterface, validate_payload
from uds_security_platform.transport.exceptions import (
    ConnectionStateError,
    ReceiveError,
    TransmitError,
    TransportConfigurationError,
)
from uds_security_platform.transport.frame_logger import FrameLogger
from uds_security_platform.transport.models import CanConnectionConfig
from uds_security_platform.utils.logging import get_logger

try:
    import can  # type: ignore
except Exception:  # pragma: no cover - optional runtime dependency fallback
    can = None


class _BusLike(Protocol):
    """Protocol for python-can compatible bus implementations."""

    def send(self, msg: Any, timeout: float | None = None) -> None:
        """Send a frame."""

    def recv(self, timeout: float | None = None) -> Any | None:
        """Receive a frame."""

    def shutdown(self) -> None:
        """Close bus resources."""


@dataclass(slots=True)
class _FallbackCanMessage:
    """Fallback message used in tests when python-can is unavailable."""

    arbitration_id: int
    data: bytes
    is_extended_id: bool = False
    timestamp: float | None = None


class PythonCanTransport(TransportInterface):
    """Thread-safe CAN transport adapter backed by python-can.

    Supports SocketCAN and PCAN interfaces through configuration-driven bus
    factory creation and dependency injection for testability.
    """

    SUPPORTED_INTERFACES: set[str] = {"socketcan", "pcan", "virtual"}

    def __init__(
        self,
        config: CanConnectionConfig,
        *,
        bus_factory: Callable[..., _BusLike] | None = None,
        frame_logger: FrameLogger | None = None,
    ) -> None:
        """Initialize the CAN transport adapter.

        Args:
            config: CAN connection settings.
            bus_factory: Optional bus factory for dependency injection.
            frame_logger: Optional frame logger for TX/RX events.
        """
        self._logger = get_logger(__name__)
        self._config = config
        self._bus_factory = bus_factory or self._default_bus_factory
        self._frame_logger = frame_logger
        self._lock = RLock()
        self._receive_lock = RLock()
        self._bus: _BusLike | None = None
        self._validate_config(config)

    def connect(self) -> None:
        """Establish connectivity to the configured CAN interface."""
        with self._lock:
            if self._bus is not None:
                return
            try:
                kwargs = {
                    "interface": self._config.interface,
                    "channel": self._config.channel,
                    "bitrate": self._config.bitrate,
                    "receive_own_messages": self._config.receive_own_messages,
                }
                if self._config.fd:
                    kwargs["fd"] = True
                    if self._config.data_bitrate is not None:
                        kwargs["data_bitrate"] = self._config.data_bitrate
                if self._config.passive:
                    if can is None:
                        raise TransportConfigurationError("python-can is required for passive mode")
                    kwargs["state"] = can.BusState.PASSIVE
                self._bus = self._bus_factory(**kwargs)
                self._logger.info(
                    "can_connected",
                    extra={
                        "structured": {
                            "event": "transport.connected",
                            "interface": self._config.interface,
                            "channel": self._config.channel,
                            "bitrate": self._config.bitrate,
                        }
                    },
                )
            except Exception as exc:  # pragma: no cover - backend dependent
                raise TransportConfigurationError(f"failed to connect CAN interface: {exc}") from exc

    def disconnect(self) -> None:
        """Close connectivity to the CAN interface."""
        with self._receive_lock, self._lock:
            if self._bus is None:
                return
            try:
                self._bus.shutdown()
            finally:
                self._bus = None
                self._logger.info("can_disconnected", extra={"structured": {"event": "transport.disconnected"}})

    def send(self, frame: TransportFrame) -> None:
        """Send one CAN frame through python-can."""
        if self._config.passive:
            raise TransmitError("transmission is disabled in passive mode")
        validate_payload(frame.payload, max_size=64)
        with self._lock:
            bus = self._require_bus()
            message = self._to_can_message(frame)
            try:
                bus.send(message, timeout=1.0)
                if self._frame_logger:
                    self._frame_logger.log_tx(frame)
            except Exception as exc:  # pragma: no cover - backend dependent
                raise TransmitError(f"failed to send frame: {exc}") from exc

    def receive(self, timeout_s: float) -> TransportFrame | None:
        """Receive one CAN frame with timeout."""
        if timeout_s < 0:
            raise ValueError("timeout_s must be non-negative")
        with self._receive_lock:
            with self._lock:
                bus = self._require_bus()
            try:
                message = bus.recv(timeout=timeout_s)
            except Exception as exc:  # pragma: no cover - backend dependent
                raise ReceiveError(f"failed to receive frame: {exc}") from exc
            if message is None:
                return None
            frame = self._from_can_message(message)
            if self._frame_logger:
                self._frame_logger.log_rx(frame)
            return frame

    def _require_bus(self) -> _BusLike:
        """Return connected bus or raise state error."""
        if self._bus is None:
            raise ConnectionStateError("CAN transport is not connected")
        return self._bus

    def _validate_config(self, config: CanConnectionConfig) -> None:
        """Validate adapter configuration values."""
        if config.interface not in self.SUPPORTED_INTERFACES:
            raise TransportConfigurationError(
                f"unsupported interface '{config.interface}'. Supported: {sorted(self.SUPPORTED_INTERFACES)}"
            )
        if config.bitrate <= 0:
            raise TransportConfigurationError("bitrate must be positive")
        if not config.channel:
            raise TransportConfigurationError("channel must be non-empty")

    def _default_bus_factory(self, **kwargs: Any) -> _BusLike:
        """Create a default python-can bus instance."""
        if can is None:
            raise TransportConfigurationError("python-can is not installed")
        return can.Bus(**kwargs)

    def _to_can_message(self, frame: TransportFrame) -> Any:
        """Convert internal frame to backend CAN message type."""
        if can is not None:
            return can.Message(
                arbitration_id=frame.arbitration_id,
                data=bytes(frame.payload),
                is_extended_id=frame.is_extended_id,
            )
        return _FallbackCanMessage(
            arbitration_id=frame.arbitration_id,
            data=bytes(frame.payload),
            is_extended_id=frame.is_extended_id,
        )

    def _from_can_message(self, message: Any) -> TransportFrame:
        """Convert backend CAN message type to internal frame representation."""
        return TransportFrame(
            arbitration_id=int(message.arbitration_id),
            payload=bytes(message.data),
            is_extended_id=bool(getattr(message, "is_extended_id", False)),
            timestamp=getattr(message, "timestamp", None),
            is_error_frame=bool(getattr(message, "is_error_frame", False)),
            is_remote_frame=bool(getattr(message, "is_remote_frame", False)),
            is_fd=bool(getattr(message, "is_fd", False)),
        )
