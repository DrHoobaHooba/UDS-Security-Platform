"""UDS Transport Adapter - Communication layer abstraction."""

from __future__ import annotations

import asyncio
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Callable, Optional

from uds_security_platform.core import ProtocolError
from uds_security_platform.utils.logging import get_logger


logger = get_logger(__name__)


@dataclass(slots=True)
class TransportConfig:
    """Transport configuration parameters."""

    timeout_s: float = 5.0
    retry_count: int = 3
    retry_delay_ms: int = 100
    max_payload_size: int = 4095


class TransportError(ProtocolError):
    """Raised when transport communication fails."""

    pass


class TransportTimeoutError(TransportError):
    """Raised when transport times out."""

    pass


class TransportAdapter(ABC):
    """Abstract base class for UDS transport implementations."""

    def __init__(
        self,
        config: TransportConfig | None = None,
    ) -> None:
        """Initialize transport adapter.

        Args:
            config: Transport configuration.
        """
        self.config = config or TransportConfig()
        self.is_connected = False

    @abstractmethod
    async def connect(self) -> None:
        """Establish transport connection.

        Raises:
            TransportError: If connection fails.
        """
        pass

    @abstractmethod
    async def disconnect(self) -> None:
        """Close transport connection.

        Raises:
            TransportError: If disconnection fails.
        """
        pass

    @abstractmethod
    async def send_receive(
        self,
        request: bytes,
        timeout_s: Optional[float] = None,
    ) -> bytes:
        """Send request and receive response.

        Args:
            request: Request payload bytes.
            timeout_s: Optional timeout override.

        Returns:
            Response payload bytes.

        Raises:
            TransportError: If communication fails.
            TransportTimeoutError: If operation times out.
        """
        pass

    async def send_receive_with_retry(
        self,
        request: bytes,
        timeout_s: Optional[float] = None,
        retry_count: Optional[int] = None,
    ) -> bytes:
        """Send request with automatic retry.

        Args:
            request: Request payload bytes.
            timeout_s: Optional timeout override.
            retry_count: Optional retry count override.

        Returns:
            Response payload bytes.

        Raises:
            TransportError: If all retries fail.
        """
        timeout = timeout_s or self.config.timeout_s
        retries = retry_count if retry_count is not None else self.config.retry_count

        last_error: Optional[Exception] = None

        for attempt in range(retries):
            try:
                logger.debug(
                    f"Transport send_receive attempt {attempt + 1}/{retries}",
                    extra={"request_len": len(request)},
                )
                return await self.send_receive(request, timeout)
            except (TransportError, asyncio.TimeoutError) as e:
                last_error = e
                logger.warning(
                    f"Transport attempt {attempt + 1}/{retries} failed",
                    extra={"error": str(e), "attempt": attempt + 1},
                )

                if attempt < retries - 1:
                    retry_delay = self.config.retry_delay_ms / 1000.0
                    await asyncio.sleep(retry_delay)

        if last_error:
            logger.error(
                f"Transport failed after {retries} attempts",
                extra={"error": str(last_error)},
            )
            raise TransportError(f"Transport failed after {retries} attempts") from last_error

        raise TransportError("Transport communication failed")


class MockTransportAdapter(TransportAdapter):
    """Mock transport adapter for testing."""

    def __init__(self, config: TransportConfig | None = None) -> None:
        """Initialize mock adapter."""
        super().__init__(config)
        self.last_request: Optional[bytes] = None
        self.response_handler: Optional[Callable[[bytes], bytes]] = None

    async def connect(self) -> None:
        """Connect mock transport."""
        self.is_connected = True
        logger.info("Mock transport connected")

    async def disconnect(self) -> None:
        """Disconnect mock transport."""
        self.is_connected = False
        logger.info("Mock transport disconnected")

    async def send_receive(
        self,
        request: bytes,
        timeout_s: Optional[float] = None,
    ) -> bytes:
        """Send and receive with mock data."""
        if not self.is_connected:
            raise TransportError("Transport not connected")

        self.last_request = request

        if self.response_handler:
            return self.response_handler(request)

        # Default mock response: echo with 0x40 offset
        if len(request) > 0:
            response_sid = request[0] + 0x40
            return bytes([response_sid]) + request[1:]

        raise TransportError("Empty request")

    def set_response_handler(self, handler: Callable[[bytes], bytes]) -> None:
        """Set custom response handler for testing."""
        self.response_handler = handler
