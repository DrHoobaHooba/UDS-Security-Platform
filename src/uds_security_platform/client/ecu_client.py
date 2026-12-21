"""UDS ECU Client - Main client for UDS communication."""

from __future__ import annotations

import asyncio
import logging
import math
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from uds_security_platform.client.doip_adapter import DoipTransportAdapter
from uds_security_platform.client.isotp_adapter import IsoTpTransportAdapter
from uds_security_platform.client.request_scheduler import (
    RequestPriority,
    RequestScheduler,
    RequestStats,
)
from uds_security_platform.client.security_manager import (
    SecurityAlgorithm,
    SecurityError,
    SecurityManager,
)
from uds_security_platform.client.session_manager import (
    SessionError,
    SessionInfo,
    SessionManager,
)
from uds_security_platform.client.transport_adapter import (
    TransportAdapter,
    TransportConfig,
)
from uds_security_platform.core import ProtocolError
from uds_security_platform.protocol.uds.base import UDSResponse
from uds_security_platform.protocol.uds.constants import DiagnosticSessionType
from uds_security_platform.protocol.uds.exceptions import UDSNegativeResponseError
from uds_security_platform.transport.exceptions import IsoTpTimeoutError
from uds_security_platform.utils.logging import get_logger

logger = get_logger(__name__)


@dataclass(slots=True)
class ECUClientConfig:
    """ECU client configuration."""

    transport_config: TransportConfig = field(default_factory=TransportConfig)
    scheduler_max_queue_size: int = 1000
    scheduler_worker_count: int = 1
    tester_present_interval_ms: int = 3000
    session_timeout_ms: int = 5000


class ECUClientError(ProtocolError):
    """Raised when ECU client operation fails."""

    pass


class ECUClient:
    """Main UDS client for ECU communication."""

    def __init__(
        self,
        transport: Optional[TransportAdapter] = None,
        config: Optional[ECUClientConfig] = None,
        security_algorithm: Optional[SecurityAlgorithm] = None,
    ) -> None:
        """Initialize ECU client.

        Args:
            transport: Explicit transport adapter; inject MockTransportAdapter for simulation.
            config: Client configuration.
            security_algorithm: Security algorithm for unlock.
        """
        self.config = config or ECUClientConfig()
        if transport is None:
            raise ECUClientError("Explicit transport required; inject MockTransportAdapter for simulation")
        self.transport = transport
        self.scheduler = RequestScheduler(
            max_queue_size=self.config.scheduler_max_queue_size,
            worker_count=self.config.scheduler_worker_count,
        )
        self.session_manager = SessionManager(
            send_request=self._send_request_impl,
            tester_present_interval_ms=self.config.tester_present_interval_ms,
            session_timeout_ms=self.config.session_timeout_ms,
        )
        self.security_manager = SecurityManager(
            send_request=self._send_request_impl,
            algorithm=security_algorithm,
        )
        self._is_connected = False
        self._send_lock = asyncio.Lock()

    async def connect(self) -> None:
        """Connect to transport and start scheduler.

        Raises:
            ECUClientError: If connection fails.
        """
        if self._is_connected:
            return
        try:
            logger.info("Connecting ECU client")

            # Connect transport
            await self.transport.connect()

            # Start scheduler
            await self.scheduler.start(self._send_request_impl)

            self._is_connected = True
            logger.info("ECU client connected")

        except Exception as exc:
            raise ECUClientError(f"Connection failed: {exc}") from exc
        finally:
            if not self._is_connected:
                try:
                    await self.scheduler.stop()
                finally:
                    await self.transport.disconnect()

    async def disconnect(self) -> None:
        """Disconnect from transport and stop scheduler.

        Raises:
            ECUClientError: If disconnection fails.
        """
        try:
            logger.info("Disconnecting ECU client")

            try:
                await self.session_manager.close_session()
            finally:
                try:
                    await self.scheduler.stop()
                finally:
                    try:
                        await self.transport.disconnect()
                    finally:
                        self._is_connected = False
            logger.info("ECU client disconnected")

        except Exception as exc:
            raise ECUClientError(f"Disconnection failed: {exc}") from exc

    async def open_session(
        self,
        session_type: int = DiagnosticSessionType.ExtendedDiagnosticSession,
    ) -> SessionInfo:
        """Open a diagnostic session.

        Args:
            session_type: Session type (default: Extended).

        Returns:
            Session information.

        Raises:
            SessionError: If session open fails.
        """
        if not self._is_connected:
            raise ECUClientError("Client not connected")

        return await self.session_manager.open_session(session_type)

    async def close_session(self) -> None:
        """Close the active session.

        Raises:
            SessionError: If session close fails.
        """
        if not self._is_connected:
            raise ECUClientError("Client not connected")

        await self.session_manager.close_session()

    async def unlock_security(
        self,
        security_level: int = 0x01,
    ) -> bool:
        """Unlock security access.

        Args:
            security_level: Security level (default: 0x01).

        Returns:
            True if unlock successful.

        Raises:
            SecurityError: If unlock fails.
        """
        if not self._is_connected:
            raise ECUClientError("Client not connected")

        if not self.session_manager.is_session_active():
            raise SessionError("No active session")

        return await self.security_manager.unlock(security_level)

    async def send_request(
        self,
        request: bytes,
        priority: RequestPriority = RequestPriority.NORMAL,
        timeout_s: float = 5.0,
        max_retries: int = 3,
        callback: Optional[Callable[[bytes], None]] = None,
        error_callback: Optional[Callable[[Exception], None]] = None,
    ) -> str:
        """Queue a request for sending.

        Args:
            request: Request payload.
            priority: Request priority.
            timeout_s: Timeout in seconds.
            max_retries: Maximum retry count.
            callback: Success callback.
            error_callback: Error callback.

        Returns:
            Request ID for tracking.

        Raises:
            ECUClientError: If queuing fails.
        """
        if not self._is_connected:
            raise ECUClientError("Client not connected")
        if isinstance(self.transport, (IsoTpTransportAdapter, DoipTransportAdapter)):
            max_retries = 1

        try:
            request_id = await self.scheduler.queue_request(
                payload=request,
                priority=priority,
                timeout_s=timeout_s,
                max_retries=max_retries,
                callback=callback,
                error_callback=error_callback,
            )
            return request_id
        except Exception as exc:
            raise ECUClientError(f"Request queue failed: {exc}") from exc

    async def send_request_sync(
        self,
        request: bytes,
        timeout_s: float = 5.0,
        max_retries: int = 3,
    ) -> bytes:
        """Send request and wait for response (blocking).

        Args:
            request: Request payload.
            timeout_s: Timeout in seconds.
            max_retries: Maximum retry count.

        Returns:
            Response payload.

        Raises:
            ECUClientError: If request fails.
        """
        if not self._is_connected:
            raise ECUClientError("Client not connected")
        if isinstance(self.transport, (IsoTpTransportAdapter, DoipTransportAdapter)):
            response = await self.exchange(request, timeout_s)
            if response is None:
                return b""
            UDSResponse.from_bytes(response)
            return response

        response_future: asyncio.Future[bytes] = asyncio.Future()

        def on_success(response: bytes) -> None:
            if not response_future.done():
                response_future.set_result(response)

        def on_error(error: Exception) -> None:
            if not response_future.done():
                response_future.set_exception(error)

        try:
            await self.scheduler.queue_request(
                payload=request,
                priority=RequestPriority.HIGH,
                timeout_s=timeout_s,
                max_retries=max_retries,
                callback=on_success,
                error_callback=on_error,
            )

            response = await asyncio.wait_for(response_future, timeout=timeout_s)
            return response

        except asyncio.TimeoutError:
            raise ECUClientError("Request timeout")
        except Exception as exc:
            raise ECUClientError(f"Request failed: {exc}") from exc

    async def exchange(self, request: bytes, timeout_s: float = 5.0) -> bytes | None:
        """Send once and return raw responses for campaign classification.

        NRCs are observations, not exceptions, on this API. This method requires
        the transaction-backed adapter; the legacy scheduler API is preserved.
        """
        if not self._is_connected:
            raise ECUClientError("Client not connected")
        if not isinstance(self.transport, (IsoTpTransportAdapter, DoipTransportAdapter)):
            raise ECUClientError("Raw exchange requires a transaction-backed adapter")
        if not math.isfinite(timeout_s) or timeout_s <= 0:
            raise ValueError("request timeout must be finite and positive")
        deadline = time.monotonic() + timeout_s
        async with self._send_lock:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise IsoTpTimeoutError("request deadline exceeded while queued")
            return await self.transport.exchange(request, remaining)

    async def _send_request_impl(self, request: bytes) -> bytes:
        """Internal request sending implementation.

        Args:
            request: Request payload.

        Returns:
            Response payload.

        Raises:
            Exception: If communication fails.
        """
        async with self._send_lock:
            # Send via transport
            response = await self.transport.send_receive(request)
            if response == b"" and isinstance(self.transport, (IsoTpTransportAdapter, DoipTransportAdapter)):
                return response

            # Parse response
            try:
                uds_response = UDSResponse.from_bytes(response)

                if uds_response.is_negative:
                    logger.warning(
                        f"Negative response received",
                        extra={
                            "service_id": uds_response.service_id,
                            "response_code": uds_response.payload[2] if len(uds_response.payload) > 2 else 0,
                        },
                    )

                return response

            except UDSNegativeResponseError as exc:
                logger.warning(
                    f"UDS negative response: {exc}",
                    extra={
                        "service_id": exc.service_id,
                        "response_code": exc.response_code,
                    },
                )
                raise

    def is_connected(self) -> bool:
        """Check if client is connected.

        Returns:
            True if connected.
        """
        return self._is_connected

    def is_session_active(self) -> bool:
        """Check if session is active.

        Returns:
            True if session is active.
        """
        return self.session_manager.is_session_active()

    def is_security_unlocked(self) -> bool:
        """Check if security is unlocked.

        Returns:
            True if unlocked.
        """
        return self.security_manager.is_unlocked

    def get_session_info(self) -> SessionInfo:
        """Get session information.

        Returns:
            Current session info.
        """
        return self.session_manager.get_session_info()

    def get_stats(self) -> RequestStats:
        """Get request statistics.

        Returns:
            Request statistics.
        """
        return self.scheduler.get_stats()

    def reset_stats(self) -> None:
        """Reset statistics."""
        self.scheduler.reset_stats()
