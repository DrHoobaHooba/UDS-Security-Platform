"""Cancellation-safe async bridge to the synchronous UDS transaction layer."""

from __future__ import annotations

import asyncio
import math
import time
from collections.abc import Callable
from typing import TypeVar

from uds_security_platform.client.transport_adapter import (
    TransportAdapter,
    TransportConfig,
    TransportError,
)
from uds_security_platform.protocol.uds.transaction import UdsTransaction
from uds_security_platform.transport.base import TransportInterface
from uds_security_platform.transport.dispatcher import ReceiveDispatcher
from uds_security_platform.transport.exceptions import IsoTpTimeoutError
from uds_security_platform.transport.isotp.transport import IsoTpTransport
from uds_security_platform.transport.models import IsoTpChannelConfig
from uds_security_platform.utils.logging import get_logger

T = TypeVar("T")
logger = get_logger(__name__)


async def run_transport_io(operation: Callable[[], T]) -> T:
    """Run blocking I/O off-loop, draining it before propagating cancellation."""
    task = asyncio.create_task(asyncio.to_thread(operation))
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
        except Exception as exc:
            if cancelled:
                logger.warning("Cancelled transport operation failed while draining: %s", exc)
                raise asyncio.CancelledError from exc
            raise
    if cancelled:
        if not task.cancelled() and task.exception() is not None:
            error = task.exception()
            logger.warning("Cancelled transport operation failed while draining: %s", error)
            raise asyncio.CancelledError from error
        raise asyncio.CancelledError
    return task.result()


class IsoTpTransportAdapter(TransportAdapter):
    """Own connection lifecycle and serialize blocking exchanges off the event loop.

    Cancellation drains in-flight I/O before releasing the lock or closing the
    bus. It cannot interrupt a driver call; transport deadlines still apply.
    """

    def __init__(
        self,
        transport: TransportInterface,
        channel: IsoTpChannelConfig,
        *,
        p2_s: float = 0.05,
        p2_star_s: float = 5.0,
        receive_dispatch: bool = False,
    ) -> None:
        super().__init__(TransportConfig(timeout_s=channel.timeout_s, retry_count=1))
        self.dispatcher = ReceiveDispatcher(transport, channel) if receive_dispatch else None
        self._transport = self.dispatcher if self.dispatcher is not None else transport
        self._transaction = UdsTransaction(
            IsoTpTransport(self._transport), channel, p2_s=p2_s, p2_star_s=p2_star_s
        )
        self._lock = asyncio.Lock()
        self._connection_attempted = False

    @property
    def negotiated_timing(self) -> tuple[float, float]:
        """Current P2/P2* in seconds, updated by successful session responses."""
        return self._transaction.p2_s, self._transaction.p2_star_s

    async def connect(self) -> None:
        async with self._lock:
            if self.is_connected:
                return
            self._connection_attempted = True
            try:
                await run_transport_io(self._transport.connect)
            except (Exception, asyncio.CancelledError):
                logger.warning("ISO-TP connection did not complete; closing transport")
                try:
                    await run_transport_io(self._transport.disconnect)
                finally:
                    self._connection_attempted = False
                raise
            self.is_connected = True

    async def disconnect(self) -> None:
        async with self._lock:
            if not self._connection_attempted:
                return
            try:
                await run_transport_io(self._transport.disconnect)
            finally:
                self.is_connected = False
                self._connection_attempted = False

    async def exchange(self, request: bytes, timeout_s: float | None = None) -> bytes | None:
        """Return raw final NRC/positive response or expected suppressed silence."""
        timeout = self.config.timeout_s if timeout_s is None else timeout_s
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("transaction timeout must be finite and positive")
        deadline = time.monotonic() + timeout
        async with self._lock:
            if not self.is_connected:
                raise TransportError("ISO-TP adapter not connected")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise IsoTpTimeoutError("transaction deadline exceeded while queued")
            return await run_transport_io(
                lambda: self._transaction.exchange(request, remaining)
            )

    async def send_receive(self, request: bytes, timeout_s: float | None = None) -> bytes:
        response = await self.exchange(request, timeout_s)
        # Legacy client API represents expected suppressed silence as empty bytes.
        return b"" if response is None else response

    async def send_receive_with_retry(
        self, request: bytes, timeout_s: float | None = None,
        retry_count: int | None = None,
    ) -> bytes:
        """The transaction adapter never automatically retransmits a UDS request."""
        if retry_count is not None and retry_count != 1:
            raise ValueError("ISO-TP transactions support exactly one send attempt")
        return await self.send_receive(request, timeout_s)
