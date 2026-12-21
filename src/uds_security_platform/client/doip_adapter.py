"""Cancellation-safe async adapter for explicitly configured DoIP connections."""

from __future__ import annotations

import asyncio
import time

from uds_security_platform.client.isotp_adapter import run_transport_io
from uds_security_platform.client.transport_adapter import (
    TransportAdapter,
    TransportConfig,
    TransportError,
)
from uds_security_platform.transport.doip_tcp import (
    DoipTcpTransport,
    DoipTimeoutError,
    validate_doip_timeout,
)


class DoipTransportAdapter(TransportAdapter):
    """Serialize operations and drain blocking I/O before cancellation."""

    def __init__(self, transport: DoipTcpTransport, *, timeout_s: float = 5.0) -> None:
        validate_doip_timeout(timeout_s)
        super().__init__(TransportConfig(timeout_s=timeout_s, retry_count=1))
        self._transport = transport
        self._lock = asyncio.Lock()

    @property
    def negotiated_timing(self) -> tuple[float, float]:
        return self._transport.p2_s, self._transport.p2_star_s

    async def connect(self) -> None:
        async with self._lock:
            if self.is_connected:
                return
            try:
                await run_transport_io(self._transport.connect)
            except (Exception, asyncio.CancelledError):
                await run_transport_io(self._transport.close)
                raise
            self.is_connected = True

    async def disconnect(self) -> None:
        async with self._lock:
            try:
                await run_transport_io(self._transport.close)
            finally:
                self.is_connected = False

    async def exchange(self, request: bytes, timeout_s: float | None = None) -> bytes:
        timeout = self.config.timeout_s if timeout_s is None else timeout_s
        validate_doip_timeout(timeout)
        deadline = time.monotonic() + timeout
        async with self._lock:
            if not self.is_connected or not self._transport.is_connected:
                raise TransportError("DoIP adapter not connected")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise DoipTimeoutError("DoIP deadline exceeded while queued")
            try:
                return await run_transport_io(lambda: self._transport.exchange(request, remaining))
            finally:
                self.is_connected = self._transport.is_connected

    async def send_receive(self, request: bytes, timeout_s: float | None = None) -> bytes:
        return await self.exchange(request, timeout_s)

    async def send_receive_with_retry(
        self, request: bytes, timeout_s: float | None = None,
        retry_count: int | None = None,
    ) -> bytes:
        if retry_count is not None and retry_count != 1:
            raise ValueError("DoIP transactions support exactly one send attempt")
        return await self.send_receive(request, timeout_s)
