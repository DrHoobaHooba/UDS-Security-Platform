"""UDS Request Scheduler - Request queuing and scheduling."""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Callable, Optional
from uuid import uuid4

from uds_security_platform.core import ProtocolError
from uds_security_platform.utils.logging import get_logger

logger = get_logger(__name__)


class RequestPriority(IntEnum):
    """Request priority levels (higher = more important)."""

    LOW = 0
    NORMAL = 1
    HIGH = 2
    CRITICAL = 3


@dataclass(slots=True)
class ScheduledRequest:
    """A scheduled UDS request."""

    request_id: str = field(default_factory=lambda: str(uuid4()))
    payload: bytes = field(default_factory=bytes)
    priority: RequestPriority = RequestPriority.NORMAL
    timeout_s: float = 5.0
    max_retries: int = 3
    callback: Optional[Callable[[bytes], None]] = None
    error_callback: Optional[Callable[[Exception], None]] = None
    created_at: float = field(default_factory=time.time)

    def __lt__(self, other: ScheduledRequest) -> bool:
        """Compare requests by priority (for priority queue)."""
        if self.priority != other.priority:
            return self.priority > other.priority  # Higher priority = lower value in heap
        return self.created_at < other.created_at  # FIFO for same priority


@dataclass(slots=True)
class RequestStats:
    """Statistics for request scheduler."""

    total_requests: int = 0
    completed_requests: int = 0
    failed_requests: int = 0
    average_latency_ms: float = 0.0
    total_latency_ms: float = 0.0


class SchedulerError(ProtocolError):
    """Raised when scheduler operation fails."""

    pass


class RequestScheduler:
    """Manages request queuing, scheduling, and execution."""

    def __init__(
        self,
        max_queue_size: int = 1000,
        worker_count: int = 1,
    ) -> None:
        """Initialize request scheduler.

        Args:
            max_queue_size: Maximum pending requests.
            worker_count: Number of worker tasks.
        """
        self.max_queue_size = max_queue_size
        self.worker_count = worker_count
        self.queue: asyncio.PriorityQueue[tuple[RequestPriority, ScheduledRequest]] = (
            asyncio.PriorityQueue(maxsize=max_queue_size)
        )
        self.stats = RequestStats()
        self._workers: list[asyncio.Task[None]] = []
        self._running = False
        self._send_func: Optional[Callable[[bytes], Any]] = None
        self._lock = asyncio.Lock()

    async def start(
        self,
        send_func: Callable[[bytes], Any],
    ) -> None:
        """Start scheduler with send function.

        Args:
            send_func: Function to send requests: async send_func(bytes) -> bytes
        """
        async with self._lock:
            if self._running:
                raise SchedulerError("Scheduler already running")

            self._send_func = send_func
            self._running = True
            logger.info("Request scheduler started", extra={"workers": self.worker_count})

            # Start worker tasks
            for i in range(self.worker_count):
                task = asyncio.create_task(self._worker_loop(i))
                self._workers.append(task)

    async def stop(self) -> None:
        """Cancel pending work and drain in-flight transport cancellation."""
        async with self._lock:
            if not self._running:
                return

            self._running = False
            logger.info("Request scheduler stopping")

            for worker in self._workers:
                worker.cancel()

        # Wait for workers to complete
        await asyncio.gather(*self._workers, return_exceptions=True)
        self._workers.clear()
        while not self.queue.empty():
            _, request = self.queue.get_nowait()
            self._report_cancelled(request)
            self.queue.task_done()
        logger.info("Request scheduler stopped")

    def _report_cancelled(self, request: ScheduledRequest) -> None:
        self.stats.failed_requests += 1
        if request.error_callback:
            try:
                request.error_callback(SchedulerError("Scheduler stopped; request cancelled"))
            except Exception:
                logger.exception("Request cancellation callback failed")

    async def queue_request(
        self,
        payload: bytes,
        priority: RequestPriority = RequestPriority.NORMAL,
        timeout_s: float = 5.0,
        max_retries: int = 3,
        callback: Optional[Callable[[bytes], None]] = None,
        error_callback: Optional[Callable[[Exception], None]] = None,
    ) -> str:
        """Queue a request for execution.

        Args:
            payload: Request payload bytes.
            priority: Request priority level.
            timeout_s: Request timeout.
            max_retries: Maximum retries.
            callback: Success callback.
            error_callback: Error callback.

        Returns:
            Request ID for tracking.

        Raises:
            SchedulerError: If queue is full or scheduler not running.
        """
        if not self._running:
            raise SchedulerError("Scheduler not running")

        request = ScheduledRequest(
            payload=payload,
            priority=priority,
            timeout_s=timeout_s,
            max_retries=max_retries,
            callback=callback,
            error_callback=error_callback,
        )

        try:
            self.queue.put_nowait((priority, request))
            self.stats.total_requests += 1
            logger.debug(
                f"Request queued: {request.request_id[:8]}",
                extra={"priority": priority.name, "queue_size": self.queue.qsize()},
            )
            return request.request_id
        except asyncio.QueueFull:
            raise SchedulerError("Request queue full")

    async def _worker_loop(self, worker_id: int) -> None:
        """Worker loop to process queued requests.

        Args:
            worker_id: Worker identifier.
        """
        logger.debug(f"Request worker {worker_id} started")

        while self._running:
            try:
                # Get next request
                _, request = await asyncio.wait_for(
                    self.queue.get(),
                    timeout=1.0,
                )

                try:
                    await self._execute_request(request, worker_id)
                except asyncio.CancelledError:
                    self._report_cancelled(request)
                    raise
                finally:
                    self.queue.task_done()

            except asyncio.TimeoutError:
                # Queue timeout is normal when idle
                pass
            except Exception as exc:  # pragma: no cover
                logger.error(
                    f"Worker {worker_id} error",
                    extra={"error": str(exc)},
                )

        logger.debug(f"Request worker {worker_id} stopped")

    async def _execute_request(
        self,
        request: ScheduledRequest,
        worker_id: int,
    ) -> None:
        """Execute a single request with retries.

        Args:
            request: Request to execute.
            worker_id: Worker executing request.
        """
        if not self._send_func:
            logger.error("Send function not configured")
            return

        logger.debug(
            f"Executing request {request.request_id[:8]}",
            extra={"worker": worker_id, "retries": request.max_retries},
        )

        import time

        start_time = time.time()
        last_error: Optional[Exception] = None

        for attempt in range(request.max_retries):
            try:
                response = await asyncio.wait_for(
                    self._send_func(request.payload),
                    timeout=request.timeout_s,
                )

                elapsed_ms = (time.time() - start_time) * 1000
                self.stats.completed_requests += 1
                self.stats.total_latency_ms += elapsed_ms
                self.stats.average_latency_ms = (
                    self.stats.total_latency_ms / self.stats.completed_requests
                )

                logger.debug(
                    f"Request {request.request_id[:8]} completed",
                    extra={
                        "attempt": attempt + 1,
                        "latency_ms": elapsed_ms,
                        "response_len": len(response) if response else 0,
                    },
                )

                if request.callback:
                    try:
                        request.callback(response)
                    except Exception as exc:  # pragma: no cover
                        logger.error(
                            f"Request callback error: {exc}",
                            extra={"request_id": request.request_id[:8]},
                        )

                return

            except asyncio.TimeoutError as e:
                last_error = e
                logger.warning(
                    f"Request {request.request_id[:8]} timeout on attempt {attempt + 1}",
                    extra={"timeout_s": request.timeout_s},
                )
            except Exception as e:
                last_error = e
                logger.warning(
                    f"Request {request.request_id[:8]} failed on attempt {attempt + 1}",
                    extra={"error": str(e)},
                )

            if attempt < request.max_retries - 1:
                await asyncio.sleep(0.1)  # Retry delay

        # All retries failed
        self.stats.failed_requests += 1
        error_msg = f"Request failed after {request.max_retries} attempts"

        logger.error(
            f"Request {request.request_id[:8]} failed",
            extra={
                "attempts": request.max_retries,
                "error": str(last_error) if last_error else "Unknown error",
            },
        )

        if request.error_callback:
            try:
                request.error_callback(last_error or Exception(error_msg))
            except Exception as exc:  # pragma: no cover
                logger.error(
                    f"Error callback failed: {exc}",
                    extra={"request_id": request.request_id[:8]},
                )

    def get_stats(self) -> RequestStats:
        """Get scheduler statistics.

        Returns:
            Current statistics.
        """
        return self.stats

    def reset_stats(self) -> None:
        """Reset statistics."""
        self.stats = RequestStats()
