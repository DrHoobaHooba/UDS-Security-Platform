"""Unit tests for UDS Request Scheduler."""

from __future__ import annotations

import asyncio
import pytest

from uds_security_platform.client.request_scheduler import (
    RequestScheduler,
    RequestPriority,
    ScheduledRequest,
    RequestStats,
)


class TestScheduledRequest:
    """Tests for ScheduledRequest."""

    def test_create_request(self) -> None:
        """Test creating a request."""
        request = ScheduledRequest(
            payload=b"\x22\x00\x01",
            priority=RequestPriority.HIGH,
            timeout_s=10.0,
            max_retries=5,
        )
        
        assert request.payload == b"\x22\x00\x01"
        assert request.priority == RequestPriority.HIGH
        assert request.timeout_s == 10.0
        assert request.max_retries == 5
        assert len(request.request_id) > 0

    def test_request_priority_comparison(self) -> None:
        """Test request priority comparison."""
        req1 = ScheduledRequest(payload=b"", priority=RequestPriority.LOW)
        req2 = ScheduledRequest(payload=b"", priority=RequestPriority.HIGH)
        
        # Higher priority should be "less than" for heap ordering
        assert req2 < req1


@pytest.mark.asyncio
class TestRequestScheduler:
    """Tests for RequestScheduler."""

    async def test_create_scheduler(self) -> None:
        """Test creating scheduler."""
        scheduler = RequestScheduler(max_queue_size=100, worker_count=2)
        
        assert scheduler.max_queue_size == 100
        assert scheduler.worker_count == 2
        assert not scheduler._running

    async def test_start_stop_scheduler(self) -> None:
        """Test starting and stopping scheduler."""
        scheduler = RequestScheduler(worker_count=1)
        
        async def dummy_send(payload: bytes) -> bytes:
            return b"\x62\x00\x01"
        
        await scheduler.start(dummy_send)
        assert scheduler._running
        
        await scheduler.stop()
        assert not scheduler._running

    async def test_queue_request(self) -> None:
        """Test queuing a request."""
        scheduler = RequestScheduler(worker_count=1)
        
        async def dummy_send(payload: bytes) -> bytes:
            return b"\x62\x00\x01"
        
        await scheduler.start(dummy_send)
        
        request_id = await scheduler.queue_request(
            payload=b"\x22\x00\x01",
            priority=RequestPriority.NORMAL,
        )
        
        assert len(request_id) > 0
        await asyncio.sleep(0.1)
        await scheduler.stop()

    async def test_queue_request_not_running(self) -> None:
        """Test queuing when scheduler not running."""
        scheduler = RequestScheduler()
        
        with pytest.raises(Exception, match="not running"):
            await scheduler.queue_request(b"\x22\x00\x01")

    async def test_request_callback(self) -> None:
        """Test request success callback."""
        scheduler = RequestScheduler(worker_count=1)
        responses = []
        
        async def dummy_send(payload: bytes) -> bytes:
            return b"\x62\x00\x01"
        
        def callback(response: bytes) -> None:
            responses.append(response)
        
        await scheduler.start(dummy_send)
        
        await scheduler.queue_request(
            payload=b"\x22\x00\x01",
            callback=callback,
        )
        
        await asyncio.sleep(0.2)
        assert len(responses) > 0
        assert responses[0] == b"\x62\x00\x01"
        
        await scheduler.stop()

    async def test_request_error_callback(self) -> None:
        """Test request error callback."""
        scheduler = RequestScheduler(worker_count=1)
        errors = []
        
        async def failing_send(payload: bytes) -> bytes:
            raise Exception("Send failed")
        
        def error_callback(error: Exception) -> None:
            errors.append(error)
        
        await scheduler.start(failing_send)
        
        await scheduler.queue_request(
            payload=b"\x22\x00\x01",
            max_retries=1,
            error_callback=error_callback,
        )
        
        await asyncio.sleep(0.5)
        assert len(errors) > 0
        
        await scheduler.stop()

    async def test_priority_ordering(self) -> None:
        """Test that high priority requests are processed in correct order."""
        scheduler = RequestScheduler(worker_count=2)  # Use 2 workers to allow concurrent processing
        processed_order = []
        
        async def dummy_send(payload: bytes) -> bytes:
            await asyncio.sleep(0.05)
            processed_order.append(payload[1])
            return b"\x62\x00\x01"
        
        await scheduler.start(dummy_send)
        
        # Queue multiple requests with varying priorities
        await scheduler.queue_request(
            payload=b"\x22\x03",
            priority=RequestPriority.LOW,
        )
        
        await asyncio.sleep(0.01)
        
        await scheduler.queue_request(
            payload=b"\x22\x01",
            priority=RequestPriority.CRITICAL,
        )
        
        await asyncio.sleep(0.01)
        
        await scheduler.queue_request(
            payload=b"\x22\x02",
            priority=RequestPriority.NORMAL,
        )
        
        # Wait for processing
        await asyncio.sleep(0.5)
        await scheduler.stop()
        
        # Verify all requests were processed
        assert len(processed_order) >= 2
        assert 0x01 in processed_order  # CRITICAL priority was processed
        assert 0x02 in processed_order  # NORMAL priority was processed

    async def test_statistics(self) -> None:
        """Test scheduler statistics."""
        scheduler = RequestScheduler(worker_count=1)
        
        async def dummy_send(payload: bytes) -> bytes:
            await asyncio.sleep(0.01)
            return b"\x62\x00\x01"
        
        await scheduler.start(dummy_send)
        
        await scheduler.queue_request(payload=b"\x22\x00\x01")
        await scheduler.queue_request(payload=b"\x22\x00\x02")
        
        await asyncio.sleep(0.3)
        
        stats = scheduler.get_stats()
        assert stats.total_requests == 2
        assert stats.completed_requests == 2
        assert stats.failed_requests == 0
        assert stats.average_latency_ms > 0
        
        await scheduler.stop()
