"""Unit tests for UDS ECU Client."""

from __future__ import annotations

import asyncio
import pytest

from uds_security_platform.client.ecu_client import (
    ECUClient,
    ECUClientConfig,
    ECUClientError,
)
from uds_security_platform.client.transport_adapter import (
    MockTransportAdapter,
    TransportConfig,
)
from uds_security_platform.client.request_scheduler import RequestPriority
from uds_security_platform.protocol.uds.constants import DiagnosticSessionType


@pytest.mark.asyncio
class TestECUClient:
    """Tests for ECUClient."""

    async def test_create_client(self) -> None:
        """Test creating ECU client."""
        client = ECUClient(transport=MockTransportAdapter())
        
        assert not client.is_connected()
        assert client.transport is not None

    async def test_connect_disconnect(self) -> None:
        """Test connecting and disconnecting."""
        client = ECUClient(transport=MockTransportAdapter())
        
        assert not client.is_connected()
        
        await client.connect()
        assert client.is_connected()
        
        await client.disconnect()
        assert not client.is_connected()

    async def test_open_session(self) -> None:
        """Test opening a session."""
        transport = MockTransportAdapter()
        
        def session_handler(request: bytes) -> bytes:
            if request[0] == 0x10:
                return b"\x50" + request[1:2] + b"\x03\xE8\x03\xE8"
            return b"\x7E\x00"
        
        transport.set_response_handler(session_handler)
        client = ECUClient(transport=transport)
        
        await client.connect()
        
        session_info = await client.open_session(DiagnosticSessionType.ExtendedDiagnosticSession)
        
        assert session_info.is_active
        assert session_info.session_type == 0x03
        
        await client.close_session()
        await client.disconnect()

    async def test_close_session(self) -> None:
        """Test closing a session."""
        transport = MockTransportAdapter()
        
        def handler(request: bytes) -> bytes:
            if request[0] == 0x10:
                return b"\x50" + request[1:2] + b"\x03\xE8\x03\xE8"
            return b"\x7E\x00"
        
        transport.set_response_handler(handler)
        client = ECUClient(transport=transport)
        
        await client.connect()
        await client.open_session()
        assert client.is_session_active()
        
        await client.close_session()
        assert not client.is_session_active()
        
        await client.disconnect()

    async def test_unlock_security(self) -> None:
        """Test security unlock."""
        transport = MockTransportAdapter()
        
        def handler(request: bytes) -> bytes:
            if request[0] == 0x10:
                return b"\x50" + request[1:2] + b"\x03\xE8\x03\xE8"
            elif request[0] == 0x27 and request[1] == 0x01:
                return b"\x67\x12\x34\x56\x78"
            elif request[0] == 0x27 and request[1] == 0x02:
                return b"\x67\x00"  # Positive response: 0x67 (0x27+0x40) with padding
            return b"\x7E\x00"
        
        transport.set_response_handler(handler)
        client = ECUClient(transport=transport)
        
        await client.connect()
        await client.open_session()
        
        result = await client.unlock_security()
        
        assert result
        assert client.security_manager.is_unlocked
        
        await client.close_session()
        await client.disconnect()

    async def test_send_request_sync(self) -> None:
        """Test synchronous request sending."""
        transport = MockTransportAdapter()
        client = ECUClient(transport=transport)
        
        await client.connect()
        
        response = await client.send_request_sync(b"\x22\x00\x01")
        
        assert response[0] == 0x62
        
        await client.disconnect()

    async def test_send_request_async(self) -> None:
        """Test asynchronous request queuing."""
        transport = MockTransportAdapter()
        client = ECUClient(transport=transport)
        
        await client.connect()
        
        responses = []
        
        def callback(response: bytes) -> None:
            responses.append(response)
        
        request_id = await client.send_request(
            b"\x22\x00\x01",
            callback=callback,
        )
        
        assert len(request_id) > 0
        
        await asyncio.sleep(0.2)
        assert len(responses) > 0
        
        await client.disconnect()

    async def test_send_request_not_connected(self) -> None:
        """Test sending request without connection."""
        client = ECUClient(transport=MockTransportAdapter())
        
        with pytest.raises(ECUClientError, match="not connected"):
            await client.send_request_sync(b"\x22\x00\x01")

    async def test_open_session_not_connected(self) -> None:
        """Test opening session without connection."""
        client = ECUClient(transport=MockTransportAdapter())
        
        with pytest.raises(ECUClientError, match="not connected"):
            await client.open_session()

    async def test_unlock_without_session(self) -> None:
        """Test unlock without active session."""
        transport = MockTransportAdapter()
        client = ECUClient(transport=transport)
        
        await client.connect()
        
        with pytest.raises(Exception):
            await client.unlock_security()
        
        await client.disconnect()

    async def test_statistics(self) -> None:
        """Test statistics tracking."""
        transport = MockTransportAdapter()
        client = ECUClient(transport=transport)
        
        await client.connect()
        
        # Send multiple requests
        await client.send_request_sync(b"\x22\x00\x01")
        await client.send_request_sync(b"\x22\x00\x02")
        
        stats = client.get_stats()
        
        assert stats.total_requests >= 2
        assert stats.completed_requests >= 2
        
        await client.disconnect()

    async def test_session_info(self) -> None:
        """Test getting session information."""
        transport = MockTransportAdapter()
        
        def handler(request: bytes) -> bytes:
            if request[0] == 0x10:
                return b"\x50" + request[1:2] + b"\x03\xE8\x03\xE8"
            return b"\x7E\x00"
        
        transport.set_response_handler(handler)
        client = ECUClient(transport=transport)
        
        await client.connect()
        
        info = client.get_session_info()
        assert not info.is_active
        
        await client.open_session()
        
        info = client.get_session_info()
        assert info.is_active
        assert info.session_type == 0x03
        
        await client.close_session()
        await client.disconnect()

    async def test_priority_request_processing(self) -> None:
        """Test priority-based request processing."""
        transport = MockTransportAdapter()
        client = ECUClient(transport=transport)
        
        await client.connect()
        
        # Queue low priority request
        request_id_1 = await client.send_request(
            b"\x22\x00\x01",
            priority=RequestPriority.LOW,
        )
        
        # Queue high priority request
        request_id_2 = await client.send_request(
            b"\x22\x00\x02",
            priority=RequestPriority.HIGH,
        )
        
        assert len(request_id_1) > 0
        assert len(request_id_2) > 0
        
        await asyncio.sleep(0.3)
        await client.disconnect()

    async def test_concurrent_sessions(self) -> None:
        """Test multiple client instances."""
        client1 = ECUClient(transport=MockTransportAdapter())
        client2 = ECUClient(transport=MockTransportAdapter())
        
        await client1.connect()
        await client2.connect()
        
        await asyncio.sleep(0.1)
        
        assert client1.is_connected()
        assert client2.is_connected()
        
        await client1.disconnect()
        await client2.disconnect()
