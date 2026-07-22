"""Unit tests for UDS Transport Adapter."""

from __future__ import annotations

import asyncio
import pytest

from uds_security_platform.client.transport_adapter import (
    TransportAdapter,
    TransportConfig,
    TransportError,
    TransportTimeoutError,
    MockTransportAdapter,
)


class TestTransportConfig:
    """Tests for TransportConfig."""

    def test_default_config(self) -> None:
        """Test default configuration values."""
        config = TransportConfig()
        
        assert config.timeout_s == 5.0
        assert config.retry_count == 3
        assert config.retry_delay_ms == 100
        assert config.max_payload_size == 4095

    def test_custom_config(self) -> None:
        """Test custom configuration."""
        config = TransportConfig(
            timeout_s=10.0,
            retry_count=5,
            retry_delay_ms=200,
        )
        
        assert config.timeout_s == 10.0
        assert config.retry_count == 5
        assert config.retry_delay_ms == 200


@pytest.mark.asyncio
class TestMockTransportAdapter:
    """Tests for MockTransportAdapter."""

    async def test_connect_disconnect(self) -> None:
        """Test connecting and disconnecting."""
        adapter = MockTransportAdapter()
        assert not adapter.is_connected
        
        await adapter.connect()
        assert adapter.is_connected
        
        await adapter.disconnect()
        assert not adapter.is_connected

    async def test_send_receive(self) -> None:
        """Test sending and receiving."""
        adapter = MockTransportAdapter()
        await adapter.connect()
        
        request = b"\x22\x00\x01"
        response = await adapter.send_receive(request)
        
        assert response[0] == 0x62  # 0x22 + 0x40
        assert response[1:] == b"\x00\x01"

    async def test_send_receive_not_connected(self) -> None:
        """Test sending without connection."""
        adapter = MockTransportAdapter()
        
        with pytest.raises(TransportError, match="not connected"):
            await adapter.send_receive(b"\x22\x00\x01")

    async def test_send_receive_with_retry(self) -> None:
        """Test retry mechanism."""
        adapter = MockTransportAdapter(
            TransportConfig(retry_count=3, retry_delay_ms=10)
        )
        await adapter.connect()
        
        request = b"\x22\x00\x01"
        response = await adapter.send_receive_with_retry(request, retry_count=1)
        
        assert response[0] == 0x62

    async def test_custom_response_handler(self) -> None:
        """Test custom response handler."""
        adapter = MockTransportAdapter()
        await adapter.connect()
        
        def handler(request: bytes) -> bytes:
            return b"\x62\xAA\xBB\xCC"
        
        adapter.set_response_handler(handler)
        response = await adapter.send_receive(b"\x22\x00\x01")
        
        assert response == b"\x62\xAA\xBB\xCC"

    async def test_empty_request_error(self) -> None:
        """Test empty request handling."""
        adapter = MockTransportAdapter()
        await adapter.connect()
        
        with pytest.raises(TransportError, match="Empty request"):
            await adapter.send_receive(b"")
