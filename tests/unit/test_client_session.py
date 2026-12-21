"""Unit tests for UDS Session Manager."""

from __future__ import annotations

import asyncio
import pytest

from uds_security_platform.client.session_manager import (
    SessionManager,
    SessionInfo,
    SessionError,
)
from uds_security_platform.protocol.uds.constants import DiagnosticSessionType


@pytest.mark.asyncio
class TestSessionManager:
    """Tests for SessionManager."""

    async def test_create_session_manager(self) -> None:
        """Test creating session manager."""
        async def dummy_send(payload: bytes) -> bytes:
            return b"\x50" + payload[1:2] + b"\x03\xE8\x03\xE8"
        
        manager = SessionManager(dummy_send)
        
        assert not manager.is_session_active()
        assert manager.info.is_active is False

    async def test_open_session(self) -> None:
        """Test opening a session."""
        async def dummy_send(payload: bytes) -> bytes:
            if payload[0] == 0x10:
                return b"\x50" + payload[1:2] + b"\x03\xE8\x03\xE8"
            return b"\x7E\x00"
        
        manager = SessionManager(dummy_send)
        info = await manager.open_session(DiagnosticSessionType.ExtendedDiagnosticSession)
        
        assert info.is_active
        assert info.session_type == 0x03
        assert info.p2_ms == 1000
        assert info.p2_star_ms == 10000

    async def test_close_session(self) -> None:
        """Test closing a session."""
        async def dummy_send(payload: bytes) -> bytes:
            if payload[0] == 0x10:
                return b"\x50" + payload[1:2] + b"\x03\xE8\x03\xE8"
            elif payload[0] == 0x10 and payload[1] == 0x01:
                return b"\x50\x01\x03\xE8\x27\x10"
            return b"\x7E\x00"
        
        manager = SessionManager(dummy_send)
        await manager.open_session()
        assert manager.is_session_active()
        
        await manager.close_session()
        assert not manager.is_session_active()

    async def test_open_session_invalid_response(self) -> None:
        """Test handling invalid session response."""
        async def dummy_send(payload: bytes) -> bytes:
            return b"\x7F\x10\x35"  # Negative response
        
        manager = SessionManager(dummy_send)
        
        with pytest.raises(SessionError):
            await manager.open_session()

    async def test_open_session_timeout(self) -> None:
        """Test session open timeout."""
        async def dummy_send(payload: bytes) -> bytes:
            await asyncio.sleep(10.0)
            return b"\x50" + payload[1:2] + b"\x03\xE8\x03\xE8"
        
        manager = SessionManager(dummy_send)
        
        with pytest.raises(SessionError, match="timeout"):
            await manager.open_session()

    async def test_session_info(self) -> None:
        """Test getting session info."""
        async def dummy_send(payload: bytes) -> bytes:
            if payload[0] == 0x10:
                return b"\x50" + payload[1:2] + b"\x03\xE8\x03\xE8"
            return b"\x7E\x00"
        
        manager = SessionManager(dummy_send)
        
        # Before session
        assert not manager.is_session_active()
        
        # Open session
        await manager.open_session()
        assert manager.is_session_active()
        
        info = manager.get_session_info()
        assert info.is_active
        assert info.session_type == 0x03

    async def test_session_age(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Test session age calculation."""
        async def dummy_send(payload: bytes) -> bytes:
            if payload[0] == 0x10:
                return b"\x50" + payload[1:2] + b"\x03\xE8\x03\xE8"
            return b"\x7E\x00"
        
        manager = SessionManager(dummy_send)
        
        await manager.open_session()
        monkeypatch.setattr("time.perf_counter", lambda: manager._activated_monotonic + 0.125)
        monkeypatch.setattr("time.time", lambda: 0.0)
        
        age = manager.get_session_age_ms()
        assert age == pytest.approx(125.0)
        await manager.close_session()

    async def test_tester_present_periodic(self) -> None:
        """Test periodic TesterPresent."""
        requests = []
        
        async def dummy_send(payload: bytes) -> bytes:
            requests.append(payload)
            if payload[0] == 0x10:
                return b"\x50" + payload[1:2] + b"\x03\xE8\x03\xE8"
            elif payload[0] == 0x3E:
                return b"\x7E\x00"
            return b"\x7E\x00"
        
        manager = SessionManager(
            dummy_send,
            tester_present_interval_ms=100,
        )
        
        await manager.open_session()
        await asyncio.sleep(0.25)
        await manager.close_session()
        
        # Should have open + at least 1 TesterPresent + close
        tester_present_requests = [r for r in requests if r[0] == 0x3E]
        assert len(tester_present_requests) >= 1

    async def test_concurrent_operations(self) -> None:
        """Test thread-safe concurrent operations."""
        async def dummy_send(payload: bytes) -> bytes:
            if payload[0] == 0x10:
                return b"\x50" + payload[1:2] + b"\x03\xE8\x03\xE8"
            return b"\x7E\x00"
        
        manager = SessionManager(dummy_send)
        
        async def open_close():
            await manager.open_session()
            await asyncio.sleep(0.05)
            await manager.close_session()
        
        # Run multiple concurrent operations
        await asyncio.gather(open_close(), open_close(), return_exceptions=True)
