"""Unit tests for UDS Security Manager."""

from __future__ import annotations

import asyncio
import pytest

from uds_security_platform.client.security_manager import (
    SecurityManager,
    XORSecurityAlgorithm,
    SecurityError,
    SecurityAccessDeniedError,
)


class TestXORSecurityAlgorithm:
    """Tests for XOR security algorithm."""

    def test_xor_algorithm(self) -> None:
        """Test XOR key calculation."""
        algo = XORSecurityAlgorithm(xor_mask=b"\xAA")
        seed = b"\x12\x34\x56\x78"
        key = algo.calculate_key(seed)
        
        expected = bytes(b ^ 0xAA for b in seed)
        assert key == expected

    def test_xor_algorithm_multi_byte_mask(self) -> None:
        """Test XOR with multi-byte mask."""
        algo = XORSecurityAlgorithm(xor_mask=b"\xAA\x55")
        seed = b"\x12\x34\x56\x78"
        key = algo.calculate_key(seed)
        
        expected = b"\xB8\x61\xFC\x2D"
        assert key == expected


@pytest.mark.asyncio
class TestSecurityManager:
    """Tests for SecurityManager."""

    async def test_create_security_manager(self) -> None:
        """Test creating security manager."""
        async def dummy_send(payload: bytes) -> bytes:
            return b"\x67\x12\x34\x56\x78"
        
        manager = SecurityManager(dummy_send)
        
        assert not manager.is_unlocked

    async def test_unlock_success(self) -> None:
        """Test successful unlock."""
        async def dummy_send(payload: bytes) -> bytes:
            if payload[0] == 0x27 and payload[1] == 0x01:
                # Seed request
                return b"\x67\x12\x34\x56\x78"
            elif payload[0] == 0x27 and payload[1] == 0x02:
                # Key response (success)
                return b"\x67"
            return b"\x7E\x00"
        
        manager = SecurityManager(dummy_send)
        result = await manager.unlock(security_level=0x01)
        
        assert result
        assert manager.is_unlocked

    async def test_unlock_invalid_seed_response(self) -> None:
        """Test handling invalid seed response."""
        async def dummy_send(payload: bytes) -> bytes:
            return b"\x7F\x27\x35"  # Negative response
        
        manager = SecurityManager(dummy_send)
        
        with pytest.raises(SecurityError):
            await manager.unlock()

    async def test_unlock_access_denied(self) -> None:
        """Test handling access denied response."""
        async def dummy_send(payload: bytes) -> bytes:
            if payload[0] == 0x27 and payload[1] == 0x01:
                return b"\x67\x12\x34\x56\x78"
            else:
                # Key response (denied)
                return b"\x7F\x27\x35"
        
        manager = SecurityManager(dummy_send)
        
        with pytest.raises(SecurityAccessDeniedError):
            await manager.unlock()

    async def test_unlock_timeout(self) -> None:
        """Test unlock timeout."""
        async def dummy_send(payload: bytes) -> bytes:
            await asyncio.sleep(10.0)
            return b"\x67\x12\x34\x56\x78"
        
        manager = SecurityManager(dummy_send)
        
        with pytest.raises(SecurityError, match="timeout"):
            await manager.unlock()

    async def test_unlock_with_custom_algorithm(self) -> None:
        """Test unlock with custom algorithm."""
        class CustomAlgorithm:
            def calculate_key(self, seed: bytes) -> bytes:
                return b"\xFF" * len(seed)
        
        requests = []
        
        async def dummy_send(payload: bytes) -> bytes:
            requests.append(payload)
            if payload[0] == 0x27 and payload[1] == 0x01:
                return b"\x67\x12\x34\x56\x78"
            elif payload[0] == 0x27 and payload[1] == 0x02:
                return b"\x67"
            return b"\x7E\x00"
        
        manager = SecurityManager(dummy_send, algorithm=CustomAlgorithm())
        result = await manager.unlock()
        
        assert result
        # Key request should contain custom key
        assert requests[1][2:] == b"\xFF\xFF\xFF\xFF"

    async def test_set_algorithm(self) -> None:
        """Test changing security algorithm."""
        async def dummy_send(payload: bytes) -> bytes:
            return b"\x67\x12\x34\x56\x78"
        
        manager = SecurityManager(dummy_send)
        algo = XORSecurityAlgorithm(xor_mask=b"\x55")
        
        manager.set_algorithm(algo)
        assert manager.algorithm is algo

    async def test_reset_security(self) -> None:
        """Test resetting security state."""
        async def dummy_send(payload: bytes) -> bytes:
            if payload[0] == 0x27 and payload[1] == 0x01:
                return b"\x67\x12\x34\x56\x78"
            elif payload[0] == 0x27 and payload[1] == 0x02:
                return b"\x67"
            return b"\x7E\x00"
        
        manager = SecurityManager(dummy_send)
        
        # Unlock
        await manager.unlock()
        assert manager.is_unlocked
        
        # Reset
        manager.reset()
        assert not manager.is_unlocked

    async def test_concurrent_unlock_attempts(self) -> None:
        """Test concurrent unlock attempts."""
        call_count = 0
        
        async def dummy_send(payload: bytes) -> bytes:
            nonlocal call_count
            call_count += 1
            
            if payload[0] == 0x27 and payload[1] == 0x01:
                return b"\x67\x12\x34\x56\x78"
            elif payload[0] == 0x27 and payload[1] == 0x02:
                return b"\x67"
            return b"\x7E\x00"
        
        manager = SecurityManager(dummy_send)
        
        # Try concurrent unlocks
        results = await asyncio.gather(
            manager.unlock(),
            manager.unlock(),
            return_exceptions=True,
        )
        
        # Should have at least one success
        assert any(r is True for r in results if not isinstance(r, Exception))
