"""Unit tests for structured frame logging."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from uds_security_platform.transport.base import TransportFrame
from uds_security_platform.transport.frame_logger import FrameLogger


def test_frame_logger_initialization() -> None:
    """Test that frame logger initializes with custom name."""
    with patch("uds_security_platform.transport.frame_logger.get_logger") as mock_get_logger:
        mock_logger = MagicMock()
        mock_get_logger.return_value = mock_logger
        logger = FrameLogger(name="test.frames")
        # The get_logger is called with the provided name
        mock_get_logger.assert_called_once_with("test.frames")


def test_frame_logger_tx_logging() -> None:
    """Test logging of transmitted frames."""
    with patch("uds_security_platform.transport.frame_logger.get_logger") as mock_get_logger:
        mock_logger = MagicMock()
        mock_get_logger.return_value = mock_logger
        
        logger = FrameLogger()
        frame = TransportFrame(arbitration_id=0x123, payload=b"\x01\x02\x03")

        logger.log_tx(frame)

        mock_logger.debug.assert_called_once()
        call_args = mock_logger.debug.call_args
        assert call_args[0][0] == "frame_event"
        assert "structured" in call_args[1]["extra"]
        payload = call_args[1]["extra"]["structured"]
        assert payload["event"] == "transport.tx"
        assert payload["frame"]["arbitration_id"] == 0x123


def test_frame_logger_rx_logging() -> None:
    """Test logging of received frames."""
    with patch("uds_security_platform.transport.frame_logger.get_logger") as mock_get_logger:
        mock_logger = MagicMock()
        mock_get_logger.return_value = mock_logger
        
        logger = FrameLogger()
        frame = TransportFrame(
            arbitration_id=0x456,
            payload=b"\xAA\xBB\xCC",
            timestamp=1234.567,
        )

        logger.log_rx(frame)

        mock_logger.debug.assert_called_once()
        call_args = mock_logger.debug.call_args
        payload = call_args[1]["extra"]["structured"]
        assert payload["event"] == "transport.rx"
        assert payload["frame"]["timestamp"] == 1234.567


def test_frame_logger_with_metadata() -> None:
    """Test logging frames with additional metadata."""
    with patch("uds_security_platform.transport.frame_logger.get_logger") as mock_get_logger:
        mock_logger = MagicMock()
        mock_get_logger.return_value = mock_logger
        
        logger = FrameLogger()
        frame = TransportFrame(arbitration_id=0x789, payload=b"\xFF")
        metadata = {"channel": "ecu_diag", "direction": "outbound"}

        logger.log_tx(frame, metadata=metadata)

        call_args = mock_logger.debug.call_args
        payload = call_args[1]["extra"]["structured"]
        assert payload["metadata"] == metadata


def test_frame_logger_extended_id() -> None:
    """Test logging frames with extended CAN IDs."""
    with patch("uds_security_platform.transport.frame_logger.get_logger") as mock_get_logger:
        mock_logger = MagicMock()
        mock_get_logger.return_value = mock_logger
        
        logger = FrameLogger()
        frame = TransportFrame(
            arbitration_id=0x18DA00F1,
            payload=b"\x10\x20",
            is_extended_id=True,
        )

        logger.log_rx(frame)

        call_args = mock_logger.debug.call_args
        payload = call_args[1]["extra"]["structured"]
        assert payload["frame"]["is_extended_id"] is True
        assert payload["frame"]["arbitration_id"] == 0x18DA00F1


def test_frame_logger_large_payload() -> None:
    """Test logging frames with large payloads."""
    with patch("uds_security_platform.transport.frame_logger.get_logger") as mock_get_logger:
        mock_logger = MagicMock()
        mock_get_logger.return_value = mock_logger
        
        logger = FrameLogger()
        large_payload = bytes(range(256)) * 10
        frame = TransportFrame(arbitration_id=0x100, payload=large_payload)

        logger.log_tx(frame)

        call_args = mock_logger.debug.call_args
        payload = call_args[1]["extra"]["structured"]
        assert len(payload["frame"]["payload"]) == len(large_payload)


def test_frame_logger_thread_safety() -> None:
    """Test that frame logger handles concurrent calls safely."""
    import threading

    with patch("uds_security_platform.transport.frame_logger.get_logger") as mock_get_logger:
        mock_logger = MagicMock()
        mock_get_logger.return_value = mock_logger
        
        logger = FrameLogger()
        errors = []

        def log_frames() -> None:
            try:
                for i in range(10):
                    frame = TransportFrame(
                        arbitration_id=0x100 + i,
                        payload=bytes([i]),
                    )
                    logger.log_tx(frame)
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=log_frames) for _ in range(5)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert not errors, f"Thread safety test failed: {errors}"
        assert mock_logger.debug.call_count >= 50
