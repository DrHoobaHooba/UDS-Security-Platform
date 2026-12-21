"""Comprehensive edge case tests for transport layer."""

from __future__ import annotations

import pytest

from uds_security_platform.transport.base import TransportFrame, validate_payload
from uds_security_platform.transport.exceptions import (
    FrameFormatError,
    IsoTpFlowControlError,
    IsoTpTimeoutError,
)
from uds_security_platform.transport.isotp.transport import IsoTpTransport
from uds_security_platform.transport.models import IsoTpChannelConfig


class _MockTransport:
    """Mock transport for ISO-TP edge case testing."""

    def __init__(self) -> None:
        self.frames: list[TransportFrame] = []
        self.incoming: list[TransportFrame] = []
        self.incoming_index = 0

    def connect(self) -> None:
        pass

    def disconnect(self) -> None:
        pass

    def send(self, frame: TransportFrame) -> None:
        self.frames.append(frame)

    def receive(self, timeout_s: float) -> TransportFrame | None:
        if self.incoming_index < len(self.incoming):
            frame = self.incoming[self.incoming_index]
            self.incoming_index += 1
            return frame
        return None


class TestPayloadValidation:
    """Tests for payload validation."""

    def test_validate_payload_accepts_bytes(self) -> None:
        """Payload validation should accept bytes."""
        validate_payload(b"\x00\x01\x02")

    def test_validate_payload_accepts_bytearray(self) -> None:
        """Payload validation should accept bytearray."""
        validate_payload(bytearray(b"\x00\x01\x02"))

    def test_validate_payload_rejects_string(self) -> None:
        """Payload validation should reject strings."""
        with pytest.raises(ValueError, match="must be bytes-like"):
            validate_payload("not bytes")  # type: ignore

    def test_validate_payload_rejects_int(self) -> None:
        """Payload validation should reject integers."""
        with pytest.raises(ValueError, match="must be bytes-like"):
            validate_payload(12345)  # type: ignore

    def test_validate_payload_rejects_oversized(self) -> None:
        """Payload validation should reject payloads exceeding max size."""
        with pytest.raises(ValueError, match="exceeds max size"):
            validate_payload(b"\x00" * 100, max_size=64)

    def test_validate_payload_accepts_max_size(self) -> None:
        """Payload validation should accept payloads at max size."""
        validate_payload(b"\x00" * 64, max_size=64)

    def test_validate_payload_empty(self) -> None:
        """Payload validation should accept empty payloads."""
        validate_payload(b"", max_size=64)


class TestIsoTpSingleFrame:
    """Tests for ISO-TP single frame handling."""

    def test_single_frame_max_7_bytes(self) -> None:
        """Single frame supports up to 7 bytes of payload."""
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708)

        for length in range(1, 8):
            transport.frames = []
            payload = bytes(range(length))
            isotp.send_payload(channel, payload)
            assert len(transport.frames) == 1
            assert transport.frames[0].payload[0] == length

    def test_single_frame_7_bytes_exact(self) -> None:
        """Single frame with exactly 7 bytes."""
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708)

        payload = bytes([1, 2, 3, 4, 5, 6, 7])
        isotp.send_payload(channel, payload)
        assert transport.frames[0].payload[0] == 7
        assert transport.frames[0].payload[1:8] == payload

    def test_single_frame_receive(self) -> None:
        """Receive single frame payload."""
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708)

        # Single frame with 3 bytes
        transport.incoming = [
            TransportFrame(arbitration_id=0x708, payload=bytes([0x03, 0xAA, 0xBB, 0xCC, 0, 0, 0, 0]))
        ]
        data = isotp.receive_payload(channel, timeout_s=0.1)
        assert data == b"\xAA\xBB\xCC"

    def test_extended_addressing_single_frames_add_and_validate_address_bytes(self) -> None:
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(
            tx_id=0x700, rx_id=0x708, tx_address=0xF1, rx_address=0xF9,
        )
        isotp.send_payload(channel, b"\x22\xF1\x90")
        assert transport.frames[0].payload == bytes.fromhex("F10322F190000000")

        transport.incoming = [
            TransportFrame(0x708, bytes.fromhex("F80362F190AA0000")),
            TransportFrame(0x708, bytes.fromhex("F90662F190AABBCC")),
        ]
        assert isotp.receive_payload(channel, timeout_s=0.1) == bytes.fromhex("62F190AABBCC")

    def test_extended_addressing_multiframe_send_and_receive(self) -> None:
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(
            tx_id=0x700, rx_id=0x708, tx_address=0xF1, rx_address=0xF9,
        )
        transport.incoming = [
            TransportFrame(0x708, bytes.fromhex("F930000000000000")),
        ]
        payload = bytes(range(1, 13))
        isotp.send_payload(channel, payload)
        assert transport.frames[0].payload == bytes.fromhex("F1100C0102030405")
        assert transport.frames[1].payload[:8] == bytes.fromhex("F121060708090A0B")
        assert transport.frames[2].payload == bytes.fromhex("F1220C0000000000")

        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        transport.incoming = [
            TransportFrame(0x708, bytes.fromhex("F9100D0102030405")),
            TransportFrame(0x708, bytes.fromhex("F921060708090A0B")),
            TransportFrame(0x708, bytes.fromhex("F9220C0D00000000")),
        ]
        assert isotp.receive_payload(channel, timeout_s=0.1) == bytes(range(1, 14))
        assert transport.frames == [
            TransportFrame(0x700, bytes.fromhex("F130000000000000")),
        ]

    def test_extended_addressing_receives_seven_byte_multiframe_payload(self) -> None:
        transport = _MockTransport()
        transport.incoming = [
            TransportFrame(0x708, bytes.fromhex("F910070102030405")),
            TransportFrame(0x708, bytes.fromhex("F921060700000000")),
        ]
        channel = IsoTpChannelConfig(0x700, 0x708, tx_address=0xF1, rx_address=0xF9)
        assert IsoTpTransport(transport).receive_payload(channel, 0.1) == bytes(range(1, 8))
        assert transport.frames[0].payload == bytes.fromhex("F130000000000000")

    def test_extended_addressing_requires_address_pair_and_valid_n_cr(self) -> None:
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        with pytest.raises(ValueError, match="configured together"):
            isotp.send_payload(IsoTpChannelConfig(0x700, 0x708, tx_address=0xF1), b"\x22")
        with pytest.raises(ValueError, match="N_Cr"):
            isotp.receive_payload(
                IsoTpChannelConfig(0x700, 0x708, n_cr_timeout_s=0), timeout_s=0.1
            )

    def test_mixed_addressing_requires_29_bit_ids_and_address_bytes(self) -> None:
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        with pytest.raises(ValueError, match="29-bit"):
            isotp.send_payload(
                IsoTpChannelConfig(
                    0x700, 0x708, tx_address=0xF1, rx_address=0xF9,
                    addressing_mode="mixed",
                ),
                b"\x22",
            )
        with pytest.raises(ValueError, match="requires paired address bytes"):
            isotp.send_payload(
                IsoTpChannelConfig(
                    0x18DA00F1, 0x18DAF100, is_extended_id=True,
                    addressing_mode="mixed",
                ),
                b"\x22",
            )

    def test_mixed_addressing_uses_address_prefix_with_extended_can_ids(self) -> None:
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(
            0x18DA00F1,
            0x18DAF100,
            is_extended_id=True,
            tx_address=0xF1,
            rx_address=0xF9,
            addressing_mode="mixed",
        )
        isotp.send_payload(channel, b"\x22\xF1\x90")
        assert transport.frames == [
            TransportFrame(
                0x18DA00F1,
                bytes.fromhex("F10322F190000000"),
                is_extended_id=True,
            )
        ]

        transport.incoming = [
            TransportFrame(
                0x18DAF100,
                bytes.fromhex("F90462F190AA0000"),
                is_extended_id=True,
            )
        ]
        assert isotp.receive_payload(channel, timeout_s=0.1) == bytes.fromhex(
            "62F190AA"
        )

    def test_n_cr_timeout_is_reported_for_missing_consecutive_frame(self) -> None:
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(0x700, 0x708, timeout_s=0.1, n_cr_timeout_s=0.01)
        transport.incoming = [
            TransportFrame(0x708, bytes.fromhex("1008010203040506")),
        ]
        with pytest.raises(IsoTpTimeoutError, match="N_Cr"):
            isotp.receive_payload(channel, timeout_s=0.1)


class TestIsoTpMultiFrame:
    """Tests for ISO-TP multi-frame handling."""

    def test_multiframe_8_bytes_payload(self) -> None:
        """Multi-frame with 8 bytes (minimum for multi-frame)."""
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708, timeout_s=1.0)

        # Set up flow control response
        transport.incoming = [
            TransportFrame(arbitration_id=0x708, payload=bytes([0x30, 0x00, 0x00, 0, 0, 0, 0, 0]))
        ]

        payload = bytes(range(8))
        isotp.send_payload(channel, payload)

        # Should send first frame and at least one consecutive frame
        assert len(transport.frames) >= 2
        assert (transport.frames[0].payload[0] >> 4) == 0x1

    def test_multiframe_sequence_numbers(self) -> None:
        """Consecutive frames use wrapping sequence numbers."""
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708, timeout_s=1.0)

        transport.incoming = [
            TransportFrame(arbitration_id=0x708, payload=bytes([0x30, 0x00, 0x00, 0, 0, 0, 0, 0]))
        ]

        payload = bytes(range(50))
        isotp.send_payload(channel, payload)

        # Check consecutive frame sequence numbers
        for i, frame in enumerate(transport.frames[1:], start=1):
            sn = frame.payload[0] & 0x0F
            expected_sn = i % 16
            assert sn == expected_sn

    def test_multiframe_receive_reassembly(self) -> None:
        """Receive and reassemble multi-frame payload."""
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708)

        # First frame: 20 bytes total, 6 bytes in first frame
        first = TransportFrame(
            arbitration_id=0x708,
            payload=bytes([0x10, 0x14, 1, 2, 3, 4, 5, 6]),
        )
        # Consecutive frame 1: 7 bytes (7-13)
        cf1 = TransportFrame(
            arbitration_id=0x708,
            payload=bytes([0x21, 7, 8, 9, 10, 11, 12, 13]),
        )
        # Consecutive frame 2: 7 bytes (14-20)
        cf2 = TransportFrame(
            arbitration_id=0x708,
            payload=bytes([0x22, 14, 15, 16, 17, 18, 19, 20]),
        )

        transport.incoming = [first, cf1, cf2]
        data = isotp.receive_payload(channel, timeout_s=0.1)

        assert data == bytes(range(1, 21))
        # Flow control should have been sent
        assert any(f.arbitration_id == 0x700 for f in transport.frames)


class TestIsoTpFlowControl:
    """Tests for ISO-TP flow control handling."""

    def test_n_bs_caps_each_wait_without_extending_overall_send_deadline(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        clock = [0.0]
        budgets: list[float] = []
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(0x700, 0x708, timeout_s=0.25, n_bs_timeout_s=0.1)

        def receive_matching(_channel: IsoTpChannelConfig, timeout_s: float) -> TransportFrame | None:
            budgets.append(timeout_s)
            clock[0] += 0.09
            if len(budgets) <= 2:
                return TransportFrame(0x708, bytes.fromhex("3100000000000000"))
            return None

        class FakeClock:
            @staticmethod
            def monotonic() -> float:
                return clock[0]

        monkeypatch.setattr("uds_security_platform.transport.isotp.transport.time", FakeClock)
        monkeypatch.setattr(isotp, "_receive_matching", receive_matching)
        with pytest.raises(IsoTpTimeoutError, match="N_Bs"):
            isotp.send_payload(channel, bytes(range(8)))
        assert budgets == pytest.approx([0.1, 0.1, 0.07])
        assert len(transport.frames) == 1

    @pytest.mark.parametrize("timeout", [0.0, -1.0, float("inf"), float("nan"), True])
    def test_invalid_n_bs_is_rejected_before_send(self, timeout: float) -> None:
        transport = _MockTransport()
        with pytest.raises(ValueError, match="N_Bs"):
            IsoTpTransport(transport).send_payload(
                IsoTpChannelConfig(0x700, 0x708, n_bs_timeout_s=timeout), bytes(range(8))
            )
        assert transport.frames == []

    def test_flow_control_continue(self) -> None:
        """Flow control continue (CTS) is accepted."""
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708, timeout_s=1.0)

        transport.incoming = [
            TransportFrame(arbitration_id=0x708, payload=bytes([0x30, 0x00, 0x00, 0, 0, 0, 0, 0]))
        ]

        payload = bytes(range(20))
        isotp.send_payload(channel, payload)
        # Should complete without error

    def test_flow_control_wait_without_continue_times_out(self) -> None:
        """WAIT must eventually be followed by CTS."""
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708, timeout_s=0.1)

        transport.incoming = [
            TransportFrame(arbitration_id=0x708, payload=bytes([0x31, 0x00, 0x00, 0, 0, 0, 0, 0]))
        ]

        with pytest.raises(IsoTpTimeoutError, match="flow control"):
            isotp.send_payload(channel, bytes(range(20)))

    def test_flow_control_overflow_error(self) -> None:
        """Flow control overflow (OVFL) raises error."""
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708, timeout_s=0.1)

        transport.incoming = [
            TransportFrame(arbitration_id=0x708, payload=bytes([0x32, 0x00, 0x00, 0, 0, 0, 0, 0]))
        ]

        with pytest.raises(IsoTpFlowControlError, match="OVERFLOW"):
            isotp.send_payload(channel, bytes(range(20)))

    def test_flow_control_block_size(self) -> None:
        """Flow control block size parameter is respected."""
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708, timeout_s=1.0)

        # Send two flow control frames: first allows 2 consecutive frames
        transport.incoming = [
            TransportFrame(arbitration_id=0x708, payload=bytes([0x30, 0x02, 0x00, 0, 0, 0, 0, 0])),
            TransportFrame(arbitration_id=0x708, payload=bytes([0x30, 0x02, 0x00, 0, 0, 0, 0, 0])),
        ]

        payload = bytes(range(30))
        isotp.send_payload(channel, payload)

        # Should send first frame, then 2 CFs, then get new FC, then 2 more CFs, etc.
        assert len(transport.frames) >= 5

    def test_flow_control_st_min(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Flow control STmin (inter-frame delay) is handled."""
        clock = [0.0]
        sleeps: list[float] = []

        class FakeClock:
            @staticmethod
            def monotonic() -> float:
                return clock[0]

            @staticmethod
            def sleep(seconds: float) -> None:
                sleeps.append(seconds)
                clock[0] += seconds

        monkeypatch.setattr(
            "uds_security_platform.transport.isotp.transport.time", FakeClock,
        )

        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708, timeout_s=2.0)

        # Flow control with STmin = 10ms (in the 0x00-0x7F range)
        transport.incoming = [
            TransportFrame(arbitration_id=0x708, payload=bytes([0x30, 0x00, 0x0A, 0, 0, 0, 0, 0]))
        ]

        payload = bytes(range(20))
        isotp.send_payload(channel, payload)
        assert sleeps == [0.01]


class TestIsoTpErrorHandling:
    """Tests for ISO-TP error handling."""

    def test_receive_timeout(self) -> None:
        """Receive times out when no frame arrives."""
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708, timeout_s=0.01)

        data = isotp.receive_payload(channel, timeout_s=0.01)
        assert data is None

    def test_multiframe_timeout_waiting_for_continuation(self) -> None:
        """Timeout while waiting for continuation frame."""
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708, timeout_s=0.01)

        # First frame but no continuation
        transport.incoming = [
            TransportFrame(arbitration_id=0x708, payload=bytes([0x10, 0x14, 1, 2, 3, 4, 5, 6]))
        ]

        with pytest.raises(IsoTpTimeoutError):
            isotp.receive_payload(channel, timeout_s=0.01)

    def test_invalid_first_frame_pci(self) -> None:
        """Invalid PCI in first frame raises error."""
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708)

        # PCI = 0x2 (should be 0x1 for first frame)
        transport.incoming = [
            TransportFrame(arbitration_id=0x708, payload=bytes([0x20, 0x10, 1, 2, 3, 4, 5, 6]))
        ]

        with pytest.raises(FrameFormatError):
            isotp.receive_payload(channel, timeout_s=0.1)

    def test_invalid_consecutive_frame_sequence(self) -> None:
        """Invalid sequence number in consecutive frame."""
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708)

        transport.incoming = [
            TransportFrame(arbitration_id=0x708, payload=bytes([0x10, 0x10, 1, 2, 3, 4, 5, 6])),
            # Wrong sequence number: should be 0x21 but is 0x22
            TransportFrame(arbitration_id=0x708, payload=bytes([0x22, 7, 8, 9, 10, 11, 12, 13])),
        ]

        with pytest.raises(FrameFormatError, match="sequence mismatch"):
            isotp.receive_payload(channel, timeout_s=0.1)

    def test_payload_exceeds_12bit_length(self) -> None:
        """Payload exceeding 12-bit length field raises error."""
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        # Set max_payload_size to more than 12-bit to test the internal limit
        channel = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708, max_payload_size=5000)

        # 4096 bytes exceeds 12-bit max (0xFFF = 4095)
        oversized_payload = b"\x00" * 4096

        with pytest.raises(FrameFormatError):
            isotp.send_payload(channel, oversized_payload)

    def test_extended_frame_ids(self) -> None:
        """ISO-TP works with extended frame IDs."""
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel = IsoTpChannelConfig(
            tx_id=0x18DA00F1,
            rx_id=0x18DAF100,
            is_extended_id=True,
        )

        payload = b"\x22\x00\x01"
        isotp.send_payload(channel, payload)
        assert transport.frames[0].is_extended_id is True
        assert transport.frames[0].arbitration_id == 0x18DA00F1


class TestIsoTpNegativeFrameHandling:
    """Tests for handling of misdirected/malformed frames."""

    def test_frame_buffering_for_unrelated_id(self) -> None:
        """Frames with unrelated IDs are buffered for later retrieval."""
        transport = _MockTransport()
        isotp = IsoTpTransport(transport)
        channel1 = IsoTpChannelConfig(tx_id=0x700, rx_id=0x708)
        channel2 = IsoTpChannelConfig(tx_id=0x710, rx_id=0x718)

        # Setup: First frame for channel1, but interleaved with channel2 frame
        frame_for_channel1 = TransportFrame(
            arbitration_id=0x708,
            payload=bytes([0x05, 1, 2, 3, 4, 5, 0, 0]),
        )
        frame_for_channel2 = TransportFrame(
            arbitration_id=0x718,
            payload=bytes([0x05, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0, 0]),
        )

        transport.incoming = [frame_for_channel1, frame_for_channel2]

        # Try to receive from channel2
        data2 = isotp.receive_payload(channel2, timeout_s=0.1)
        assert data2 == b"\xAA\xBB\xCC\xDD\xEE"

        # Now try channel1 - the buffered frame should be available.
        data1 = isotp.receive_payload(channel1, timeout_s=0.1)
        assert data1 == bytes([1, 2, 3, 4, 5])
