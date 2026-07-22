"""ISO-TP segmentation and reassembly transport implementation."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from threading import RLock

from uds_security_platform.transport.base import TransportFrame, TransportInterface, validate_payload
from uds_security_platform.transport.exceptions import (
    FrameFormatError,
    IsoTpFlowControlError,
    IsoTpTimeoutError,
)
from uds_security_platform.transport.models import IsoTpChannelConfig


class IsoTpTransport:
    """Implements ISO-TP over a generic CAN transport interface.

    This class is intentionally synchronous and internally serialized with a
    re-entrant lock to guarantee thread-safe operation across callers.
    """

    def __init__(self, can_transport: TransportInterface) -> None:
        """Initialize ISO-TP transport with injected CAN transport."""
        self._transport = can_transport
        self._lock = RLock()
        self._pending: dict[int, deque[TransportFrame]] = defaultdict(deque)

    def send_payload(self, channel: IsoTpChannelConfig, payload: bytes) -> None:
        """Send a full payload over ISO-TP on the provided channel."""
        validate_payload(payload, max_size=channel.max_payload_size)
        with self._lock:
            if len(payload) <= 7:
                pci = bytes([len(payload) & 0x0F])
                frame_payload = (pci + payload).ljust(8, b"\x00")
                self._send_can(channel, frame_payload)
                return

            total_length = len(payload)
            if total_length > 0x0FFF:
                raise FrameFormatError("ISO-TP payload exceeds 12-bit first-frame length")

            first_frame = bytes(
                [0x10 | ((total_length >> 8) & 0x0F), total_length & 0xFF]
            ) + payload[:6]
            self._send_can(channel, first_frame.ljust(8, b"\x00"))

            flow = self._receive_matching(channel.rx_id, channel.is_extended_id, channel.timeout_s)
            if flow is None:
                raise IsoTpTimeoutError("timeout waiting for flow control frame")
            self._handle_flow_control(flow)

            block_size = flow.payload[1]
            st_min_s = max(channel.st_min_ms, self._decode_stmin(flow.payload[2])) / 1000.0
            sequence = 1
            sent_in_block = 0
            offset = 6

            while offset < total_length:
                chunk = payload[offset : offset + 7]
                cf = bytes([0x20 | (sequence & 0x0F)]) + chunk
                self._send_can(channel, cf.ljust(8, b"\x00"))
                offset += len(chunk)
                sequence = (sequence + 1) & 0x0F
                sent_in_block += 1

                if st_min_s > 0:
                    time.sleep(st_min_s)

                if block_size > 0 and sent_in_block >= block_size and offset < total_length:
                    flow = self._receive_matching(channel.rx_id, channel.is_extended_id, channel.timeout_s)
                    if flow is None:
                        raise IsoTpTimeoutError("timeout waiting for block flow control frame")
                    self._handle_flow_control(flow)
                    sent_in_block = 0

    def receive_payload(self, channel: IsoTpChannelConfig, timeout_s: float) -> bytes | None:
        """Receive a full ISO-TP payload from the channel."""
        with self._lock:
            first = self._receive_matching(channel.rx_id, channel.is_extended_id, timeout_s)
            if first is None:
                return None

            pci_type = (first.payload[0] >> 4) & 0x0F
            if pci_type == 0x0:
                single_length = first.payload[0] & 0x0F
                return bytes(first.payload[1 : 1 + single_length])

            if pci_type != 0x1:
                raise FrameFormatError(f"unexpected first frame PCI type: {pci_type}")

            total = ((first.payload[0] & 0x0F) << 8) | first.payload[1]
            data = bytearray(first.payload[2:8])

            flow_continue = bytes([0x30, channel.block_size & 0xFF, channel.st_min_ms & 0xFF]).ljust(8, b"\x00")
            self._send_can(channel, flow_continue)

            expected_sn = 1
            while len(data) < total:
                cf = self._receive_matching(channel.rx_id, channel.is_extended_id, timeout_s)
                if cf is None:
                    raise IsoTpTimeoutError("timeout waiting for consecutive frame")

                cf_type = (cf.payload[0] >> 4) & 0x0F
                if cf_type != 0x2:
                    raise FrameFormatError(f"unexpected consecutive frame type: {cf_type}")

                sn = cf.payload[0] & 0x0F
                if sn != (expected_sn & 0x0F):
                    raise FrameFormatError(f"sequence mismatch: expected {expected_sn & 0x0F}, got {sn}")

                data.extend(cf.payload[1:8])
                expected_sn = (expected_sn + 1) & 0x0F

            return bytes(data[:total])

    def _send_can(self, channel: IsoTpChannelConfig, payload: bytes) -> None:
        """Send one raw CAN frame for the channel."""
        self._transport.send(
            TransportFrame(
                arbitration_id=channel.tx_id,
                payload=payload,
                is_extended_id=channel.is_extended_id,
            )
        )

    def _handle_flow_control(self, flow: TransportFrame) -> None:
        """Validate and interpret a flow control frame."""
        pci = (flow.payload[0] >> 4) & 0x0F
        if pci != 0x3:
            raise IsoTpFlowControlError(f"expected flow control frame, got PCI {pci}")

        flow_status = flow.payload[0] & 0x0F
        if flow_status == 0x0:
            return
        if flow_status == 0x1:
            raise IsoTpFlowControlError("flow status WAIT is not currently supported")
        raise IsoTpFlowControlError(f"flow status OVERFLOW/ABORT: {flow_status}")

    def _decode_stmin(self, value: int) -> int:
        """Decode ISO-TP STmin byte to milliseconds."""
        if 0x00 <= value <= 0x7F:
            return value
        if 0xF1 <= value <= 0xF9:
            # 100us to 900us encoded; round up to 1ms minimum for time.sleep usage.
            return 1
        return 0

    def _receive_matching(self, arbitration_id: int, is_extended_id: bool, timeout_s: float) -> TransportFrame | None:
        """Receive frame matching ID, buffering unrelated frames for later retrieval."""
        if timeout_s < 0:
            raise ValueError("timeout_s must be non-negative")

        queued = self._pending[arbitration_id]
        while queued:
            candidate = queued.popleft()
            if candidate.is_extended_id == is_extended_id:
                return candidate

        deadline = time.monotonic() + timeout_s
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            frame = self._transport.receive(timeout_s=remaining)
            if frame is None:
                return None
            if frame.arbitration_id == arbitration_id and frame.is_extended_id == is_extended_id:
                return frame
            self._pending[frame.arbitration_id].append(frame)
