"""ISO-TP segmentation and reassembly transport implementation."""

from __future__ import annotations

import math
import time
from collections import deque
from threading import RLock

from uds_security_platform.transport.base import (
    TransportFrame,
    TransportInterface,
    validate_payload,
)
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

    def __init__(
        self, can_transport: TransportInterface, max_pending_frames: int = 1024
    ) -> None:
        """Initialize ISO-TP transport with injected CAN transport."""
        self._transport = can_transport
        self._lock = RLock()
        if max_pending_frames <= 0:
            raise ValueError("max_pending_frames must be positive")
        self._pending: deque[TransportFrame] = deque()
        self._max_pending_frames = max_pending_frames

    def send_payload(self, channel: IsoTpChannelConfig, payload: bytes) -> None:
        """Send a full payload over ISO-TP on the provided channel."""
        validate_payload(payload, max_size=channel.max_payload_size)
        if not payload:
            raise FrameFormatError("ISO-TP payload must not be empty")
        self._validate_channel(channel)
        with self._lock:
            deadline = time.monotonic() + channel.timeout_s
            address = self._tx_address(channel)
            pci_offset = len(address)
            single_capacity = 7 - pci_offset
            first_capacity = 6 - pci_offset
            if len(payload) <= single_capacity:
                pci = bytes([len(payload) & 0x0F])
                frame_payload = (address + pci + payload).ljust(8, b"\x00")
                self._send_can(channel, frame_payload)
                return

            total_length = len(payload)
            if total_length > 0x0FFF:
                raise FrameFormatError(
                    "ISO-TP payload exceeds 12-bit first-frame length"
                )

            first_frame = address + (
                bytes([0x10 | ((total_length >> 8) & 0x0F), total_length & 0xFF])
                + payload[:first_capacity]
            )
            self._send_can(channel, first_frame.ljust(8, b"\x00"))

            flow = self._await_flow_control(channel, deadline)

            flow_offset = self._rx_pci_offset(channel)
            block_size = flow.payload[flow_offset + 1]
            st_min_s = (
                max(channel.st_min_ms, self._decode_stmin(flow.payload[flow_offset + 2])) / 1000.0
            )
            sequence = 1
            sent_in_block = 0
            offset = first_capacity

            while offset < total_length:
                if time.monotonic() >= deadline:
                    raise IsoTpTimeoutError("ISO-TP send deadline exceeded")
                chunk = payload[offset : offset + 7 - pci_offset]
                cf = address + bytes([0x20 | (sequence & 0x0F)]) + chunk
                self._send_can(channel, cf.ljust(8, b"\x00"))
                offset += len(chunk)
                sequence = (sequence + 1) & 0x0F
                sent_in_block += 1

                if st_min_s > 0 and offset < total_length:
                    if time.monotonic() + st_min_s >= deadline:
                        raise IsoTpTimeoutError(
                            "ISO-TP send deadline exceeded during STmin"
                        )
                    time.sleep(st_min_s)

                if (
                    block_size > 0
                    and sent_in_block >= block_size
                    and offset < total_length
                ):
                    flow = self._await_flow_control(channel, deadline)
                    flow_offset = self._rx_pci_offset(channel)
                    block_size = flow.payload[flow_offset + 1]
                    st_min_s = (
                        max(channel.st_min_ms, self._decode_stmin(flow.payload[flow_offset + 2]))
                        / 1000.0
                    )
                    sent_in_block = 0

    def receive_payload(
        self,
        channel: IsoTpChannelConfig,
        timeout_s: float,
        *,
        first_frame_timeout_s: float | None = None,
    ) -> bytes | None:
        """Receive within an overall budget, optionally bounding first-frame wait."""
        self._validate_channel(channel)
        if not math.isfinite(timeout_s) or timeout_s < 0:
            raise ValueError("timeout_s must be finite and non-negative")
        if first_frame_timeout_s is not None and (
            not math.isfinite(first_frame_timeout_s) or first_frame_timeout_s < 0
        ):
            raise ValueError("first_frame_timeout_s must be finite and non-negative")
        with self._lock:
            deadline = time.monotonic() + timeout_s
            first_timeout = (
                timeout_s
                if first_frame_timeout_s is None
                else min(timeout_s, first_frame_timeout_s)
            )
            first = self._receive_matching(channel, first_timeout)
            if first is None:
                return None

            pci_offset = self._rx_pci_offset(channel)
            self._validate_frame(first, pci_offset + 1)
            pci_type = (first.payload[pci_offset] >> 4) & 0x0F
            if pci_type == 0x0:
                single_length = first.payload[pci_offset] & 0x0F
                if (
                    not 1 <= single_length <= 7
                    or single_length > 7 - pci_offset
                    or single_length > len(first.payload) - pci_offset - 1
                ):
                    raise FrameFormatError("invalid ISO-TP single-frame length")
                if single_length > channel.max_payload_size:
                    raise FrameFormatError("ISO-TP payload exceeds configured maximum")
                return bytes(first.payload[pci_offset + 1 : pci_offset + 1 + single_length])

            if pci_type != 0x1:
                raise FrameFormatError(f"unexpected first frame PCI type: {pci_type}")

            self._validate_frame(first, 8)
            total = (
                (first.payload[pci_offset] & 0x0F) << 8
            ) | first.payload[pci_offset + 1]
            if not 8 - pci_offset <= total <= channel.max_payload_size:
                raise FrameFormatError(
                    "invalid ISO-TP first-frame length or configured maximum exceeded"
                )
            data = bytearray(first.payload[pci_offset + 2:8])

            flow_continue = (
                self._tx_address(channel) + bytes(
                [0x30, channel.block_size & 0xFF, channel.st_min_ms & 0xFF]
                )
            ).ljust(8, b"\x00")
            self._send_can(channel, flow_continue)

            expected_sn = 1
            received_in_block = 0
            while len(data) < total:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise IsoTpTimeoutError("ISO-TP receive deadline exceeded")
                n_cr_timeout = channel.n_cr_timeout_s or channel.timeout_s
                cf = self._receive_matching(channel, min(n_cr_timeout, remaining))
                if cf is None:
                    raise IsoTpTimeoutError("N_Cr timeout waiting for consecutive frame")

                self._validate_frame(
                    cf, pci_offset + 1 + min(7 - pci_offset, total - len(data))
                )
                cf_type = (cf.payload[pci_offset] >> 4) & 0x0F
                if cf_type != 0x2:
                    raise FrameFormatError(
                        f"unexpected consecutive frame type: {cf_type}"
                    )

                sn = cf.payload[pci_offset] & 0x0F
                if sn != (expected_sn & 0x0F):
                    raise FrameFormatError(
                        f"sequence mismatch: expected {expected_sn & 0x0F}, got {sn}"
                    )

                data.extend(cf.payload[pci_offset + 1:8])
                expected_sn = (expected_sn + 1) & 0x0F
                received_in_block += 1
                if (
                    channel.block_size
                    and received_in_block == channel.block_size
                    and len(data) < total
                ):
                    self._send_can(channel, flow_continue)
                    received_in_block = 0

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

    def _handle_flow_control(self, flow: TransportFrame, pci_offset: int = 0) -> None:
        """Validate and interpret a flow control frame."""
        self._validate_frame(flow, pci_offset + 3)
        pci = (flow.payload[pci_offset] >> 4) & 0x0F
        if pci != 0x3:
            raise IsoTpFlowControlError(f"expected flow control frame, got PCI {pci}")

        flow_status = flow.payload[pci_offset] & 0x0F
        if flow_status == 0x0:
            return
        raise IsoTpFlowControlError(f"flow status OVERFLOW/ABORT: {flow_status}")

    def _await_flow_control(
        self, channel: IsoTpChannelConfig, deadline: float
    ) -> TransportFrame:
        waits = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise IsoTpTimeoutError("timeout waiting for flow control after WAIT")
            wait_budget = (
                min(remaining, channel.n_bs_timeout_s)
                if channel.n_bs_timeout_s is not None
                else remaining
            )
            flow = self._receive_matching(channel, wait_budget)
            if flow is None:
                if channel.n_bs_timeout_s is not None:
                    raise IsoTpTimeoutError("N_Bs or send deadline timeout waiting for flow control frame")
                raise IsoTpTimeoutError("timeout waiting for flow control frame")
            pci_offset = self._rx_pci_offset(channel)
            self._validate_frame(flow, pci_offset + 3)
            if flow.payload[pci_offset] == 0x31:
                waits += 1
                if waits > channel.max_wait_frames:
                    raise IsoTpFlowControlError("flow control WAIT limit exceeded")
                continue
            self._handle_flow_control(flow, pci_offset)
            return flow

    @staticmethod
    def _validate_frame(frame: TransportFrame, minimum: int) -> None:
        if not minimum <= len(frame.payload) <= 8:
            raise FrameFormatError(
                f"invalid classic CAN ISO-TP frame length: {len(frame.payload)}"
            )

    @staticmethod
    def _validate_channel(channel: IsoTpChannelConfig) -> None:
        limit = 0x1FFFFFFF if channel.is_extended_id else 0x7FF
        if not 0 <= channel.tx_id <= limit or not 0 <= channel.rx_id <= limit:
            raise ValueError("ISO-TP CAN identifier out of range")
        if channel.tx_id == channel.rx_id:
            raise ValueError("ISO-TP transmit and receive identifiers must differ")
        if not math.isfinite(channel.timeout_s) or channel.timeout_s <= 0:
            raise ValueError("ISO-TP timeout must be finite and positive")
        if not 0 <= channel.block_size <= 255 or not 0 <= channel.st_min_ms <= 127:
            raise ValueError("invalid ISO-TP block size or STmin")
        if channel.max_wait_frames < 0 or channel.max_payload_size <= 0:
            raise ValueError("invalid ISO-TP WAIT limit or payload size")
        if (channel.tx_address is None) != (channel.rx_address is None):
            raise ValueError("ISO-TP tx_address and rx_address must be configured together")
        if channel.addressing_mode not in (None, "normal", "extended", "mixed"):
            raise ValueError("ISO-TP addressing_mode must be normal, extended, or mixed")
        if channel.addressing_mode == "normal" and channel.tx_address is not None:
            raise ValueError("normal ISO-TP addressing cannot use address bytes")
        if channel.addressing_mode in ("extended", "mixed") and channel.tx_address is None:
            raise ValueError(
                f"{channel.addressing_mode} ISO-TP addressing requires paired address bytes"
            )
        if channel.addressing_mode == "mixed" and not channel.is_extended_id:
            raise ValueError("mixed ISO-TP addressing requires 29-bit CAN identifiers")
        if any(
            address is not None
            and (isinstance(address, bool) or not isinstance(address, int) or not 0 <= address <= 0xFF)
            for address in (channel.tx_address, channel.rx_address)
        ):
            raise ValueError("ISO-TP address bytes must be integers in 0..255")
        if channel.n_cr_timeout_s is not None and (
            not math.isfinite(channel.n_cr_timeout_s) or channel.n_cr_timeout_s <= 0
        ):
            raise ValueError("N_Cr timeout must be finite and positive")
        if channel.n_bs_timeout_s is not None and (
            isinstance(channel.n_bs_timeout_s, bool)
            or not math.isfinite(channel.n_bs_timeout_s)
            or channel.n_bs_timeout_s <= 0
        ):
            raise ValueError("N_Bs timeout must be finite and positive")

    def _decode_stmin(self, value: int) -> float:
        """Decode ISO-TP STmin byte to milliseconds."""
        if 0x00 <= value <= 0x7F:
            return value
        if 0xF1 <= value <= 0xF9:
            return (value - 0xF0) / 10.0
        raise IsoTpFlowControlError(f"reserved STmin encoding: 0x{value:02X}")

    def _receive_matching(
        self, channel: IsoTpChannelConfig, timeout_s: float
    ) -> TransportFrame | None:
        """Receive frame matching ID, buffering unrelated frames for later retrieval."""
        if not math.isfinite(timeout_s) or timeout_s < 0:
            raise ValueError("timeout_s must be finite and non-negative")

        for index, candidate in enumerate(self._pending):
            if (
                candidate.arbitration_id == channel.rx_id
                and candidate.is_extended_id == channel.is_extended_id
                and self._has_rx_address(candidate, channel)
            ):
                del self._pending[index]
                return candidate

        deadline = time.monotonic() + timeout_s
        first_poll = True
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 and not first_poll:
                return None
            first_poll = False
            frame = self._transport.receive(timeout_s=max(0.0, remaining))
            if frame is None:
                return None
            if frame.is_error_frame or frame.is_remote_frame:
                continue
            if frame.is_fd:
                if (
                    frame.arbitration_id == channel.rx_id
                    and frame.is_extended_id == channel.is_extended_id
                    and self._has_rx_address(frame, channel)
                ):
                    raise FrameFormatError(
                        "CAN FD ISO-TP is not supported by this transport"
                    )
                continue
            if (
                frame.arbitration_id == channel.rx_id
                and frame.is_extended_id == channel.is_extended_id
            ):
                if self._has_rx_address(frame, channel):
                    return frame
                continue
            if len(self._pending) >= self._max_pending_frames:
                raise FrameFormatError(
                    "unrelated ISO-TP frame buffer capacity exceeded"
                )
            self._pending.append(frame)

    @staticmethod
    def _tx_address(channel: IsoTpChannelConfig) -> bytes:
        return b"" if channel.tx_address is None else bytes([channel.tx_address])

    @staticmethod
    def _rx_pci_offset(channel: IsoTpChannelConfig) -> int:
        return 0 if channel.rx_address is None else 1

    @staticmethod
    def _has_rx_address(frame: TransportFrame, channel: IsoTpChannelConfig) -> bool:
        return channel.rx_address is None or (
            len(frame.payload) >= 1 and frame.payload[0] == channel.rx_address
        )
