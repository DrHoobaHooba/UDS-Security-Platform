"""Serialized UDS transactions with bounded pending-response handling."""

from __future__ import annotations

import math
import time
from dataclasses import replace
from threading import RLock

from uds_security_platform.core.exceptions import ProtocolError
from uds_security_platform.protocol.uds.memory import decode_memory_read
from uds_security_platform.transport.exceptions import IsoTpTimeoutError
from uds_security_platform.transport.isotp.transport import IsoTpTransport
from uds_security_platform.transport.models import IsoTpChannelConfig

SUPPRESSIBLE_SERVICES = frozenset({
    0x10, 0x11, 0x19, 0x27, 0x28, 0x31, 0x3E, 0x83, 0x85, 0x86, 0x87,
})


def suppresses_positive_response(request: bytes) -> bool:
    """Whether a recognized subfunction service requests positive-response silence."""
    return (
        len(request) >= 2 and request[0] in SUPPRESSIBLE_SERVICES
        and bool(request[1] & 0x80)
    )


def session_timing(request: bytes, response: bytes) -> tuple[int, int]:
    """Decode ISO 14229 session P2 (ms) and P2* (10 ms units)."""
    if (
        len(request) != 2 or request[0] != 0x10 or len(response) < 6
        or response[0] != 0x50 or response[1] != (request[1] & 0x7F)
    ):
        raise ProtocolError("invalid DiagnosticSessionControl response/echo")
    p2_ms = int.from_bytes(response[2:4], "big")
    p2_star_ms = int.from_bytes(response[4:6], "big") * 10
    if p2_ms <= 0 or p2_star_ms < p2_ms:
        raise ProtocolError("negotiated P2/P2* must be positive and P2* >= P2")
    return p2_ms, p2_star_ms


def response_is_pending(request: bytes, response: bytes) -> bool:
    """Validate response correlation and identify an NRC 0x78 response."""
    if not response:
        raise ProtocolError("empty UDS response")
    if response[0] == 0x7F:
        if len(response) != 3 or response[1] != request[0]:
            raise ProtocolError("negative response does not match request or has invalid length")
        return response[2] == 0x78
    if response[0] != request[0] + 0x40:
        raise ProtocolError("positive response SID does not match request")
    if request[0] in {0x22, 0x24}:
        if len(request) != 3 or len(response) < 4 or response[1:3] != request[1:3]:
            raise ProtocolError("read-by-DID response does not match requested DID")
    elif request[0] == 0x23:
        try:
            _, size = decode_memory_read(request)
        except ValueError as exc:
            raise ProtocolError("invalid memory-read request") from exc
        if len(response) != size + 1:
            raise ProtocolError("memory-read response length does not match requested size")
    elif request[0] in SUPPRESSIBLE_SERVICES and (
        len(request) < 2 or len(response) < 2 or response[1] != (request[1] & 0x7F)
    ):
        raise ProtocolError("positive response subfunction does not match request")
    return False


class UdsTransaction:
    """Send once, correlate the response, and await NRC 0x78 completion.

    Only normal-addressed classic CAN is supported. Timing is host-side and is
    not evidence of hardware-level conformance.
    """

    def __init__(
        self,
        transport: IsoTpTransport,
        channel: IsoTpChannelConfig,
        p2_s: float = 0.05,
        p2_star_s: float = 5.0,
    ) -> None:
        if any(not math.isfinite(value) or value <= 0 for value in (p2_s, p2_star_s)):
            raise ValueError("P2 and P2* must be finite and positive")
        self.transport = transport
        self.channel = channel
        self.p2_s = p2_s
        self.p2_star_s = p2_star_s
        self._lock = RLock()

    def exchange(self, request: bytes, timeout_s: float) -> bytes | None:
        """Return a final response, or None for expected suppressed silence."""
        if not request or not 0 <= request[0] <= 0xBF:
            raise ValueError("request must contain a valid request SID")
        if not math.isfinite(timeout_s) or timeout_s <= 0:
            raise ValueError("transaction timeout must be finite and positive")
        suppressed = suppresses_positive_response(request)
        with self._lock:
            deadline = time.monotonic() + timeout_s
            channel = replace(
                self.channel, timeout_s=min(self.channel.timeout_s, timeout_s)
            )
            self.transport.send_payload(channel, request)
            wait_s = self.p2_s
            pending = 0
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise IsoTpTimeoutError("UDS transaction deadline exceeded")
                response = self.transport.receive_payload(
                    channel, remaining, first_frame_timeout_s=min(wait_s, remaining)
                )
                if response is None:
                    if suppressed and pending == 0 and remaining >= wait_s:
                        return None
                    raise IsoTpTimeoutError("UDS response timeout")
                if response_is_pending(request, response):
                    pending += 1
                    if pending > 32:
                        raise IsoTpTimeoutError("UDS pending-response limit exceeded")
                    wait_s = self.p2_star_s
                    continue
                if request[0] == 0x10 and response[0] != 0x7F:
                    p2_ms, p2_star_ms = session_timing(request, response)
                    self.p2_s, self.p2_star_s = p2_ms / 1000, p2_star_ms / 1000
                return response
