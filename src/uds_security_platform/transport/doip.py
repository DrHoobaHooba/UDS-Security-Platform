"""Bounded DoIP generic-header framing, independent of network I/O."""

from __future__ import annotations

import struct
from dataclasses import dataclass

_HEADER = struct.Struct("!BBHI")
DEFAULT_MAX_PAYLOAD = 1024 * 1024
ROUTING_ACTIVATION_REQUEST = 0x0005
ROUTING_ACTIVATION_RESPONSE = 0x0006
DIAGNOSTIC_MESSAGE = 0x8001
DIAGNOSTIC_POSITIVE_ACK = 0x8002
DIAGNOSTIC_NEGATIVE_ACK = 0x8003


@dataclass(frozen=True, slots=True)
class DoipMessage:
    """A DoIP generic-header payload without interpreting its message type."""

    version: int
    payload_type: int
    payload: bytes


@dataclass(frozen=True, slots=True)
class RoutingActivationResponse:
    tester_address: int
    entity_address: int
    response_code: int
    reserved: bytes
    oem_data: bytes | None


@dataclass(frozen=True, slots=True)
class DiagnosticPayload:
    source_address: int
    target_address: int
    user_data: bytes


@dataclass(frozen=True, slots=True)
class DiagnosticAcknowledgement:
    source_address: int
    target_address: int
    code: int
    previous_message_data: bytes
    negative: bool


def _validate_uint(value: int, maximum: int, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer")
    if not 0 <= value <= maximum:
        raise ValueError(f"{name} must be in 0..{maximum}")


def _check_message(message: DoipMessage, payload_type: int) -> bytes:
    if message.payload_type != payload_type:
        raise ValueError(f"expected DoIP payload type 0x{payload_type:04X}")
    if not isinstance(message.payload, bytes):
        raise TypeError("DoIP payload must be bytes")
    return message.payload


def make_routing_activation_request(
    tester_address: int,
    activation_type: int = 0,
    *,
    version: int = 2,
    oem_data: bytes | None = None,
) -> DoipMessage:
    """Build a routing activation request, without sending it."""
    _validate_uint(tester_address, 0xFFFF, "tester_address")
    _validate_uint(activation_type, 0xFF, "activation_type")
    _validate_uint(version, 0xFF, "version")
    if oem_data is not None:
        if not isinstance(oem_data, bytes):
            raise TypeError("oem_data must be bytes")
        if len(oem_data) != 4:
            raise ValueError("oem_data must contain exactly four bytes")
    payload = struct.pack("!HB4x", tester_address, activation_type)
    if oem_data is not None:
        payload += oem_data
    return DoipMessage(version, ROUTING_ACTIVATION_REQUEST, payload)


def parse_routing_activation_response(message: DoipMessage) -> RoutingActivationResponse:
    """Parse routing activation fields, retaining reserved and optional OEM data."""
    payload = _check_message(message, ROUTING_ACTIVATION_RESPONSE)
    if len(payload) not in (9, 13):
        raise ValueError("routing activation response must contain 9 or 13 bytes")
    tester, entity, code = struct.unpack_from("!HHB", payload)
    return RoutingActivationResponse(
        tester, entity, code, payload[5:9], payload[9:] if len(payload) == 13 else None,
    )


def make_diagnostic_message(
    source_address: int,
    target_address: int,
    user_data: bytes,
    *,
    version: int = 2,
) -> DoipMessage:
    """Build a diagnostic message; addresses are not validated against a session."""
    _validate_uint(source_address, 0xFFFF, "source_address")
    _validate_uint(target_address, 0xFFFF, "target_address")
    _validate_uint(version, 0xFF, "version")
    if not isinstance(user_data, bytes):
        raise TypeError("user_data must be bytes")
    if not user_data:
        raise ValueError("user_data must not be empty")
    return DoipMessage(
        version, DIAGNOSTIC_MESSAGE, struct.pack("!HH", source_address, target_address) + user_data,
    )


def parse_diagnostic_message(message: DoipMessage) -> DiagnosticPayload:
    """Parse a diagnostic message with a nonempty UDS payload."""
    payload = _check_message(message, DIAGNOSTIC_MESSAGE)
    if len(payload) < 5:
        raise ValueError("diagnostic message must contain addresses and user data")
    source, target = struct.unpack_from("!HH", payload)
    return DiagnosticPayload(source, target, payload[4:])


def parse_diagnostic_acknowledgement(message: DoipMessage) -> DiagnosticAcknowledgement:
    """Parse positive or negative diagnostic acknowledgement and any echoed data."""
    if message.payload_type not in (DIAGNOSTIC_POSITIVE_ACK, DIAGNOSTIC_NEGATIVE_ACK):
        raise ValueError("expected DoIP diagnostic acknowledgement")
    payload = _check_message(message, message.payload_type)
    if len(payload) < 5:
        raise ValueError("diagnostic acknowledgement must contain addresses and code")
    source, target, code = struct.unpack_from("!HHB", payload)
    return DiagnosticAcknowledgement(
        source, target, code, payload[5:], message.payload_type == DIAGNOSTIC_NEGATIVE_ACK,
    )


def _validate_max_payload(max_payload: int) -> None:
    if isinstance(max_payload, bool) or not isinstance(max_payload, int):
        raise TypeError("max_payload must be an integer")
    if not 0 <= max_payload <= 0xFFFFFFFF:
        raise ValueError("max_payload must be in 0..4294967295")


def encode_doip_message(
    message: DoipMessage, *, max_payload: int = DEFAULT_MAX_PAYLOAD,
) -> bytes:
    """Encode one generic-header message with an explicit size limit."""
    _validate_max_payload(max_payload)
    if isinstance(message.version, bool) or not isinstance(message.version, int):
        raise TypeError("DoIP version must be an integer")
    if not 0 <= message.version <= 0xFF:
        raise ValueError("DoIP version must be in 0..255")
    if isinstance(message.payload_type, bool) or not isinstance(message.payload_type, int):
        raise TypeError("DoIP payload type must be an integer")
    if not 0 <= message.payload_type <= 0xFFFF:
        raise ValueError("DoIP payload type must be in 0..65535")
    if not isinstance(message.payload, bytes):
        raise TypeError("DoIP payload must be bytes")
    if len(message.payload) > max_payload:
        raise ValueError("DoIP payload exceeds configured maximum")
    return _HEADER.pack(
        message.version, message.version ^ 0xFF, message.payload_type, len(message.payload),
    ) + message.payload


class DoipStreamDecoder:
    """Incrementally decode split or coalesced DoIP messages with bounded buffering."""

    def __init__(self, *, max_payload: int = DEFAULT_MAX_PAYLOAD) -> None:
        _validate_max_payload(max_payload)
        self._max_payload = max_payload
        self._buffer = bytearray()
        self._message_size: int | None = None
        self._failed = False
        self._closed = False

    def feed(self, data: bytes) -> list[DoipMessage]:
        """Decode complete messages, retaining at most one incomplete message."""
        if self._failed:
            raise ValueError("DoIP decoder is invalid after a framing error")
        if self._closed:
            raise ValueError("DoIP decoder is closed")
        if not isinstance(data, bytes):
            raise TypeError("DoIP stream data must be bytes")
        messages: list[DoipMessage] = []
        offset = 0
        while offset < len(data):
            needed = (
                _HEADER.size if self._message_size is None else self._message_size
            ) - len(self._buffer)
            count = min(needed, len(data) - offset)
            self._buffer.extend(data[offset:offset + count])
            offset += count
            if self._message_size is None and len(self._buffer) == _HEADER.size:
                version, inverse, _, length = _HEADER.unpack(self._buffer)
                if version ^ inverse != 0xFF:
                    self._failed = True
                    raise ValueError("invalid DoIP version inverse")
                if length > self._max_payload:
                    self._failed = True
                    raise ValueError("DoIP payload exceeds configured maximum")
                self._message_size = _HEADER.size + length
            if self._message_size is not None and len(self._buffer) == self._message_size:
                version, _, payload_type, _ = _HEADER.unpack_from(self._buffer)
                messages.append(DoipMessage(
                    version=version,
                    payload_type=payload_type,
                    payload=bytes(self._buffer[_HEADER.size:]),
                ))
                self._buffer.clear()
                self._message_size = None
        return messages

    def finish(self) -> None:
        """Mark end-of-stream, rejecting a truncated header or payload."""
        if self._failed:
            raise ValueError("DoIP decoder is invalid after a framing error")
        if self._buffer:
            self._failed = True
            raise ValueError("truncated DoIP message at end of stream")
        self._closed = True
