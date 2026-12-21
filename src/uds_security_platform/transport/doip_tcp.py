"""Explicit, bounded DoIP TCP diagnostics and opt-in UDP discovery."""

from __future__ import annotations

import ipaddress
import math
import socket
import struct
import time
from dataclasses import dataclass

from uds_security_platform.core.exceptions import ProtocolError, TransportError
from uds_security_platform.protocol.uds.transaction import (
    response_is_pending,
    session_timing,
    suppresses_positive_response,
)
from uds_security_platform.transport.doip import (
    DIAGNOSTIC_MESSAGE,
    DIAGNOSTIC_NEGATIVE_ACK,
    DIAGNOSTIC_POSITIVE_ACK,
    DoipMessage,
    DoipStreamDecoder,
    encode_doip_message,
    make_diagnostic_message,
    make_routing_activation_request,
    parse_diagnostic_acknowledgement,
    parse_diagnostic_message,
    parse_routing_activation_response,
)

_HEADER = struct.Struct("!BBHI")
_MAX_PAYLOAD = 65535


class DoipError(TransportError):
    """DoIP connection, protocol, or discovery failure."""


class DoipTimeoutError(DoipError):
    """DoIP operation exceeded its deadline."""


def _address(value: int, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFFFF:
        raise ValueError(f"{name} must be a 16-bit integer")


def validate_doip_timeout(value: float) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 < value <= 30:
        raise ValueError("timeout must be finite and in (0, 30] seconds")


def _ipv4(host: str) -> str:
    if not isinstance(host, str):
        raise TypeError("host must be a numeric IPv4 address string")
    try:
        return str(ipaddress.IPv4Address(host))
    except ipaddress.AddressValueError as exc:
        raise ValueError("host must be a numeric IPv4 address") from exc


def _port(port: int) -> None:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be in 1..65535")


class DoipTcpTransport:
    """A single-owner TCP connection; do not call concurrently."""

    def __init__(
        self, host: str, tester_address: int, target_address: int, *,
        port: int = 13400, version: int = 2, activation_type: int = 0,
        connect_timeout_s: float = 5.0, p2_s: float = 0.05, p2_star_s: float = 5.0,
    ) -> None:
        self.host = _ipv4(host)
        _address(tester_address, "tester_address")
        _address(target_address, "target_address")
        if not (1 <= target_address <= 0x0DFF or 0x1000 <= target_address <= 0x7FFF):
            raise ValueError("target_address must be a physical ECU logical address")
        _port(port)
        for value in (connect_timeout_s, p2_s, p2_star_s):
            validate_doip_timeout(value)
        if isinstance(version, bool) or not isinstance(version, int) or version not in (2, 3):
            raise ValueError("DoIP version must be 2 or 3")
        if isinstance(activation_type, bool) or not isinstance(activation_type, int) or not 0 <= activation_type <= 255:
            raise ValueError("activation_type must be a byte")
        self.tester_address = tester_address
        self.target_address = target_address
        self.port = port
        self.version = version
        self.activation_type = activation_type
        self.connect_timeout_s = connect_timeout_s
        self.p2_s = p2_s
        self.p2_star_s = p2_star_s
        self._socket: socket.socket | None = None
        self._entity_address: int | None = None

    @property
    def is_connected(self) -> bool:
        return self._socket is not None and self._entity_address is not None

    def close(self) -> None:
        connection, self._socket = self._socket, None
        self._entity_address = None
        if connection is not None:
            connection.close()

    def _remaining(self, deadline: float) -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise DoipTimeoutError("DoIP deadline exceeded")
        return remaining

    def _write(self, message: DoipMessage, deadline: float) -> None:
        if self._socket is None:
            raise DoipError("DoIP socket is closed")
        self._socket.settimeout(self._remaining(deadline))
        self._socket.sendall(encode_doip_message(message, max_payload=_MAX_PAYLOAD))

    def _read_exact(self, size: int, deadline: float) -> bytes:
        if self._socket is None:
            raise DoipError("DoIP socket is closed")
        data = bytearray()
        while len(data) < size:
            self._socket.settimeout(self._remaining(deadline))
            chunk = self._socket.recv(size - len(data))
            if not chunk:
                raise DoipError("DoIP peer closed the connection")
            data.extend(chunk)
        return bytes(data)

    def _read(self, deadline: float) -> DoipMessage:
        for _ in range(33):
            header = self._read_exact(_HEADER.size, deadline)
            version, inverse, payload_type, length = _HEADER.unpack(header)
            if version != self.version or version ^ inverse != 0xFF:
                raise DoipError("invalid DoIP version or inverse")
            if length > _MAX_PAYLOAD:
                raise DoipError("DoIP payload exceeds configured maximum")
            payload = self._read_exact(length, deadline)
            if payload_type != 0x0007:
                return DoipMessage(version, payload_type, payload)
            if payload:
                raise DoipError("invalid DoIP alive check request")
            self._write(
                DoipMessage(self.version, 0x0008, struct.pack("!H", self.tester_address)),
                deadline,
            )
        raise DoipError("too many DoIP control messages")

    def connect(self) -> None:
        if self._socket is not None:
            raise DoipError("DoIP connection already open")
        deadline = time.monotonic() + self.connect_timeout_s
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self._socket.settimeout(self._remaining(deadline))
            self._socket.connect((self.host, self.port))
            self._write(make_routing_activation_request(
                self.tester_address, self.activation_type, version=self.version,
            ), deadline)
            response = parse_routing_activation_response(self._read(deadline))
            if response.tester_address != self.tester_address or response.response_code != 0x10:
                raise DoipError("routing activation rejected or tester address mismatch")
            self._entity_address = response.entity_address
        except TimeoutError as exc:
            self.close()
            raise DoipTimeoutError("DoIP routing activation timed out") from exc
        except (OSError, ValueError, ProtocolError, DoipError):
            self.close()
            raise

    def exchange(self, request: bytes, timeout_s: float) -> bytes:
        if not self.is_connected:
            raise DoipError("DoIP connection not active")
        if not isinstance(request, bytes) or not request or request[0] > 0xBF:
            raise ValueError("request must be nonempty bytes with a valid UDS SID")
        if len(request) > _MAX_PAYLOAD - 4:
            raise ValueError("UDS request exceeds DoIP payload limit")
        if suppresses_positive_response(request):
            raise ValueError("DoIP suppressed-response requests are not supported")
        validate_doip_timeout(timeout_s)
        deadline = time.monotonic() + timeout_s
        try:
            self._write(make_diagnostic_message(
                self.tester_address, self.target_address, request, version=self.version,
            ), deadline)
            ack = parse_diagnostic_acknowledgement(self._read(deadline))
            if (
                ack.source_address != self.target_address
                or ack.target_address != self.tester_address
                or not request.startswith(ack.previous_message_data)
            ):
                raise DoipError("diagnostic acknowledgement does not match request")
            if ack.negative or ack.code != 0:
                raise DoipError(f"diagnostic acknowledgement rejected: 0x{ack.code:02X}")
            wait_s = self.p2_s
            for _ in range(33):
                message = self._read(min(deadline, time.monotonic() + wait_s))
                if message.payload_type in (DIAGNOSTIC_NEGATIVE_ACK, DIAGNOSTIC_POSITIVE_ACK):
                    raise DoipError("unexpected duplicate diagnostic acknowledgement")
                if message.payload_type != DIAGNOSTIC_MESSAGE:
                    raise DoipError(f"unexpected DoIP payload type: 0x{message.payload_type:04X}")
                response = parse_diagnostic_message(message)
                if response.source_address != self.target_address or response.target_address != self.tester_address:
                    raise DoipError("diagnostic response address mismatch")
                if response_is_pending(request, response.user_data):
                    wait_s = self.p2_star_s
                    continue
                if request[0] == 0x10 and response.user_data[0] != 0x7F:
                    p2_ms, p2_star_ms = session_timing(request, response.user_data)
                    self.p2_s, self.p2_star_s = p2_ms / 1000, p2_star_ms / 1000
                return response.user_data
            raise DoipTimeoutError("UDS pending-response limit exceeded")
        except TimeoutError as exc:
            self.close()
            raise DoipTimeoutError("DoIP diagnostic response timed out") from exc
        except (OSError, ValueError, ProtocolError, DoipError):
            self.close()
            raise


@dataclass(frozen=True, slots=True)
class DiscoveredDoipEntity:
    host: str
    logical_address: int
    vin: str | None
    eid: str
    gid: str
    further_action: int
    sync_status: int | None


def discover_doip(
    host: str, *, enabled: bool = False, port: int = 13400,
    timeout_s: float = 1.0, max_results: int = 64, version: int = 2,
) -> list[DiscoveredDoipEntity]:
    """Send one explicit IPv4 vehicle-identification request and collect replies."""
    if enabled is not True:
        raise ValueError("DoIP discovery requires explicit enablement")
    host = _ipv4(host)
    _port(port)
    validate_doip_timeout(timeout_s)
    if isinstance(max_results, bool) or not isinstance(max_results, int) or not 1 <= max_results <= 256:
        raise ValueError("max_results must be in 1..256")
    if isinstance(version, bool) or not isinstance(version, int) or version not in (2, 3):
        raise ValueError("DoIP version must be 2 or 3")
    deadline = time.monotonic() + timeout_s
    entities: list[DiscoveredDoipEntity] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
        connection.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        connection.sendto(encode_doip_message(DoipMessage(version, 0x0001, b"")), (host, port))
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return entities
            connection.settimeout(remaining)
            try:
                packet, sender = connection.recvfrom(1025)
            except TimeoutError:
                return entities
            if len(packet) > 1024:
                raise DoipError("oversized DoIP discovery response")
            decoder = DoipStreamDecoder(max_payload=1024)
            try:
                messages = decoder.feed(packet)
                decoder.finish()
                if len(messages) != 1 or messages[0].version != version or messages[0].payload_type != 0x0004:
                    raise DoipError("unexpected DoIP discovery response")
                payload = messages[0].payload
                if len(payload) not in (32, 33):
                    raise DoipError("invalid DoIP vehicle identification response length")
                vin_bytes = payload[:17]
                vin = None if vin_bytes in (bytes(17), b"\xff" * 17) else vin_bytes.decode("ascii")
                entity = DiscoveredDoipEntity(
                    sender[0], int.from_bytes(payload[17:19], "big"),
                    vin, payload[19:25].hex().upper(),
                    payload[25:31].hex().upper(), payload[31],
                    payload[32] if len(payload) == 33 else None,
                )
            except (ValueError, UnicodeDecodeError) as exc:
                raise DoipError("malformed DoIP discovery response") from exc
            if entity not in entities:
                if len(entities) == max_results:
                    raise DoipError("DoIP discovery result limit exceeded")
                entities.append(entity)