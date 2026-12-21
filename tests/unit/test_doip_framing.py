"""Offline tests for DoIP generic-header stream framing."""

from __future__ import annotations

import pytest

from uds_security_platform.transport.doip import (
    DiagnosticAcknowledgement,
    DiagnosticPayload,
    DoipMessage,
    DoipStreamDecoder,
    RoutingActivationResponse,
    encode_doip_message,
    make_diagnostic_message,
    make_routing_activation_request,
    parse_diagnostic_acknowledgement,
    parse_diagnostic_message,
    parse_routing_activation_response,
)


def test_encodes_known_diagnostic_message() -> None:
    message = DoipMessage(0x02, 0x8001, bytes.fromhex("0E000E8022F190"))
    assert encode_doip_message(message) == bytes.fromhex(
        "02FD8001000000070E000E8022F190"
    )


def test_decodes_fragmented_and_coalesced_messages() -> None:
    messages = [
        DoipMessage(0x02, 0x8001, bytes.fromhex("0E000E8022F190")),
        DoipMessage(0x03, 0x0007, b""),
        DoipMessage(0x02, 0x8002, bytes.fromhex("0E800E0000")),
    ]
    stream = b"".join(encode_doip_message(message) for message in messages)
    decoder = DoipStreamDecoder()
    result = []
    for offset in range(0, len(stream), 3):
        result.extend(decoder.feed(stream[offset:offset + 3]))
    assert result == messages
    assert DoipStreamDecoder().feed(stream) == messages


@pytest.mark.parametrize(
    "header",
    [bytes.fromhex("0200800100000000"), bytes.fromhex("02FD800100000005")],
)
def test_decoder_rejects_bad_header_and_requires_new_decoder(header: bytes) -> None:
    decoder = DoipStreamDecoder(max_payload=4)
    with pytest.raises(ValueError):
        decoder.feed(header)
    with pytest.raises(ValueError, match="invalid after"):
        decoder.feed(b"")


def test_decoder_bounds_one_message_but_accepts_many_coalesced_messages() -> None:
    message = DoipMessage(2, 0x8001, b"\x01\x02\x03\x04")
    encoded = encode_doip_message(message, max_payload=4)
    assert DoipStreamDecoder(max_payload=4).feed(encoded * 20) == [message] * 20


@pytest.mark.parametrize(
    "partial", [bytes.fromhex("02FD80"), bytes.fromhex("02FD80010000000201")],
)
def test_decoder_rejects_truncated_message_at_end_of_stream(partial: bytes) -> None:
    decoder = DoipStreamDecoder()
    assert decoder.feed(partial) == []
    with pytest.raises(ValueError, match="truncated"):
        decoder.finish()
    with pytest.raises(ValueError, match="invalid after"):
        decoder.feed(b"")


def test_decoder_finish_closes_complete_stream() -> None:
    decoder = DoipStreamDecoder()
    assert decoder.feed(encode_doip_message(DoipMessage(2, 0x0007, b""))) == [
        DoipMessage(2, 0x0007, b""),
    ]
    decoder.finish()
    decoder.finish()
    with pytest.raises(ValueError, match="closed"):
        decoder.feed(b"")


@pytest.mark.parametrize(
    "message",
    [
        DoipMessage(True, 0x8001, b""),
        DoipMessage(0x100, 0x8001, b""),
        DoipMessage(2, -1, b""),
        DoipMessage(2, 0x10000, b""),
        DoipMessage(2, 0x8001, b"12345"),
    ],
)
def test_encoder_rejects_invalid_fields(message: DoipMessage) -> None:
    with pytest.raises((TypeError, ValueError)):
        encode_doip_message(message, max_payload=4)


def test_routing_activation_request_wire_format() -> None:
    request = make_routing_activation_request(0x0E00)
    assert encode_doip_message(request) == bytes.fromhex("02FD0005000000070E000000000000")
    request_with_oem = make_routing_activation_request(
        0x0E00, 0x01, version=3, oem_data=bytes.fromhex("11223344"),
    )
    assert encode_doip_message(request_with_oem) == bytes.fromhex(
        "03FC00050000000B0E00010000000011223344",
    )


@pytest.mark.parametrize(
    "arguments",
    [
        {"tester_address": -1},
        {"tester_address": True},
        {"tester_address": 0x10000},
        {"tester_address": 0x0E00, "activation_type": 256},
        {"tester_address": 0x0E00, "version": True},
        {"tester_address": 0x0E00, "oem_data": b""},
        {"tester_address": 0x0E00, "oem_data": bytearray(4)},
    ],
)
def test_invalid_routing_activation_requests(arguments: dict) -> None:
    with pytest.raises((TypeError, ValueError)):
        make_routing_activation_request(**arguments)


@pytest.mark.parametrize("oem", [b"", bytes.fromhex("11223344")])
def test_parse_routing_activation_response(oem: bytes) -> None:
    message = DoipMessage(2, 0x0006, bytes.fromhex("0E000E801000000000") + oem)
    assert parse_routing_activation_response(message) == RoutingActivationResponse(
        0x0E00, 0x0E80, 0x10, bytes(4), oem or None,
    )


@pytest.mark.parametrize("payload", [bytes(8), bytes(10), bytes(12), bytes(14)])
def test_rejects_malformed_routing_activation_response(payload: bytes) -> None:
    with pytest.raises(ValueError, match="9 or 13"):
        parse_routing_activation_response(DoipMessage(2, 0x0006, payload))


def test_diagnostic_message_round_trip() -> None:
    message = make_diagnostic_message(0x0E00, 0x0E80, bytes.fromhex("22F190"))
    assert encode_doip_message(message) == bytes.fromhex("02FD8001000000070E000E8022F190")
    assert parse_diagnostic_message(message) == DiagnosticPayload(
        0x0E00, 0x0E80, bytes.fromhex("22F190"),
    )


@pytest.mark.parametrize(
    "source,target,data",
    [
        (-1, 0, b"\x22"),
        (0, 0x10000, b"\x22"),
        (True, 0, b"\x22"),
        (0, 0, b""),
        (0, 0, bytearray(b"\x22")),
    ],
)
def test_rejects_invalid_diagnostic_messages(source: int, target: int, data: bytes) -> None:
    with pytest.raises((TypeError, ValueError)):
        make_diagnostic_message(source, target, data)


@pytest.mark.parametrize("kind", [0x8002, 0x8003])
def test_parse_diagnostic_acknowledgements(kind: int) -> None:
    message = DoipMessage(2, kind, bytes.fromhex("0E800E000322F190"))
    assert parse_diagnostic_acknowledgement(message) == DiagnosticAcknowledgement(
        0x0E80, 0x0E00, 0x03, bytes.fromhex("22F190"), kind == 0x8003,
    )
    no_echo = DoipMessage(2, kind, bytes.fromhex("0E800E0000"))
    assert parse_diagnostic_acknowledgement(no_echo).previous_message_data == b""


@pytest.mark.parametrize(
    "parser, message",
    [
        (parse_routing_activation_response, DoipMessage(2, 0x0005, bytes(9))),
        (parse_diagnostic_message, DoipMessage(2, 0x8002, bytes(5))),
        (parse_diagnostic_message, DoipMessage(2, 0x8001, bytes(4))),
        (parse_diagnostic_acknowledgement, DoipMessage(2, 0x8001, bytes(5))),
        (parse_diagnostic_acknowledgement, DoipMessage(2, 0x8002, bytes(4))),
    ],
)
def test_payload_parsers_reject_wrong_type_or_truncation(parser, message: DoipMessage) -> None:
    with pytest.raises(ValueError):
        parser(message)
