"""Loopback-only tests for DoIP networking and client integration."""

from __future__ import annotations

import asyncio
import queue
import socket
import struct
import threading
import time
from contextlib import contextmanager
from unittest.mock import Mock

import pytest

from uds_security_platform.client.doip_adapter import DoipTransportAdapter
from uds_security_platform.client.ecu_client import ECUClient
from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import ConfigurationError, ProtocolError
from uds_security_platform.integration.assessment import (
    AssessmentRunner,
    validate_assessment,
)
from uds_security_platform.transport.doip import (
    DoipMessage,
    DoipStreamDecoder,
    encode_doip_message,
)
from uds_security_platform.transport.doip_tcp import (
    DoipError,
    DoipTcpTransport,
    DoipTimeoutError,
    discover_doip,
    validate_doip_timeout,
)

TESTER = 0x0E00
ENTITY = 0x0E80
TARGET = 0x1000
REQUEST = bytes.fromhex("22F190")


def test_doip_timeout_rejects_extremely_large_integer() -> None:
    with pytest.raises(ValueError, match="timeout must be finite"):
        validate_doip_timeout(10 ** 1000)


def _wire(kind: int, data: bytes = b"") -> bytes:
    return encode_doip_message(DoipMessage(2, kind, data))


def _receive(connection: socket.socket) -> DoipMessage:
    def exact(size: int) -> bytes:
        result = b""
        while len(result) < size:
            chunk = connection.recv(size - len(result))
            if not chunk:
                raise EOFError("unexpected client disconnect")
            result += chunk
        return result
    header = exact(8)
    length = struct.unpack("!BBHI", header)[3]
    return DoipStreamDecoder().feed(header + exact(length))[0]


@contextmanager
def _tcp_peer(handler):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(3)
    results: queue.Queue[Exception | None] = queue.Queue()

    def serve() -> None:
        try:
            with listener.accept()[0] as connection:
                connection.settimeout(3)
                handler(connection)
            results.put(None)
        except Exception as exc:  # noqa: BLE001 - propagate failures from the peer thread
            results.put(exc)
        finally:
            listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        thread.join(4)
        assert not thread.is_alive(), "fake DoIP peer did not finish"
        error = results.get_nowait()
        if error is not None:
            raise error


def _activate(connection: socket.socket) -> None:
    request = _receive(connection)
    assert request.payload_type == 0x0005
    assert request.payload[:2] == TESTER.to_bytes(2, "big")
    response = _wire(0x0006, struct.pack("!HHB4x", TESTER, ENTITY, 0x10))
    connection.sendall(response[:3])
    connection.sendall(response[3:])


def _diagnostic_request(connection: socket.socket, request: bytes = REQUEST) -> None:
    message = _receive(connection)
    assert message.payload_type == 0x8001
    assert message.payload == struct.pack("!HH", TESTER, TARGET) + request


def _ack(code: int = 0, source: int = TARGET, request: bytes = REQUEST) -> bytes:
    return _wire(0x8002, struct.pack("!HHB", source, TESTER, code) + request)


def _diagnostic(payload: bytes, source: int = TARGET) -> bytes:
    return _wire(0x8001, struct.pack("!HH", source, TESTER) + payload)


@pytest.mark.asyncio
async def test_client_exchanges_pending_response_with_loopback_peer() -> None:
    def handler(connection: socket.socket) -> None:
        _activate(connection)
        _diagnostic_request(connection)
        connection.sendall(
            _ack() + _wire(0x0007) + _diagnostic(bytes.fromhex("7F2278"))
            + _diagnostic(bytes.fromhex("62F1900102"))
        )
        alive = _receive(connection)
        assert alive == DoipMessage(2, 0x0008, TESTER.to_bytes(2, "big"))

    with _tcp_peer(handler) as port:
        tcp = DoipTcpTransport("127.0.0.1", TESTER, TARGET, port=port, p2_s=1)
        client = ECUClient(transport=DoipTransportAdapter(tcp))
        await client.connect()
        try:
            assert await client.exchange(REQUEST, 2) == bytes.fromhex("62F1900102")
        finally:
            await client.disconnect()


@pytest.mark.asyncio
async def test_cancelled_exchange_drains_io_before_disconnect() -> None:
    request_received = threading.Event()
    response_sent = threading.Event()

    def handler(connection: socket.socket) -> None:
        _activate(connection)
        _diagnostic_request(connection)
        connection.sendall(_ack())
        request_received.set()
        time.sleep(0.1)
        connection.sendall(_diagnostic(bytes.fromhex("62F1900102")))
        response_sent.set()

    with _tcp_peer(handler) as port:
        tcp = DoipTcpTransport("127.0.0.1", TESTER, TARGET, port=port, p2_s=1)
        client = ECUClient(transport=DoipTransportAdapter(tcp))
        await client.connect()
        exchange = asyncio.create_task(client.exchange(REQUEST, 2))
        assert await asyncio.to_thread(request_received.wait, 2)
        exchange.cancel()
        with pytest.raises(asyncio.CancelledError):
            await exchange
        assert response_sent.is_set()
        await client.disconnect()


@pytest.mark.parametrize("target", [0, 0x0E00, 0xE400, 0xFFFF])
def test_rejects_nonphysical_target_before_network_access(target: int) -> None:
    with pytest.raises(ValueError, match="physical"):
        DoipTcpTransport("127.0.0.1", TESTER, target)


@pytest.mark.parametrize(
    "kind", ["bad_ack", "negative_ack", "bad_address", "bad_sid", "oversized", "timeout"],
)
def test_invalid_or_missing_diagnostic_response_closes_connection(kind: str) -> None:
    def handler(connection: socket.socket) -> None:
        _activate(connection)
        _diagnostic_request(connection)
        if kind == "bad_ack":
            connection.sendall(_ack(source=0x1234))
        elif kind == "negative_ack":
            connection.sendall(_wire(0x8003, struct.pack("!HHB", TARGET, TESTER, 3)))
        elif kind == "bad_address":
            connection.sendall(_ack() + _diagnostic(bytes.fromhex("62F19001"), source=0x1234))
        elif kind == "bad_sid":
            connection.sendall(_ack() + _diagnostic(bytes.fromhex("63F19001")))
        elif kind == "oversized":
            connection.sendall(_ack() + struct.pack("!BBHI", 2, 0xFD, 0x8001, 65536))
        else:
            connection.sendall(_ack())
            time.sleep(0.2)

    with _tcp_peer(handler) as port:
        tcp = DoipTcpTransport("127.0.0.1", TESTER, TARGET, port=port, p2_s=0.05)
        tcp.connect()
        expected = DoipTimeoutError if kind == "timeout" else (DoipError, ProtocolError)
        with pytest.raises(expected):
            tcp.exchange(REQUEST, 1)
        assert not tcp.is_connected


def test_rejected_routing_activation_closes_connection() -> None:
    def handler(connection: socket.socket) -> None:
        _receive(connection)
        connection.sendall(_wire(0x0006, struct.pack("!HHB4x", TESTER, ENTITY, 0x11)))

    with _tcp_peer(handler) as port:
        tcp = DoipTcpTransport("127.0.0.1", TESTER, TARGET, port=port)
        with pytest.raises(DoipError, match="routing activation"):
            tcp.connect()
        assert not tcp.is_connected


@pytest.mark.parametrize(
    ("vin_bytes", "expected_vin"),
    [(b"TESTVIN1234567890", "TESTVIN1234567890"), (b"\xff" * 17, None), (bytes(17), None)],
)
def test_discovery_is_opt_in_and_decodes_vehicle_identification(
    vin_bytes: bytes, expected_vin: str | None,
) -> None:
    with pytest.raises(ValueError, match="enablement"):
        discover_doip("127.0.0.1")
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    server.settimeout(2)
    port = server.getsockname()[1]

    def handler() -> None:
        data, address = server.recvfrom(1024)
        assert DoipStreamDecoder().feed(data) == [DoipMessage(2, 0x0001, b"")]
        payload = vin_bytes + struct.pack("!H", ENTITY) + bytes.fromhex("010203040506111213141516") + b"\x00"
        server.sendto(_wire(0x0004, payload), address)
        server.close()

    thread = threading.Thread(target=handler, daemon=True)
    thread.start()
    entities = discover_doip("127.0.0.1", enabled=True, port=port, timeout_s=0.2)
    thread.join(3)
    assert not thread.is_alive()
    assert len(entities) == 1
    assert entities[0].logical_address == ENTITY
    assert entities[0].vin == expected_vin


def test_cli_refuses_unauthorized_doip_without_opening_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    from uds_security_platform.cli import main as cli

    constructor = Mock()
    monkeypatch.setattr(cli, "DoipTcpTransport", constructor)
    monkeypatch.setattr("sys.argv", ["uds-sec", "doip-read", "--doip-host", "127.0.0.1"])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2
    constructor.assert_not_called()


def test_cli_refuses_unapproved_did_before_connecting(monkeypatch: pytest.MonkeyPatch) -> None:
    from uds_security_platform.cli import main as cli
    from uds_security_platform.config.models import AppConfig

    constructor = Mock()
    monkeypatch.setattr(cli, "DoipTcpTransport", constructor)
    monkeypatch.setattr(cli.ConfigLoader, "load_app_config", lambda *args: AppConfig())
    monkeypatch.setattr("sys.argv", [
        "uds-sec", "doip-read", "--authorize-active", "--doip-host", "127.0.0.1",
        "--doip-tester", "0x0E00", "--doip-target", "0x1000", "--did", "0x1234",
    ])
    assert cli.main() == 1
    constructor.assert_not_called()


def test_cli_doip_read_uses_approved_profile_and_loopback_peer(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    from uds_security_platform.cli import main as cli
    from uds_security_platform.config.models import AppConfig

    def handler(connection: socket.socket) -> None:
        _activate(connection)
        _diagnostic_request(connection)
        connection.sendall(_ack() + _diagnostic(bytes.fromhex("62F1900102")))

    config = AppConfig()
    config.protocol.p2_timeout_ms = 1000
    monkeypatch.setattr(cli.ConfigLoader, "load_app_config", lambda *args: config)
    with _tcp_peer(handler) as port:
        monkeypatch.setattr("sys.argv", [
            "uds-sec", "doip-read", "--authorize-active", "--doip-host", "127.0.0.1",
            "--doip-port", str(port), "--doip-tester", "0x0E00",
            "--doip-target", "0x1000", "--did", "0xF190", "--doip-timeout", "2",
        ])
        assert cli.main() == 0
    assert '"response_hex": "62F1900102"' in capsys.readouterr().out


def _assessment_config(tmp_path, port: int) -> AppConfig:
    config = AppConfig()
    config.reporting.output_dir = str(tmp_path)
    config.doip.host = "127.0.0.1"
    config.doip.port = port
    config.doip.tester_address = TESTER
    config.doip.target_address = TARGET
    config.assessment.max_cases = 1
    config.assessment.valid_only = True
    return config


def test_doip_assessment_records_logical_evidence_and_validates_artifacts(tmp_path) -> None:
    def handler(connection: socket.socket) -> None:
        _activate(connection)
        for _ in range(3):
            _diagnostic_request(connection)
            connection.sendall(_ack() + _diagnostic(bytes.fromhex("62F1900102")))

    with _tcp_peer(handler) as port:
        config = _assessment_config(tmp_path, port)
        config.protocol.p2_timeout_ms = 1000
        runner = AssessmentRunner(config)
        preview = runner.preview("hardware", active_authorized=True, transport="doip")
        assert preview["transport"] == "doip"
        summary = runner.run("hardware", active_authorized=True, transport="doip")
    assert summary["status"] == "completed"
    assert summary["transport"] == "doip"
    assert "observed_frames" not in summary
    assert summary["results"][0]["response_hex"] == "62F1900102"
    assert validate_assessment(tmp_path / summary["run_id"])["valid"]
    events = (tmp_path / summary["run_id"] / "events.jsonl").read_text(encoding="utf-8")
    assert events.count('"event": "uds_tx_attempt"') == 3
    assert '"frame":' not in events


def test_doip_assessment_timeout_stops_without_post_health_retry(tmp_path) -> None:
    def handler(connection: socket.socket) -> None:
        _activate(connection)
        _diagnostic_request(connection)
        connection.sendall(_ack() + _diagnostic(bytes.fromhex("62F1900102")))
        _diagnostic_request(connection)
        connection.sendall(_ack())
        time.sleep(0.2)
        assert connection.recv(1) == b""

    with _tcp_peer(handler) as port:
        config = _assessment_config(tmp_path, port)
        summary = AssessmentRunner(config).run(
            "hardware", active_authorized=True, transport="doip",
        )
    assert summary["status"] == "inconclusive"
    assert summary["results"][0]["classification"] == "timeout"
    assert summary["stages"][-2]["name"] == "post_health"
    assert summary["stages"][-2]["status"] == "blocked"
    assert validate_assessment(tmp_path / summary["run_id"])["valid"]


def test_doip_assessment_executes_authorized_memory_read(tmp_path) -> None:
    request = bytes.fromhex("2312100002")

    def handler(connection: socket.socket) -> None:
        _activate(connection)
        _diagnostic_request(connection)
        connection.sendall(_ack() + _diagnostic(bytes.fromhex("62F1900102")))
        _diagnostic_request(connection, request)
        connection.sendall(_ack(request=request) + _diagnostic(bytes.fromhex("63AABB")))
        _diagnostic_request(connection)
        connection.sendall(_ack() + _diagnostic(bytes.fromhex("62F1900102")))

    with _tcp_peer(handler) as port:
        config = _assessment_config(tmp_path, port)
        config.protocol.p2_timeout_ms = 1000
        config.assessment.read_memory_by_address = True
        config.assessment.memory_reads = [{"address": 0x1000, "size": 2}]
        config.access_profile.allowed_service_ids = [0x22, 0x23]
        config.access_profile.allowed_memory_ranges = [{"start": 0x1000, "end": 0x1001}]
        config.access_profile.max_memory_read_bytes = 2
        summary = AssessmentRunner(config).run(
            "hardware", active_authorized=True, transport="doip",
        )
    assert summary["status"] == "completed"
    assert summary["results"][0]["response_hex"] == "63AABB"
    assert validate_assessment(tmp_path / summary["run_id"])["valid"]


def test_doip_assessment_preflight_requires_authorization_before_transport_creation(
    tmp_path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _assessment_config(tmp_path, 13400)
    constructor = Mock()
    monkeypatch.setattr("uds_security_platform.integration.assessment.DoipTcpTransport", constructor)
    with pytest.raises(ConfigurationError, match="authorize"):
        AssessmentRunner(config).preview("hardware", transport="doip")
    constructor.assert_not_called()
    assert list(tmp_path.iterdir()) == []


def test_doip_assessment_rejects_out_of_range_memory_before_connecting(
    tmp_path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _assessment_config(tmp_path, 13400)
    config.assessment.read_memory_by_address = True
    config.assessment.memory_reads = [{"address": 0x1000, "size": 2}]
    config.access_profile.allowed_service_ids = [0x22, 0x23]
    config.access_profile.allowed_memory_ranges = [{"start": 0x1000, "end": 0x1000}]
    config.access_profile.max_memory_read_bytes = 2
    constructor = Mock()
    monkeypatch.setattr("uds_security_platform.integration.assessment.DoipTcpTransport", constructor)
    with pytest.raises(ConfigurationError, match="outside"):
        AssessmentRunner(config).preview("hardware", active_authorized=True, transport="doip")
    constructor.assert_not_called()


@pytest.mark.parametrize("timeout", [0, -1, float("nan"), 10 ** 1000])
def test_doip_assessment_rejects_invalid_timing_before_connecting(
    tmp_path, monkeypatch: pytest.MonkeyPatch, timeout: float,
) -> None:
    config = _assessment_config(tmp_path, 13400)
    config.protocol.request_timeout_ms = timeout
    constructor = Mock()
    monkeypatch.setattr("uds_security_platform.integration.assessment.DoipTcpTransport", constructor)
    with pytest.raises(ConfigurationError, match="request_timeout_ms"):
        AssessmentRunner(config).preview("hardware", active_authorized=True, transport="doip")
    constructor.assert_not_called()


def test_cli_doip_assessment_runs_configured_read_plan(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    from uds_security_platform.cli import main as cli
    from uds_security_platform.config.loader import ConfigLoader

    def handler(connection: socket.socket) -> None:
        _activate(connection)
        for _ in range(3):
            _diagnostic_request(connection)
            connection.sendall(_ack() + _diagnostic(bytes.fromhex("62F1900102")))

    with _tcp_peer(handler) as port:
        config = _assessment_config(tmp_path, port)
        config.protocol.p2_timeout_ms = 1000
        path = tmp_path / "doip.yaml"
        ConfigLoader().dump_app_config(config, path)
        monkeypatch.setattr("sys.argv", [
            "uds-sec", "assess", "--mode", "hardware", "--authorize-active",
            "--assessment-transport", "doip", "--config", str(path),
        ])
        assert cli.main() == 0
    assert '"transport": "doip"' in capsys.readouterr().out