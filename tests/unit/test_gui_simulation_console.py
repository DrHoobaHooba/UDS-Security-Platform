"""Tests for the GUI's simulation-only UDS request console runtime."""

from __future__ import annotations

from unittest.mock import Mock

import pytest

from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import ConfigurationError
from uds_security_platform.gui.simulation_runtime import (
    create_simulated_client,
    run_simulated_request,
    run_simulated_sequence,
)
from uds_security_platform.integration.simulation import SimulatedEcuTransport
from uds_security_platform.transport.base import TransportFrame
from uds_security_platform.transport.models import IsoTpChannelConfig


def test_simulation_client_uses_configured_iso_tp_timers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = AppConfig()
    config.protocol.n_bs_timeout_ms = 250
    config.protocol.n_cr_timeout_ms = 75
    adapter = Mock()
    monkeypatch.setattr(
        "uds_security_platform.gui.simulation_runtime.IsoTpTransportAdapter", adapter,
    )
    create_simulated_client(config)
    channel = adapter.call_args.args[1]
    assert channel.n_bs_timeout_s == pytest.approx(0.25)
    assert channel.n_cr_timeout_s == pytest.approx(0.075)


@pytest.mark.asyncio
async def test_simulation_console_reads_did_and_reassembles_response() -> None:
    result = await run_simulated_request(AppConfig(), bytes.fromhex("22F190"))

    assert result["classification"] == "positive_response"
    assert result["request_hex"] == "22F190"
    assert result["response_hex"] == "62F19053494D554C415445442D4543552D303031"


@pytest.mark.asyncio
async def test_simulation_console_classifies_negative_response() -> None:
    result = await run_simulated_request(AppConfig(), bytes.fromhex("3101"))

    assert result == {
        "request_hex": "3101",
        "response_hex": "7F3111",
        "classification": "negative_response",
    }


@pytest.mark.asyncio
async def test_simulation_console_uses_synthetic_did_profile() -> None:
    config = AppConfig()
    config.simulation.did_values = {"1234": "AABB"}
    result = await run_simulated_request(config, bytes.fromhex("221234"))
    assert result["response_hex"] == "621234AABB"
    missing = await run_simulated_request(config, bytes.fromhex("22F190"))
    assert missing["response_hex"] == "7F2231"


@pytest.mark.asyncio
async def test_simulation_console_applies_negative_scenario() -> None:
    config = AppConfig()
    config.simulation.scenarios = [
        {"request": "22F190", "action": "negative", "nrc": 34},
    ]
    result = await run_simulated_request(config, bytes.fromhex("22F190"))
    assert result["response_hex"] == "7F2222"
    assert result["classification"] == "negative_response"


@pytest.mark.asyncio
async def test_simulation_console_sequence_shares_state_and_resets_between_runs() -> None:
    config = AppConfig()
    config.simulation.scenarios = [
        {"request": "22F190", "after": ["3E00"], "action": "negative", "nrc": 34},
    ]
    results = await run_simulated_sequence(config, [bytes.fromhex("3E00"), bytes.fromhex("22F190")])
    assert [item["response_hex"] for item in results] == ["7E00", "7F2222"]
    fresh = await run_simulated_request(config, bytes.fromhex("22F190"))
    assert fresh["classification"] == "positive_response"
    with pytest.raises(ValueError, match="1..32"):
        await run_simulated_sequence(config, [b"\x3e\x00"] * 33)


def test_scenario_sequence_and_occurrence_control_synthetic_responses() -> None:
    config = AppConfig()
    config.simulation.scenarios = [
        {"request": "22F190", "after": ["3E00"], "occurrence": 2, "action": "negative", "nrc": 34},
        {"request": "221234", "action": "timeout"},
    ]
    channel = IsoTpChannelConfig(0x700, 0x708)
    transport = SimulatedEcuTransport(channel, scenarios=config.simulation.decoded_scenarios())
    transport.connect()

    def request(payload: bytes) -> bytes | None:
        transport.send(TransportFrame(0x700, bytes([len(payload)]) + payload))
        frame = transport.receive(0)
        return None if frame is None else frame.payload

    assert request(bytes.fromhex("22F190")) is not None
    assert request(bytes.fromhex("3E00"))[:3] == bytes.fromhex("027E00")
    assert request(bytes.fromhex("22F190"))[:4] == bytes.fromhex("037F2222")
    assert request(bytes.fromhex("221234")) is None
    transport.disconnect()


def test_scenario_delays_response_without_blocking_send() -> None:
    config = AppConfig()
    config.simulation.scenarios = [{"request": "221234", "action": "response", "response": "621234AA", "delay_ms": 50}]
    transport = SimulatedEcuTransport(
        IsoTpChannelConfig(0x700, 0x708), scenarios=config.simulation.decoded_scenarios(),
    )
    transport.connect()
    transport.send(TransportFrame(0x700, bytes.fromhex("03221234")))
    assert transport.receive(0) is None
    frame = transport.receive(0.5)
    assert frame is not None
    assert frame.payload[:5] == bytes.fromhex("04621234AA")
    transport.disconnect()


@pytest.mark.parametrize("rule", [
    {"request": "22F190", "action": []},
    {"request": "22F190", "action": "negative", "nrc": True},
    {"request": "22F190", "action": "timeout", "delay_ms": 1},
    {"request": "not-hex", "action": "timeout"},
])
def test_invalid_simulator_scenario_is_rejected(rule: dict) -> None:
    config = AppConfig()
    config.simulation.scenarios = [rule]
    with pytest.raises(ConfigurationError):
        config.simulation.decoded_scenarios()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("request_hex", "response"),
    [
        ("190101", "5901FF010001"),
        ("190208", "5902FF11223308"),
        ("19072001", "5907FF010001"),
        ("19078008", "5907FF010000"),
        ("190A", "590AFF010203011122330844556600"),
    ],
)
async def test_simulation_console_filters_synthetic_dtc_records(
    request_hex: str, response: str,
) -> None:
    config = AppConfig()
    config.simulation.dtcs = [
        {"code": "010203", "status": 1, "severity": 0x20},
        {"code": "112233", "status": 8, "severity": 0x40},
        {"code": "445566", "status": 0, "severity": 0x80},
    ]
    result = await run_simulated_request(config, bytes.fromhex(request_hex))
    assert result["response_hex"] == response


@pytest.mark.asyncio
async def test_simulation_console_enforces_single_frame_request_limit() -> None:
    config = AppConfig()
    with pytest.raises(ValueError, match="fit one classic-CAN"):
        await run_simulated_request(config, bytes.fromhex("2200000000000000"))
