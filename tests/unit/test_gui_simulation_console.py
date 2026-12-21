"""Tests for the GUI's simulation-only UDS request console runtime."""

from __future__ import annotations

from unittest.mock import Mock

import pytest

from uds_security_platform.config.models import AppConfig
from uds_security_platform.gui.simulation_runtime import (
    create_simulated_client,
    run_simulated_request,
)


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
