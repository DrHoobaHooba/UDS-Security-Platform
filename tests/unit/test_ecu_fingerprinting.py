"""Unit tests for ECU fingerprinting framework and plugin integration."""

from __future__ import annotations

import json

import pytest

from uds_security_platform.attacks.ecu_fingerprinting import ECUFingerprintEngine
from uds_security_platform.plugins.base import PluginContext
from uds_security_platform.plugins.ecu_fingerprinting import (
    ECUFingerprintingAttackPlugin,
    ECUFingerprintingConfig,
)


def _fingerprint_sender(request: bytes) -> bytes:
    """Deterministic sender used for ECU fingerprint tests."""
    sid = request[0]

    if sid == 0x10:
        if len(request) == 1:
            return b"\x7F\x10\x13"
        session = request[1]
        if session in (0x03, 0x10):
            return b"\x50" + bytes([session]) + b"\x03\xE8\x27\x10"
        return b"\x7F\x10\x12"

    if sid == 0x22 and len(request) >= 3:
        did = (request[1] << 8) | request[2]
        if did == 0xF189:
            return b"\x62\xF1\x89SW_VER_1.2"
        if did == 0xF195:
            return b"\x62\xF1\x95SUP_SW_9"
        if did == 0xF1A0:
            return b"\x62\xF1\xA0ODX_REF"
        if did == 0xF18A:
            return b"\x62\xF1\x8AHW_ABC"
        if did == 0xF191:
            return b"\x62\xF1\x91SN1234"
        if did == 0xF187:
            return b"\x62\xF1\x87PN-55"
        return b"\x7F\x22\x31"

    if sid in (0x10, 0x22, 0x27, 0x31, 0x3E):
        return bytes([0x40 + sid, 0x00])

    if sid in (0x34, 0x36, 0x37):
        return bytes([0x7F, sid, 0x13])

    return bytes([0x7F, sid, 0x11])


def test_ecu_fingerprint_engine_collects_profile_fields() -> None:
    """Engine should collect supported sessions/services, identifiers, and timing."""
    engine = ECUFingerprintEngine(request_sender=_fingerprint_sender)
    profile = engine.generate_profile()

    assert profile.fingerprint_id
    assert "0x03" in profile.supported_sessions
    assert "0x10" in profile.supported_sessions
    assert "0x22" in profile.supported_services

    assert profile.software_identifiers["ecu_software_version"] == "SW_VER_1.2"
    assert profile.hardware_identifiers["ecu_hardware_number"] == "HW_ABC"

    assert profile.bootloader_indicators["programming_session_supported"] is True
    assert profile.bootloader_indicators["probable_bootloader_present"] is True
    assert profile.timing["samples"] == len(profile.probes)


@pytest.mark.asyncio
async def test_ecu_fingerprinting_plugin_uses_canonical_campaign(tmp_path) -> None:
    """Plugin persists configured probes through the async campaign runtime."""
    config = ECUFingerprintingConfig(
        output_dir=str(tmp_path),
        report_basename="fingerprint",
    )
    plugin = ECUFingerprintingAttackPlugin(config=config)

    assert not hasattr(plugin, "execute")
    requests = []

    async def sender(request: bytes) -> bytes:
        requests.append(request)
        return _fingerprint_sender(request)

    result = await plugin.execute_async(PluginContext(values={
        "request_sender": sender,
        "output_dir": str(tmp_path),
        "execution_limits": {
            "max_cases": 64,
            "timeout_per_case_ms": 1000,
            "max_duration_s": 10,
        },
    }))

    assert result.success
    artifacts = result.data["artifacts"]

    json_path = tmp_path / "fingerprint.json"
    html_path = tmp_path / "fingerprint.html"

    assert artifacts["json"] == str(json_path)
    assert artifacts["html"] == str(html_path)

    assert json_path.exists()
    assert html_path.exists()

    loaded = json.loads(json_path.read_text(encoding="utf-8"))
    campaign_results = loaded["campaign"]["results"]
    planned_requests = [bytes.fromhex(item["request_hex"]) for item in campaign_results]
    assert requests == planned_requests
    assert len(planned_requests) == 20
    assert b"\x10\x03" in planned_requests
    assert b"\x22\xF1\x89" in planned_requests
    assert "fingerprint" not in loaded


@pytest.mark.asyncio
async def test_ecu_fingerprinting_custom_service_and_session_scope(tmp_path) -> None:
    """Custom service/session lists are reflected in the async request plan."""
    config = ECUFingerprintingConfig(
        session_types=[0x03],
        service_ids=[0x22, 0x34],
        output_dir=str(tmp_path),
        report_basename="custom_scope",
    )
    plugin = ECUFingerprintingAttackPlugin(config=config)
    requests = []

    async def sender(request: bytes) -> bytes:
        requests.append(request)
        return _fingerprint_sender(request)

    result = await plugin.execute_async(PluginContext(values={
        "request_sender": sender,
        "output_dir": str(tmp_path),
        "execution_limits": {
            "max_cases": 32,
            "timeout_per_case_ms": 1000,
            "max_duration_s": 10,
        },
    }))

    assert result.success
    assert requests == [
        b"\x10\x03", b"\x22", b"\x34",
        b"\x22\xF1\x89", b"\x22\xF1\x95", b"\x22\xF1\xA0",
        b"\x22\xF1\x8A", b"\x22\xF1\x91", b"\x22\xF1\x87",
    ]
