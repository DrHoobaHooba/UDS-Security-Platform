"""Unit tests for SecurityAccess engine and async plugin behavior."""

from __future__ import annotations

import asyncio
import json

import pytest

from uds_security_platform.attacks.security_access import (
    KeyCalculationPluginInterface,
    KeyCalculationPluginRegistry,
    SecurityAccessAttackEngine,
    SecurityLevelProfile,
    SeedCaptureModule,
)
from uds_security_platform.plugins.base import PluginContext
from uds_security_platform.plugins.security_access import (
    SecurityAccessAttackPlugin,
    SecurityAccessFrameworkConfig,
)


class ReverseXorPlugin(KeyCalculationPluginInterface):
    """Custom OEM-style plugin for testing pluggable key algorithms."""

    plugin_id = "oem.reverse_xor"

    def calculate_key(self, seed: bytes, profile: SecurityLevelProfile, context: dict[str, object]) -> bytes:
        return bytes((byte ^ 0xFF) for byte in reversed(seed))


def _seed_key_sender(payload: bytes) -> bytes:
    """Mock sender that supports seed capture and key validation."""
    if payload[0] != 0x27:
        return b"\x7F\x27\x11"

    sub = payload[1]
    if sub == 0x01:
        return b"\x67\x01\x12\x34\x56\x78"

    if sub == 0x02:
        key = payload[2:]
        expected = bytes((byte ^ 0xFF) for byte in reversed(b"\x12\x34\x56\x78"))
        if key == expected:
            return b"\x67\x02"
        return b"\x7F\x27\x35"

    return b"\x7F\x27\x12"


def test_security_level_abstraction_and_seed_capture_analysis(tmp_path) -> None:
    """Seed capture module should persist records and analyze seed patterns."""
    profile = SecurityLevelProfile.from_level(1)
    assert profile.seed_sub_function == 0x01
    assert profile.key_sub_function == 0x02

    capture = SeedCaptureModule(storage_path=tmp_path / "seed_capture.json")
    engine = SecurityAccessAttackEngine(
        send_request=lambda payload: b"\x67\x01\x00\x00\x00\x01" if payload[1] == 0x01 else b"\x7F\x27\x12",
        seed_capture=capture,
        plugin_registry=KeyCalculationPluginRegistry(),
    )

    asyncio.run(engine.collect_seeds(profile, sample_count=3))
    assert len(capture.records) == 3

    capture_reloaded = SeedCaptureModule(storage_path=tmp_path / "seed_capture.json")
    capture_reloaded.load()
    analysis = capture_reloaded.analyze_patterns(level=1)

    assert analysis["samples"] == 3
    assert analysis["unique"] == 1
    assert analysis["duplicate_ratio"] == 0.6667


def test_attack_orchestration_engine_collect_replay_and_unlock(tmp_path) -> None:
    """Standalone engine retains direct tests for its lower-level operations."""
    capture = SeedCaptureModule(storage_path=tmp_path / "capture.json")
    registry = KeyCalculationPluginRegistry()
    registry.register(ReverseXorPlugin())

    engine = SecurityAccessAttackEngine(
        send_request=_seed_key_sender,
        seed_capture=capture,
        plugin_registry=registry,
        requests_per_second=0.0,
    )

    profile = SecurityLevelProfile.from_level(1)
    captures = asyncio.run(engine.collect_seeds(profile, sample_count=2))
    replay = asyncio.run(engine.replay_seed_requests(profile, replay_count=2))
    unlocks = asyncio.run(engine.run_unlock_attempts(profile, plugin_id="oem.reverse_xor", attempts=2))

    assert len(captures) == 2
    assert replay["replay_count"] == 2
    assert replay["timing"]["samples"] == 2
    assert len(unlocks) == 2
    assert all(item.status == "unlocked" for item in unlocks)


@pytest.mark.asyncio
async def test_security_access_plugin_seed_capture_never_unlocks_or_replays(tmp_path) -> None:
    """Seed capture emits only the explicitly configured seed requests."""
    config = SecurityAccessFrameworkConfig(
        levels=[1],
        seed_samples_per_level=3,
        output_dir=str(tmp_path),
        report_basename="sec_access",
    )
    plugin = SecurityAccessAttackPlugin(config=config)
    requests: list[bytes] = []

    async def sender(payload: bytes) -> bytes:
        requests.append(payload)
        return _seed_key_sender(payload)

    result = await plugin.execute_async(PluginContext(values={
        "request_sender": sender,
        "security_scope": "seed_capture",
        "output_dir": str(tmp_path),
        "execution_limits": {"max_cases": 3, "timeout_per_case_ms": 1000, "max_duration_s": 5},
    }))

    assert result.success
    assert requests == [b"\x27\x01"] * 3
    report = json.loads((tmp_path / "sec_access.json").read_text(encoding="utf-8"))
    assert [bytes.fromhex(item["request_hex"]) for item in report["campaign"]["results"]] == requests
    assert all(item["status"] == "supported" for item in report["campaign"]["results"])
    assert any("does not calculate keys" in warning for warning in result.warnings)
    assert not hasattr(plugin, "execute")


@pytest.mark.asyncio
async def test_security_access_plugin_executes_only_explicit_requests(tmp_path) -> None:
    """Explicit requests are sent in order without adding inferred operations."""
    requests = [b"\x27\x01", b"\x27\x03"]
    sent: list[bytes] = []

    async def sender(payload: bytes) -> bytes:
        sent.append(payload)
        return _seed_key_sender(payload)

    plugin = SecurityAccessAttackPlugin(SecurityAccessFrameworkConfig(output_dir=str(tmp_path)))
    result = await plugin.execute_async(PluginContext(values={
        "request_sender": sender,
        "security_scope": "explicit_requests",
        "security_requests": requests,
        "output_dir": str(tmp_path),
        "execution_limits": {"max_cases": 2, "timeout_per_case_ms": 1000, "max_duration_s": 5},
    }))

    assert result.success
    assert sent == requests
    assert [bytes.fromhex(item["request_hex"]) for item in result.data["report"]["campaign"]["results"]] == requests
