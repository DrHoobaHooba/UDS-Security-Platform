"""Unit tests for SecurityAccess framework architecture and implementation."""

from __future__ import annotations

import asyncio
import json

from uds_security_platform.attacks.security_access import (
    KeyCalculationPluginInterface,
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
        plugin_registry=SecurityAccessAttackPlugin()._build_registry(PluginContext(values={"request_sender": _seed_key_sender})),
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
    """Engine should collect seeds, replay requests, and run plugin-based unlock attempts."""
    capture = SeedCaptureModule(storage_path=tmp_path / "capture.json")
    plugin = ReverseXorPlugin()
    framework_plugin = SecurityAccessAttackPlugin()
    registry = framework_plugin._build_registry(
        PluginContext(values={"request_sender": _seed_key_sender, "key_plugins": [plugin]})
    )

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


def test_security_access_plugin_generates_reports_and_supports_oem_plugins(tmp_path) -> None:
    """Top-level plugin should produce JSON/HTML reports using custom key plugins."""
    config = SecurityAccessFrameworkConfig(
        levels=[1],
        seed_samples_per_level=3,
        replay_per_level=2,
        unlock_attempts=2,
        key_plugin_id="oem.reverse_xor",
        output_dir=str(tmp_path),
        report_basename="sec_access",
        seed_store_filename="seed_store.json",
    )
    plugin = SecurityAccessAttackPlugin(config=config)

    result = plugin.execute(
        PluginContext(
            values={
                "request_sender": _seed_key_sender,
                "key_plugins": [ReverseXorPlugin()],
                "output_dir": str(tmp_path),
            }
        )
    )

    assert result.success
    artifacts = result.data["artifacts"]
    json_path = tmp_path / "sec_access.json"
    html_path = tmp_path / "sec_access.html"
    seed_store = tmp_path / "seed_store.json"

    assert artifacts["json"] == str(json_path)
    assert artifacts["html"] == str(html_path)
    assert artifacts["seed_capture"] == str(seed_store)
    assert json_path.exists()
    assert html_path.exists()
    assert seed_store.exists()

    report = json.loads(json_path.read_text(encoding="utf-8"))
    level_report = report["campaign"]["levels"]["0x01"]
    assert level_report["seed_collection"]["captured"] == 3
    assert level_report["replay"]["replay_count"] == 2
    assert any(item["status"] == "unlocked" for item in level_report["unlock_attempts"])


def test_security_access_plugin_resume_seed_capture(tmp_path) -> None:
    """Seed capture module should resume from existing persisted records."""
    seed_store = tmp_path / "resume_seed_store.json"
    initial_payload = {
        "updated_at": "2026-07-22T00:00:00+00:00",
        "records": [
            {
                "level": 1,
                "request_hex": "2701",
                "response_hex": "670112345678",
                "seed_hex": "12345678",
                "status": "seed_captured",
                "negative_response_code": None,
                "timing_ms": 0.1,
                "captured_at": "2026-07-22T00:00:00+00:00",
            }
        ],
    }
    seed_store.write_text(json.dumps(initial_payload), encoding="utf-8")

    config = SecurityAccessFrameworkConfig(
        levels=[1],
        seed_samples_per_level=1,
        replay_per_level=0,
        unlock_attempts=0,
        key_plugin_id="xor.default",
        output_dir=str(tmp_path),
        report_basename="resume",
        seed_store_filename="resume_seed_store.json",
        resume_seed_capture=True,
    )
    plugin = SecurityAccessAttackPlugin(config=config)

    result = plugin.execute(
        PluginContext(values={"request_sender": _seed_key_sender, "output_dir": str(tmp_path)})
    )

    assert result.success
    persisted = json.loads(seed_store.read_text(encoding="utf-8"))
    assert len(persisted["records"]) >= 2