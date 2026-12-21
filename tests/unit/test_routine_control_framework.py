"""Unit tests for RoutineControl testing framework and plugin."""

from __future__ import annotations

import asyncio
import json

import pytest

from uds_security_platform.attacks.routine_control import RoutineControlTestEngine
from uds_security_platform.plugins.base import PluginContext
from uds_security_platform.plugins.routine_control import (
    RoutineControlAttackPlugin,
    RoutineControlTestConfig,
)


def _routine_sender(request: bytes) -> bytes:
    """Deterministic sender for routine testing behavior."""
    if request[0] != 0x31 or len(request) < 4:
        return b"\x7F\x31\x13"

    sub = request[1]
    rid = int.from_bytes(request[2:4], byteorder="big")

    # Fully supported routine.
    if rid == 0x1001:
        return bytes([0x71, sub]) + request[2:4] + b"\xAA\x55"

    # Start only.
    if rid == 0x1002:
        if sub == 0x01:
            return bytes([0x71, sub]) + request[2:4] + b"\x10"
        return b"\x7F\x31\x12"

    # Conditional routine.
    if rid == 0x1003:
        return b"\x7F\x31\x22"

    # Unsupported routine.
    return b"\x7F\x31\x31"


def test_enumerate_routine_ids_with_custom_ranges() -> None:
    """Routine ID enumeration should merge common, custom ranges, and explicit IDs."""
    routine_ids = RoutineControlTestEngine.enumerate_routine_ids(
        common_ids=[0x1001],
        custom_ranges=[(0x1002, 0x1003)],
        explicit_ids=[0x2000, 0x1001],
    )
    assert routine_ids == [0x1001, 0x1002, 0x1003, 0x2000]


def test_routine_engine_execution_capture_and_categorization() -> None:
    """Engine should execute sub-functions, capture responses, and categorize routines."""
    engine = RoutineControlTestEngine(request_sender=_routine_sender)

    findings, records = asyncio.run(
        engine.run_campaign(
            routine_ids=[0x1001, 0x1002, 0x1003, 0x1004],
            sub_functions=[0x01, 0x02, 0x03],
            routine_option_records={},
        )
    )

    assert len(records) == 12
    by_id = {finding.routine_id: finding for finding in findings}

    assert "supported" in by_id[0x1001].categories
    assert "executable" in by_id[0x1001].categories
    assert "stoppable" in by_id[0x1001].categories
    assert "result_readable" in by_id[0x1001].categories

    assert by_id[0x1002].supported_subfunctions == [0x01]
    assert "supported" in by_id[0x1002].categories

    assert "conditional" in by_id[0x1003].categories
    assert "unsupported" in by_id[0x1004].categories


@pytest.mark.asyncio
async def test_routine_plugin_runs_bounded_canonical_async_campaign(tmp_path) -> None:
    """Plugin should capture explicit routine requests in a canonical campaign."""
    config = RoutineControlTestConfig(
        use_common_routine_ids=False,
        custom_ranges=[(0x1001, 0x1003)],
        explicit_routine_ids=[0x1004],
        sub_functions=[0x01, 0x02, 0x03],
        output_dir=str(tmp_path),
        report_basename="routine_test",
    )
    plugin = RoutineControlAttackPlugin(config=config)
    requests: list[bytes] = []

    async def sender(request: bytes) -> bytes:
        requests.append(request)
        return _routine_sender(request)

    result = await plugin.execute_async(PluginContext(values={
        "request_sender": sender,
        "mode": "simulation",
        "output_dir": str(tmp_path),
        "execution_limits": {
            "max_cases": 12,
            "timeout_per_case_ms": 1000,
            "max_duration_s": 5,
        },
    }))

    assert result.success
    assert not hasattr(plugin, "execute")
    assert len(requests) == 12
    json_path = tmp_path / "routine_test.json"
    html_path = tmp_path / "routine_test.html"
    assert json_path.exists()
    assert html_path.exists()
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["schema_version"] == 2
    assert report["campaign"]["status"] == "completed"
    records = report["campaign"]["results"]
    assert [bytes.fromhex(item["request_hex"]) for item in records] == requests
    assert sum(item["status"] == "supported" for item in records) == 4
    assert sum(item["status"] == "conditional" for item in records) == 3
    assert sum(item["status"] == "unsupported" for item in records) == 5
    assert result.data["artifacts"]["json"] == str(json_path)
    assert result.data["artifacts"]["html"] == str(html_path)


@pytest.mark.asyncio
async def test_routine_plugin_rejects_oversized_plan_before_sending(tmp_path) -> None:
    """Routine plans over the shared campaign cap fail before any request."""
    plugin = RoutineControlAttackPlugin(RoutineControlTestConfig(
        use_common_routine_ids=False,
        custom_ranges=[(0x0000, 0x0FFF)],
        sub_functions=[0x01, 0x02, 0x03],
        output_dir=str(tmp_path),
    ))
    requests = []

    async def sender(request: bytes) -> bytes:
        requests.append(request)
        return _routine_sender(request)

    with pytest.raises(ValueError, match="10000 cases"):
        await plugin.execute_async(PluginContext({
            "request_sender": sender,
            "mode": "simulation",
            "output_dir": str(tmp_path),
        }))
    assert requests == []
