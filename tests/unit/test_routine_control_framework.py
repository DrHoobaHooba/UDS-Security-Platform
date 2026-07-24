"""Unit tests for RoutineControl testing framework and plugin."""

from __future__ import annotations

import asyncio
import json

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


def test_routine_plugin_generates_structured_findings_and_reports(tmp_path) -> None:
    """Plugin should output structured findings and exportable report artifacts."""
    config = RoutineControlTestConfig(
        use_common_routine_ids=False,
        custom_ranges=[(0x1001, 0x1003)],
        explicit_routine_ids=[0x1004],
        sub_functions=[0x01, 0x02, 0x03],
        output_dir=str(tmp_path),
        report_basename="routine_test",
        findings_filename="routine_findings.json",
        capture_filename="routine_captures.json",
    )
    plugin = RoutineControlAttackPlugin(config=config)

    result = plugin.execute(
        PluginContext(values={"request_sender": _routine_sender, "output_dir": str(tmp_path)})
    )

    assert result.success
    artifacts = result.data["artifacts"]

    json_path = tmp_path / "routine_test.json"
    html_path = tmp_path / "routine_test.html"
    findings_path = tmp_path / "routine_findings.json"
    captures_path = tmp_path / "routine_captures.json"

    assert artifacts["json"] == str(json_path)
    assert artifacts["html"] == str(html_path)
    assert artifacts["findings"] == str(findings_path)
    assert artifacts["captures"] == str(captures_path)

    assert json_path.exists()
    assert html_path.exists()
    assert findings_path.exists()
    assert captures_path.exists()

    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["summary"]["total_routines"] == 4
    assert report["summary"]["total_exchanges"] == 12
    assert report["summary"]["category_counts"]["supported"] == 2
    assert report["summary"]["category_counts"]["conditional"] == 1
    assert report["summary"]["category_counts"]["unsupported"] == 1

    finding_1001 = next(item for item in report["findings"] if item["routine_hex"] == "0x1001")
    assert "executable" in finding_1001["categories"]
    assert "0x01" in finding_1001["supported_subfunctions"]
