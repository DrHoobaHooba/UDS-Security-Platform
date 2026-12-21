"""Unit tests for the async DID enumeration plugin."""

from __future__ import annotations

import asyncio
import json

import pytest

from uds_security_platform.plugins.base import PluginContext
from uds_security_platform.plugins.did_enumeration import (
    DIDEnumerationAttackPlugin,
    DIDEnumerationConfig,
)


def _did_sender(request: bytes) -> bytes:
    """Deterministic mock sender for DID scan requests."""
    did = int.from_bytes(request[1:3], byteorder="big")

    if did == 0xF190:
        return b"\x62\xF1\x90VIN1234567890"
    if did == 0xF186:
        return b"\x62\xF1\x86\x00\x03"
    if did == 0x0001:
        return b"\x7F\x22\x22"
    return b"\x7F\x22\x31"


@pytest.mark.asyncio
async def test_did_enumeration_uses_canonical_campaign_and_persists_decoding(tmp_path) -> None:
    """Configured DIDs should be read once and saved with canonical evidence."""
    plugin = DIDEnumerationAttackPlugin(DIDEnumerationConfig(
        use_common_dids=False,
        explicit_dids=[0xF190, 0xF186, 0x0001, 0x1234],
        output_dir=str(tmp_path),
        report_basename="did_scan",
    ))
    requests: list[bytes] = []

    async def sender(request: bytes) -> bytes:
        requests.append(request)
        return _did_sender(request)

    result = await plugin.execute_async(PluginContext({
        "request_sender": sender,
        "mode": "simulation",
        "output_dir": str(tmp_path),
        "execution_limits": {
            "max_cases": 4,
            "timeout_per_case_ms": 1000,
            "max_duration_s": 5,
        },
    }))

    assert result.success
    assert not hasattr(plugin, "execute")
    assert requests == [b"\x22\xf1\x90", b"\x22\xf1\x86", b"\x22\x00\x01", b"\x22\x12\x34"]

    json_path = tmp_path / "did_scan.json"
    html_path = tmp_path / "did_scan.html"
    decoded_path = tmp_path / "did_scan_decoded.json"
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["schema_version"] == 2
    assert report["campaign"]["status"] == "completed"
    assert [item["status"] for item in report["campaign"]["results"]] == [
        "supported", "supported", "conditional", "unsupported",
    ]
    assert result.data["decoded"] == {"0xF190": "VIN1234567890", "0xF186": 3}
    assert result.data["artifacts"]["json"] == str(json_path)
    assert result.data["artifacts"]["html"] == str(html_path)
    assert result.data["artifacts"]["decoded"] == str(decoded_path)
    assert not (tmp_path / "did_enumeration_state.json").exists()

    decoded_report = json.loads(decoded_path.read_text(encoding="utf-8"))
    assert decoded_report["campaign_id"] == report["campaign"]["campaign_id"]
    assert decoded_report["decoded"] == result.data["decoded"]


@pytest.mark.asyncio
async def test_did_enumeration_expands_custom_ranges_in_order(tmp_path) -> None:
    """Custom ranges create a sorted, bounded explicit plan."""
    plugin = DIDEnumerationAttackPlugin(DIDEnumerationConfig(
        use_common_dids=False,
        custom_did_ranges=[(0x1000, 0x1002)],
        output_dir=str(tmp_path),
        report_basename="ranges",
    ))
    seen: list[bytes] = []

    async def sender(request: bytes) -> bytes:
        seen.append(request)
        return b"\x7F\x22\x31"

    result = await plugin.execute_async(PluginContext({
        "request_sender": sender,
        "mode": "simulation",
        "output_dir": str(tmp_path),
        "execution_limits": {"max_cases": 3, "timeout_per_case_ms": 1000, "max_duration_s": 5},
    }))

    assert result.success
    assert seen == [b"\x22\x10\x00", b"\x22\x10\x01", b"\x22\x10\x02"]


@pytest.mark.asyncio
async def test_did_enumeration_rate_limits_sequential_requests(tmp_path) -> None:
    """Configured request rate is maintained by the async campaign runtime."""
    plugin = DIDEnumerationAttackPlugin(DIDEnumerationConfig(
        use_common_dids=False,
        explicit_dids=[1, 2, 3],
        requests_per_second=4.0,
        output_dir=str(tmp_path),
        report_basename="rate_limit",
    ))
    sent_at: list[float] = []
    loop = asyncio.get_running_loop()

    async def sender(request: bytes) -> bytes:
        sent_at.append(loop.time())
        return b"\x7F\x22\x31"

    result = await plugin.execute_async(PluginContext({
        "request_sender": sender,
        "mode": "simulation",
        "output_dir": str(tmp_path),
        "execution_limits": {"max_cases": 3, "timeout_per_case_ms": 1000, "max_duration_s": 5},
    }))

    assert result.success
    assert len(sent_at) == 3
    assert sent_at[1] - sent_at[0] >= 0.22
    assert sent_at[2] - sent_at[1] >= 0.22


def test_did_enumeration_requires_request_sender() -> None:
    """Plugin validation fails before execution if no sender is supplied."""
    plugin = DIDEnumerationAttackPlugin()

    with pytest.raises(ValueError, match="request_sender"):
        plugin.validate(PluginContext(values={}))
