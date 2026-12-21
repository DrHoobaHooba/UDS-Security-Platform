"""Unit tests for the service discovery attack plugin."""

from __future__ import annotations

import json

import pytest

from uds_security_platform.plugins.base import PluginContext
from uds_security_platform.plugins.service_discovery import (
    ServiceDiscoveryAttackPlugin,
    ServiceDiscoveryConfig,
)


def _mock_sender(request: bytes) -> bytes:
    """Return deterministic UDS responses for service/subfunction scanning."""
    service_id = request[0]

    if service_id == 0x10:
        if len(request) == 1:
            return b"\x7F\x10\x13"  # Supported service, invalid format
        if request[1] == 0x03:
            return b"\x50\x03\x03\xE8\x27\x10"
        return b"\x7F\x10\x12"  # Sub-function not supported

    if service_id == 0x22:
        return b"\x7F\x22\x13"  # Supported service, invalid format

    return bytes([0x7F, service_id, 0x11])  # Service not supported


@pytest.mark.asyncio
async def test_service_discovery_uses_canonical_async_campaign(tmp_path) -> None:
    """Service plan should persist bounded canonical campaign evidence."""
    config = ServiceDiscoveryConfig(
        service_ids=[0x10, 0x22, 0x31],
        subfunction_scan_services=[0x10],
        subfunction_range=(0x01, 0x04),
        output_dir=str(tmp_path),
        report_basename="compatibility",
    )
    plugin = ServiceDiscoveryAttackPlugin(config=config)
    assert not hasattr(plugin, "execute")

    requests = []

    async def sender(request: bytes) -> bytes:
        requests.append(request)
        return _mock_sender(request)

    context = PluginContext(values={
        "request_sender": sender,
        "output_dir": str(tmp_path),
        "execution_limits": {
            "max_cases": 16,
            "timeout_per_case_ms": 1000,
            "max_duration_s": 5,
        },
    })
    result = await plugin.execute_async(context)

    assert result.success
    assert result.plugin_id == "service_discovery.attack"

    artifacts = result.data["artifacts"]
    json_path = tmp_path / "compatibility.json"
    html_path = tmp_path / "compatibility.html"

    assert artifacts["json"] == str(json_path)
    assert artifacts["html"] == str(html_path)
    assert json_path.exists()
    assert html_path.exists()

    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["schema_version"] == 2
    results = report["campaign"]["results"]
    assert [bytes.fromhex(item["request_hex"]) for item in results] == [
        b"\x10", b"\x10\x01", b"\x10\x02", b"\x10\x03", b"\x10\x04", b"\x22", b"\x31",
    ]
    assert requests == [bytes.fromhex(item["request_hex"]) for item in results]
    assert [item["status"] for item in results] == [
        "conditional", "unsupported", "unsupported", "supported", "unsupported",
        "conditional", "unsupported",
    ]
    assert [item["nrc"] for item in results] == [0x13, 0x12, 0x12, None, 0x12, 0x13, 0x11]
    assert report["campaign"]["status"] == "completed"
    assert (tmp_path / "campaigns").is_dir()


def test_service_discovery_plugin_requires_request_sender() -> None:
    """Plugin should fail validation when no sender is provided."""
    plugin = ServiceDiscoveryAttackPlugin()
    context = PluginContext(values={})

    with pytest.raises(ValueError, match="request_sender"):
        plugin.validate(context)


@pytest.mark.asyncio
async def test_service_discovery_runs_with_async_request_sender(tmp_path) -> None:
    """Native async execution accepts a loop-owned async sender."""

    async def sender(request: bytes) -> bytes:
        return bytes([request[0] + 0x40, 0x00])

    config = ServiceDiscoveryConfig(
        service_ids=[0x3E],
        include_subfunction_scan=False,
        output_dir=str(tmp_path),
        report_basename="async_scan",
    )
    plugin = ServiceDiscoveryAttackPlugin(config=config)

    result = await plugin.execute_async(PluginContext(values={
        "request_sender": sender,
        "output_dir": str(tmp_path),
        "execution_limits": {"max_cases": 2, "timeout_per_case_ms": 1000, "max_duration_s": 5},
    }))

    assert result.success
    report = result.data["report"]["campaign"]
    assert len(report["results"]) == 1
    assert report["results"][0]["status"] == "supported"