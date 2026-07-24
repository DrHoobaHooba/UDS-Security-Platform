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


def test_service_discovery_plugin_generates_json_and_html_reports(tmp_path) -> None:
    """Service scan should produce JSON/HTML artifacts and compatibility summary."""
    config = ServiceDiscoveryConfig(
        service_ids=[0x10, 0x22, 0x31],
        subfunction_scan_services=[0x10],
        subfunction_range=(0x01, 0x04),
        output_dir=str(tmp_path),
        report_basename="compatibility",
    )
    plugin = ServiceDiscoveryAttackPlugin(config=config)

    context = PluginContext(
        values={
            "request_sender": _mock_sender,
            "output_dir": str(tmp_path),
        }
    )

    plugin.validate(context)
    plugin.setup(context)
    result = plugin.execute(context)
    plugin.teardown(context)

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
    assert report["compatibility"]["supported_services"] == 2
    assert report["compatibility"]["total_services_scanned"] == 3
    assert report["compatibility"]["core_services_missing"] == ["0x3E"]
    assert report["scan"]["timing"]["samples"] == 3

    service_10 = next(item for item in report["scan"]["services"] if item["service_id"] == 0x10)
    assert service_10["supported"] is True
    assert len(service_10["subfunctions"]) == 4

    sf_03 = next(item for item in service_10["subfunctions"] if item["subfunction"] == 0x03)
    sf_01 = next(item for item in service_10["subfunctions"] if item["subfunction"] == 0x01)
    assert sf_03["supported"] is True
    assert sf_01["supported"] is False


def test_service_discovery_plugin_requires_request_sender() -> None:
    """Plugin should fail validation when no sender is provided."""
    plugin = ServiceDiscoveryAttackPlugin()
    context = PluginContext(values={})

    with pytest.raises(ValueError, match="request_sender"):
        plugin.validate(context)


def test_service_discovery_supports_async_request_sender(tmp_path) -> None:
    """Async sender should be handled in blocking plugin execution."""

    async def sender(request: bytes) -> bytes:
        return bytes([request[0] + 0x40, 0x00])

    config = ServiceDiscoveryConfig(
        service_ids=[0x3E],
        include_subfunction_scan=False,
        output_dir=str(tmp_path),
        report_basename="async_scan",
    )
    plugin = ServiceDiscoveryAttackPlugin(config=config)

    result = plugin.execute(PluginContext(values={"request_sender": sender, "output_dir": str(tmp_path)}))

    assert result.success
    report = result.data["report"]
    assert report["compatibility"]["supported_services"] == 1
    assert report["scan"]["services"][0]["supported"] is True