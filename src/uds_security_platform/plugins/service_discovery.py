"""Service discovery attack plugin for UDS capability enumeration."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from uds_security_platform.core.models import PluginResult
from uds_security_platform.plugins.base import PluginContext, PluginMetadata
from uds_security_platform.plugins.interfaces import AttackPlugin
from uds_security_platform.protocol.uds.constants import UDSServiceId


@dataclass(slots=True)
class ServiceDiscoveryConfig:
    """Configuration for service discovery scan behavior."""

    service_ids: list[int] = field(
        default_factory=lambda: sorted(int(service_id) for service_id in UDSServiceId),
    )
    subfunction_scan_services: list[int] = field(
        default_factory=lambda: [0x10, 0x11, 0x27, 0x28, 0x31, 0x3E],
    )
    subfunction_range: tuple[int, int] = (0x00, 0x1F)
    include_subfunction_scan: bool = True
    output_dir: str = "reports"
    report_basename: str = "service_discovery_report"


class ServiceDiscoveryAttackPlugin(AttackPlugin):
    """Attack-compatible plugin that discovers UDS service compatibility."""

    metadata = PluginMetadata(
        plugin_id="service_discovery.attack",
        version="1.0.0",
        capabilities=[
            "scan-uds-services",
            "scan-uds-subfunctions",
            "collect-response-timing",
            "generate-json-report",
            "generate-html-report",
        ],
    )

    def __init__(self, config: ServiceDiscoveryConfig | None = None) -> None:
        """Initialize service discovery plugin."""
        self.config = config or ServiceDiscoveryConfig()

    def validate(self, context: PluginContext) -> None:
        """Validate discovery prerequisites."""
        sender = context.values.get("request_sender")
        if sender is None:
            raise ValueError("PluginContext.values must include 'request_sender'")
        if not callable(sender):
            raise TypeError("PluginContext.values['request_sender'] must be callable")

    def setup(self, context: PluginContext) -> None:
        """Prepare report output directory."""
        output_dir = self._resolve_output_dir(context)
        output_dir.mkdir(parents=True, exist_ok=True)

    async def execute_async(self, context: PluginContext) -> PluginResult:
        from .async_execution import checked_values, execute_request_plan

        services = checked_values(self.config.service_ids, 255, "service_ids")
        start, end = self.config.subfunction_range
        checked_values([start, end], 255, "subfunction_range")
        if start > end:
            raise ValueError("subfunction range must be ordered")
        payloads = []
        for sid in services:
            payloads.append(bytes([sid]))
            if self.config.include_subfunction_scan and sid in self.config.subfunction_scan_services:
                payloads.extend(bytes([sid, sub]) for sub in range(start, end + 1))
            if len(payloads) > 10000:
                raise ValueError("service discovery plan exceeds 10000 cases")
        return await execute_request_plan(
            self.metadata, context, payloads, output_dir=self.config.output_dir,
            report_basename=self.config.report_basename,
        )

    def teardown(self, context: PluginContext) -> None:
        """No-op teardown for stateless plugin."""

    def _resolve_output_dir(self, context: PluginContext) -> Path:
        override = context.values.get("output_dir")
        output_dir = Path(str(override or self.config.output_dir))
        return output_dir