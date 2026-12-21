"""Attack plugin for ECU fingerprinting with reporting-engine integration."""

from __future__ import annotations

from dataclasses import dataclass, field

from uds_security_platform.core.models import PluginResult
from uds_security_platform.plugins.base import PluginContext, PluginMetadata
from uds_security_platform.plugins.interfaces import AttackPlugin


@dataclass(slots=True)
class ECUFingerprintingConfig:
    """Configuration for ECU fingerprint collection and report generation."""

    session_types: list[int] = field(default_factory=lambda: [0x01, 0x03, 0x04, 0x10])
    service_ids: list[int] = field(default_factory=lambda: [0x10, 0x11, 0x22, 0x27, 0x28, 0x31, 0x34, 0x36, 0x37, 0x3E])
    software_dids: dict[int, str] = field(
        default_factory=lambda: {
            0xF189: "ecu_software_version",
            0xF195: "supplier_software_version",
            0xF1A0: "odx_reference",
        }
    )
    hardware_dids: dict[int, str] = field(
        default_factory=lambda: {
            0xF18A: "ecu_hardware_number",
            0xF191: "ecu_serial_number",
            0xF187: "spare_part_number",
        }
    )
    output_dir: str = "reports"
    report_basename: str = "ecu_fingerprint_report"


class ECUFingerprintingAttackPlugin(AttackPlugin):
    """Collect configured fingerprint probes as a canonical async campaign."""

    metadata = PluginMetadata(
        plugin_id="ecu_fingerprinting.attack",
        version="1.0.0",
        capabilities=[
            "collect-supported-sessions",
            "collect-supported-services",
            "collect-response-timing",
            "collect-software-identifiers",
            "collect-hardware-identifiers",
            "json-report",
            "html-report",
            "async-campaign-execution",
        ],
    )

    def __init__(self, config: ECUFingerprintingConfig | None = None) -> None:
        self.config = config or ECUFingerprintingConfig()

    def validate(self, context: PluginContext) -> None:
        sender = context.values.get("request_sender")
        if sender is None:
            raise ValueError("PluginContext.values must include 'request_sender'")
        if not callable(sender):
            raise TypeError("PluginContext.values['request_sender'] must be callable")

    def setup(self, context: PluginContext) -> None:
        """No-op setup; the shared async campaign runtime owns persistence."""

    async def execute_async(self, context: PluginContext) -> PluginResult:
        from .async_execution import checked_values, execute_request_plan

        sessions = checked_values(self.config.session_types, 127, "session_types")
        services = checked_values(self.config.service_ids, 255, "service_ids")
        dids = checked_values(
            list(dict.fromkeys([*self.config.software_dids, *self.config.hardware_dids])),
            0xFFFF, "identifier DIDs",
        )
        payloads = (
            [bytes([0x10, session]) for session in sessions]
            + [bytes([sid]) for sid in services]
            + [b"\x22" + did.to_bytes(2, "big") for did in dids]
        )
        return await execute_request_plan(
            self.metadata, context, payloads, output_dir=self.config.output_dir,
            report_basename=self.config.report_basename,
        )

    def teardown(self, context: PluginContext) -> None:
        """No-op teardown."""
