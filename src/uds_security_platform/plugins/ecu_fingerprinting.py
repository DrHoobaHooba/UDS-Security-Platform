"""Attack plugin for ECU fingerprinting with reporting-engine integration."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from uds_security_platform.attacks.ecu_fingerprinting import ECUFingerprintEngine, profile_to_dict
from uds_security_platform.core.models import PluginResult
from uds_security_platform.plugins.base import PluginContext, PluginMetadata
from uds_security_platform.plugins.interfaces import AttackPlugin
from uds_security_platform.reporting.base import ReporterInterface
from uds_security_platform.reporting.ecu_fingerprint_reporter import ECUFingerprintReporter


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
    """Plugin that generates ECU fingerprint profiles and exportable reports."""

    metadata = PluginMetadata(
        plugin_id="ecu_fingerprinting.attack",
        version="1.0.0",
        capabilities=[
            "collect-supported-sessions",
            "collect-supported-services",
            "collect-response-timing",
            "collect-software-identifiers",
            "collect-hardware-identifiers",
            "collect-bootloader-indicators",
            "generate-fingerprint-profile",
            "json-report",
            "html-report",
            "markdown-report",
            "reporting-engine-integration",
        ],
    )

    def __init__(self, config: ECUFingerprintingConfig | None = None) -> None:
        self.config = config or ECUFingerprintingConfig()

    def validate(self, context: PluginContext) -> None:
        sender = context.values.get("request_sender")
        if sender is None:
            raise ValueError("PluginContext.values must include 'request_sender'")
        if not callable(sender):
            raise ValueError("PluginContext.values['request_sender'] must be callable")

    def setup(self, context: PluginContext) -> None:
        """No-op setup; reporter creates output directory."""

    def teardown(self, context: PluginContext) -> None:
        """No-op teardown."""

    def execute(self, context: PluginContext) -> PluginResult:
        self.validate(context)

        sender = context.values["request_sender"]
        engine = ECUFingerprintEngine(
            request_sender=sender,
            session_types=list(self.config.session_types),
            service_ids=list(self.config.service_ids),
            software_dids=dict(self.config.software_dids),
            hardware_dids=dict(self.config.hardware_dids),
        )

        profile = engine.generate_profile()
        profile_dict = profile_to_dict(profile)

        report_document: dict[str, Any] = {
            "summary": {
                "completed_stages": len(profile.probes),
                "failed_stages": sum(1 for probe in profile.probes if probe.status == "error"),
                "findings": len(profile.supported_services) + len(profile.supported_sessions),
            },
            "fingerprint": profile_dict,
        }

        reporter = self._resolve_reporter(context)
        artifacts = reporter.generate(report_document)

        return PluginResult(
            plugin_id=self.metadata.plugin_id,
            success=True,
            data={
                "fingerprint": profile_dict,
                "report_document": report_document,
                "artifacts": {artifact.format_name: artifact.output_path for artifact in artifacts},
            },
            warnings=self._build_warnings(profile_dict),
        )

    def _resolve_reporter(self, context: PluginContext) -> ReporterInterface:
        reporter = context.values.get("reporter")
        if reporter is None:
            output_dir = context.values.get("output_dir", self.config.output_dir)
            return ECUFingerprintReporter(output_dir=str(output_dir), basename=self.config.report_basename)

        if not isinstance(reporter, ReporterInterface):
            raise ValueError("PluginContext.values['reporter'] must implement ReporterInterface")
        return reporter

    @staticmethod
    def _build_warnings(profile: dict[str, Any]) -> list[str]:
        warnings: list[str] = []
        boot = profile.get("bootloader_indicators", {})
        if boot.get("probable_bootloader_present"):
            warnings.append("Bootloader-like capabilities detected")
        if len(profile.get("supported_services", [])) < 3:
            warnings.append("Low service coverage; fingerprint confidence may be reduced")
        return warnings
