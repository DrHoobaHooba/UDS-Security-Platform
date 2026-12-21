"""SecurityAccess plugin using explicit async request plans only."""

from __future__ import annotations

from dataclasses import dataclass, field

from uds_security_platform.core.models import PluginResult
from uds_security_platform.plugins.base import PluginContext, PluginMetadata
from uds_security_platform.plugins.interfaces import AttackPlugin


@dataclass(slots=True)
class SecurityAccessFrameworkConfig:
    """Configuration for explicit SecurityAccess request campaigns."""

    levels: list[int] = field(default_factory=lambda: [1])
    seed_samples_per_level: int = 8
    requests_per_second: float = 0.0
    output_dir: str = "reports"
    report_basename: str = "security_access_framework_report"


class SecurityAccessAttackPlugin(AttackPlugin):
    """Run explicit SecurityAccess seed-capture or request campaigns."""

    metadata = PluginMetadata(
        plugin_id="security_access.attack",
        version="1.0.0",
        capabilities=[
            "explicit-seed-capture",
            "explicit-request-plan",
            "timing-measurements",
            "async-campaign-execution",
            "json-report",
            "html-report",
        ],
    )

    def __init__(self, config: SecurityAccessFrameworkConfig | None = None) -> None:
        self.config = config or SecurityAccessFrameworkConfig()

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

        scope = context.values.get("security_scope")
        if scope == "seed_capture":
            levels = checked_values(self.config.levels, 0x7F, "security levels")
            if any(level == 0 or level % 2 == 0 for level in levels):
                raise ValueError("seed capture levels must be odd values in [1, 127]")
            count = self.config.seed_samples_per_level
            if type(count) is not int or not 1 <= count <= 1000:
                raise ValueError("seed_samples_per_level must be in [1, 1000]")
            payloads = [bytes([0x27, level]) for level in levels for _ in range(count)]
        elif scope == "explicit_requests":
            supplied = context.values.get("security_requests")
            if not isinstance(supplied, list) or not supplied or any(
                not isinstance(payload, bytes) or len(payload) < 2 or payload[0] != 0x27
                for payload in supplied
            ):
                raise ValueError("security_requests must be an explicit nonempty list of 0x27 byte requests")
            payloads = list(supplied)
        else:
            raise ValueError(
                "Choose security_scope='seed_capture' or 'explicit_requests'; "
                "automatic unlock/replay is not enabled"
            )

        result = await execute_request_plan(
            self.metadata,
            context,
            payloads,
            output_dir=self.config.output_dir,
            report_basename=self.config.report_basename,
            requests_per_second=self.config.requests_per_second,
        )
        result.warnings.append(
            "Only explicit seed-capture and caller-supplied request plans are supported; "
            "the plugin does not calculate keys, unlock security or replay seed requests."
        )
        return result

    def teardown(self, context: PluginContext) -> None:
        """No-op teardown."""
