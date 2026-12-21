"""RoutineControl plugin for explicit async request campaigns."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from uds_security_platform.attacks.routine_control import RoutineControlTestEngine
from uds_security_platform.core.models import PluginResult
from uds_security_platform.plugins.base import PluginContext, PluginMetadata
from uds_security_platform.plugins.interfaces import AttackPlugin


@dataclass(slots=True)
class RoutineControlTestConfig:
    """Configuration for an explicit RoutineControl campaign."""

    use_common_routine_ids: bool = True
    common_routine_ids: list[int] = field(default_factory=lambda: [0x0001, 0x0002, 0x1000, 0xFF00])
    custom_ranges: list[tuple[int, int]] = field(default_factory=list)
    explicit_routine_ids: list[int] = field(default_factory=list)
    sub_functions: list[int] = field(default_factory=lambda: [0x01, 0x02, 0x03])
    routine_option_records: dict[int, bytes] = field(default_factory=dict)
    requests_per_second: float = 0.0
    output_dir: str = "reports"
    report_basename: str = "routine_control_test_report"


class RoutineControlAttackPlugin(AttackPlugin):
    """Run configured RoutineControl requests via canonical async campaigns."""

    metadata = PluginMetadata(
        plugin_id="routine_control.attack",
        version="1.0.0",
        capabilities=[
            "enumerate-routine-ids",
            "configured-routine-request-plan",
            "routine-response-capture",
            "bounded-async-campaign",
            "canonical-campaign-reports",
        ],
    )

    def __init__(self, config: RoutineControlTestConfig | None = None) -> None:
        self.config = config or RoutineControlTestConfig()

    def validate(self, context: PluginContext) -> None:
        sender = context.values.get("request_sender")
        if sender is None:
            raise ValueError("PluginContext.values must include 'request_sender'")
        if not callable(sender):
            raise TypeError("PluginContext.values['request_sender'] must be callable")

    def setup(self, context: PluginContext) -> None:
        self._resolve_output_dir(context).mkdir(parents=True, exist_ok=True)

    async def execute_async(self, context: PluginContext) -> PluginResult:
        from .async_execution import checked_values, execute_request_plan

        ids = RoutineControlTestEngine.enumerate_routine_ids(
            common_ids=self.config.common_routine_ids if self.config.use_common_routine_ids else [],
            custom_ranges=self.config.custom_ranges,
            explicit_ids=self.config.explicit_routine_ids,
        )
        ids = checked_values(ids, 0xFFFF, "routine IDs")
        sub_functions = self.config.sub_functions
        if not sub_functions or any(type(sub) is not int or sub not in {1, 2, 3} for sub in sub_functions):
            raise ValueError("routine subfunctions must be 1, 2 or 3")
        if len(ids) * len(sub_functions) > 10000:
            raise ValueError("RoutineControl plan exceeds 10000 cases; narrow configured ranges")

        payloads = [
            bytes([0x31, sub]) + routine_id.to_bytes(2, "big")
            + self.config.routine_option_records.get(routine_id, b"")
            for routine_id in ids
            for sub in sub_functions
        ]
        return await execute_request_plan(
            self.metadata,
            context,
            payloads,
            output_dir=self.config.output_dir,
            report_basename=self.config.report_basename,
            requests_per_second=self.config.requests_per_second,
        )

    def teardown(self, context: PluginContext) -> None:
        """No-op teardown."""

    def _resolve_output_dir(self, context: PluginContext) -> Path:
        override = context.values.get("output_dir")
        return Path(str(override or self.config.output_dir))
