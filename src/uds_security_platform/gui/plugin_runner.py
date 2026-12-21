"""Simulation-only execution service for the desktop plugin launcher."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from pathlib import Path

from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import PluginError
from uds_security_platform.integration.plugin_registration import (
    BUILTIN_PLUGIN_FACTORIES,
    register_builtin_plugins,
    register_external_plugins,
)
from uds_security_platform.plugins.base import BasePlugin, PluginContext
from uds_security_platform.plugins.interfaces import AttackPlugin
from uds_security_platform.plugins.registry import (
    PluginExecutionResult,
    PluginRegistry,
)

from .simulation_runtime import create_simulated_client


@dataclass(frozen=True, slots=True)
class PluginInventoryItem:
    """Snapshot of one configured plugin in the GUI registry."""

    plugin_id: str
    version: str
    plugin_type: str
    api_version: str
    min_platform_version: str | None
    capabilities: tuple[str, ...]
    dependencies: tuple[tuple[str, str], ...]
    dependency_errors: tuple[str, ...]
    simulation_launchable: bool


class SimulationPluginRunner:
    """Run registered async attack plugins only against the virtual ECU."""

    def __init__(self, config: AppConfig, registry: PluginRegistry | None = None) -> None:
        self.config = config
        if registry is None:
            registry = PluginRegistry()
            enabled = list(config.plugins.enabled) or None
            register_builtin_plugins(registry, enabled_plugin_ids=enabled)
            register_external_plugins(
                registry, enabled=config.plugins.allow_external,
                names=config.plugins.external_entry_points,
            )
        self.registry = registry

    def is_external(self, plugin_id: str) -> bool:
        return self.registry.get(plugin_id) is not None and plugin_id not in BUILTIN_PLUGIN_FACTORIES

    def list_plugin_ids(self) -> list[str]:
        """Return registered attack plugins with native async support."""
        plugin_ids = []
        for plugin_id in self.registry.list_ids():
            plugin = self.registry.get(plugin_id)
            if (
                isinstance(plugin, AttackPlugin)
                and type(plugin).execute_async is not AttackPlugin.execute_async
            ):
                plugin_ids.append(plugin_id)
        return plugin_ids

    def list_inventory(self) -> list[PluginInventoryItem]:
        """Describe registered plugins without invoking plugin lifecycle methods."""
        launchable = set(self.list_plugin_ids())
        dependency_errors = self.registry.validate_all_dependencies()
        plugins = sorted(
            self.registry.list_by_type(BasePlugin), key=lambda plugin: plugin.metadata.plugin_id,
        )
        return [
            PluginInventoryItem(
                plugin_id=metadata.plugin_id,
                version=metadata.version,
                plugin_type=metadata.plugin_type,
                api_version=metadata.api_version,
                min_platform_version=metadata.min_platform_version,
                capabilities=tuple(metadata.capabilities),
                dependencies=tuple(sorted(metadata.plugin_dependencies.items())),
                dependency_errors=tuple(dependency_errors.get(metadata.plugin_id, ())),
                simulation_launchable=metadata.plugin_id in launchable,
            )
            for plugin in plugins
            for metadata in (plugin.metadata,)
        ]

    async def execute(
        self, plugin_id: str, *, max_cases: int = 256,
    ) -> PluginExecutionResult:
        """Run one plugin in simulation with bounded limits and isolated output."""
        if plugin_id not in self.list_plugin_ids():
            raise PluginError(f"Unknown or unsupported async attack plugin: {plugin_id}")
        if type(max_cases) is not int or not 1 <= max_cases <= 10000:
            raise ValueError("max_cases must be an integer in 1..10000")

        output_dir = Path(self.config.reporting.output_dir) / "gui-plugin-runs" / str(uuid.uuid4())
        output_dir.mkdir(parents=True, exist_ok=False)
        client = create_simulated_client(self.config)
        try:
            await client.connect()
            return await self.registry.execute_attack_async(
                plugin_id,
                PluginContext({
                    "ecu_client": client,
                    "mode": "simulation",
                    "output_dir": str(output_dir),
                    "execution_limits": {
                        "max_cases": max_cases,
                        "timeout_per_case_ms": self.config.protocol.request_timeout_ms,
                        "max_duration_s": self.config.assessment.max_duration_s,
                        "inter_request_delay_ms": 0,
                    },
                }),
            )
        finally:
            await client.disconnect()
