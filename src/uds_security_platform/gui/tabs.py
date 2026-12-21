"""Modular and extensible tab definitions for the GUI shell."""

from __future__ import annotations

import tkinter as tk
from collections.abc import Callable
from dataclasses import dataclass
from tkinter import ttk

from uds_security_platform.config.models import AppConfig
from uds_security_platform.plugins.registry import PluginRegistry

from .assessment_tab import AssessmentTab
from .can_monitor_tab import CanMonitorTab
from .plugin_launcher_tab import PluginLauncherTab
from .plugin_management_tab import PluginManagementTab
from .reporting_dashboard_tab import ReportingDashboardTab
from .request_console_tab import RequestConsoleTab
from .results_tab import ResultsTab
from .simulation_profile_tab import SimulationProfileTab
from .transport_configuration_tab import TransportConfigurationTab

TabFactory = Callable[[tk.Misc], ttk.Frame]


@dataclass(slots=True)
class TabDefinition:
    """Defines one GUI tab and the widget factory used to build it."""

    tab_id: str
    title: str
    order: int
    factory: TabFactory


class TabRegistry:
    """Registry used to manage and extend GUI tabs at runtime."""

    def __init__(self) -> None:
        self._tabs: dict[str, TabDefinition] = {}

    def register(self, definition: TabDefinition) -> None:
        """Register or replace a tab definition."""
        self._tabs[definition.tab_id] = definition

    def list_ordered(self) -> list[TabDefinition]:
        """Return all tab definitions sorted by display order."""
        return sorted(self._tabs.values(), key=lambda item: (item.order, item.title))


def create_default_tab_registry(
    config: AppConfig | None = None, plugin_registry: PluginRegistry | None = None,
) -> TabRegistry:
    """Create default navigation tabs for all major platform areas."""
    registry = TabRegistry()
    runtime_config = config or AppConfig()

    registry.register(
        TabDefinition(
            tab_id="plugin_management",
            title="Plugin Management",
            order=10,
            factory=lambda parent: (
                PluginManagementTab(parent, runtime_config, plugin_registry)
                if plugin_registry is not None
                else PluginManagementTab(parent, runtime_config)
            ),
        )
    )
    registry.register(
        TabDefinition(
            tab_id="transport_configuration",
            title="Transport Configuration",
            order=20,
            factory=lambda parent: TransportConfigurationTab(parent, runtime_config),
        )
    )
    registry.register(
        TabDefinition(
            tab_id="simulation_profile",
            title="Simulation Profile",
            order=25,
            factory=lambda parent: SimulationProfileTab(parent, runtime_config),
        )
    )
    registry.register(
        TabDefinition(
            tab_id="live_can_monitor",
            title="Live CAN Monitor",
            order=30,
            factory=lambda parent: CanMonitorTab(parent, runtime_config),
        )
    )
    registry.register(
        TabDefinition(
            tab_id="uds_request_console",
            title="UDS Request Console",
            order=40,
            factory=lambda parent: RequestConsoleTab(parent, runtime_config),
        )
    )
    registry.register(
        TabDefinition(
            tab_id="read_only_assessment",
            title="Read-only Assessment",
            order=45,
            factory=lambda parent: AssessmentTab(parent, runtime_config),
        )
    )
    registry.register(
        TabDefinition(
            tab_id="attack_launcher",
            title="Attack Launcher",
            order=50,
            factory=lambda parent: (
                PluginLauncherTab(parent, runtime_config, plugin_registry)
                if plugin_registry is not None
                else PluginLauncherTab(parent, runtime_config)
            ),
        )
    )
    registry.register(
        TabDefinition(
            tab_id="results_viewer",
            title="Results Viewer",
            order=60,
            factory=lambda parent: ResultsTab(parent, runtime_config),
        )
    )
    registry.register(
        TabDefinition(
            tab_id="reporting_dashboard",
            title="Reporting Dashboard",
            order=70,
            factory=lambda parent: ReportingDashboardTab(parent, runtime_config),
        )
    )

    return registry
