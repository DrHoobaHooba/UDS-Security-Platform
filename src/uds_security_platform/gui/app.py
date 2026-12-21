"""Application bootstrap for the UDS Security Platform desktop GUI."""

from __future__ import annotations

from uds_security_platform.config.models import AppConfig
from uds_security_platform.gui.plugin_runner import SimulationPluginRunner
from uds_security_platform.plugins.registry import PluginRegistry

from .controller import AppShellController
from .shell import AppShell
from .tabs import create_default_tab_registry


def run_gui(
    config: AppConfig | None = None, plugin_registry: PluginRegistry | None = None,
) -> int:
    """Build and run the GUI application shell."""
    runtime_config = config or AppConfig()
    if plugin_registry is None:
        plugin_registry = SimulationPluginRunner(runtime_config).registry
    registry = create_default_tab_registry(runtime_config, plugin_registry)
    controller = AppShellController(tab_registry=registry)

    app = AppShell(controller=controller, tab_registry=registry)
    app.mainloop()
    return 0
