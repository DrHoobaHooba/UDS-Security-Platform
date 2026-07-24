"""Modular and extensible tab definitions for the GUI shell."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

import tkinter as tk
from tkinter import ttk


TabFactory = Callable[[ttk.Frame], ttk.Frame]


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


class PlaceholderTab(ttk.Frame):
    """Simple placeholder view used in the initial GUI shell milestone."""

    def __init__(self, parent: ttk.Frame, title: str, description: str) -> None:
        super().__init__(parent)

        title_label = ttk.Label(self, text=title, style="App.Heading.TLabel")
        title_label.pack(anchor=tk.W, padx=16, pady=(16, 8))

        description_label = ttk.Label(
            self,
            text=description,
            wraplength=900,
            justify=tk.LEFT,
            style="App.Body.TLabel",
        )
        description_label.pack(anchor=tk.W, padx=16, pady=(0, 16))


def create_default_tab_registry() -> TabRegistry:
    """Create default navigation tabs for all major platform areas."""
    registry = TabRegistry()

    registry.register(
        TabDefinition(
            tab_id="plugin_management",
            title="Plugin Management",
            order=10,
            factory=lambda parent: PlaceholderTab(
                parent,
                title="Plugin Management",
                description="Manage loaded plugins, versions, dependency state, and activation order.",
            ),
        )
    )
    registry.register(
        TabDefinition(
            tab_id="transport_configuration",
            title="Transport Configuration",
            order=20,
            factory=lambda parent: PlaceholderTab(
                parent,
                title="Transport Configuration",
                description="Configure CAN adapter settings, channel selection, bitrate, and timing profiles.",
            ),
        )
    )
    registry.register(
        TabDefinition(
            tab_id="live_can_monitor",
            title="Live CAN Monitor",
            order=30,
            factory=lambda parent: PlaceholderTab(
                parent,
                title="Live CAN Monitor",
                description="Observe incoming and outgoing CAN traffic with live decode and filtering controls.",
            ),
        )
    )
    registry.register(
        TabDefinition(
            tab_id="uds_request_console",
            title="UDS Request Console",
            order=40,
            factory=lambda parent: PlaceholderTab(
                parent,
                title="UDS Request Console",
                description="Send custom UDS requests, inspect responses, and execute scripted request sequences.",
            ),
        )
    )
    registry.register(
        TabDefinition(
            tab_id="attack_launcher",
            title="Attack Launcher",
            order=50,
            factory=lambda parent: PlaceholderTab(
                parent,
                title="Attack Launcher",
                description="Select and run attack plugins with configurable campaign parameters.",
            ),
        )
    )
    registry.register(
        TabDefinition(
            tab_id="results_viewer",
            title="Results Viewer",
            order=60,
            factory=lambda parent: PlaceholderTab(
                parent,
                title="Results Viewer",
                description="Review findings, request traces, timelines, and decoded artifacts from completed runs.",
            ),
        )
    )
    registry.register(
        TabDefinition(
            tab_id="reporting_dashboard",
            title="Reporting Dashboard",
            order=70,
            factory=lambda parent: PlaceholderTab(
                parent,
                title="Reporting Dashboard",
                description="Generate and manage JSON, HTML, Markdown, CSV, and future PDF report exports.",
            ),
        )
    )

    return registry
