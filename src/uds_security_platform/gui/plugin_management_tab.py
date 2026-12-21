"""Offline activation editor for built-in simulation plugins."""

from __future__ import annotations

import copy
import tkinter as tk
from pathlib import Path
from tkinter import Text, filedialog, ttk

import yaml

from uds_security_platform.config.loader import ConfigLoader
from uds_security_platform.config.models import AppConfig
from uds_security_platform.gui.plugin_runner import (
    PluginInventoryItem,
    SimulationPluginRunner,
)
from uds_security_platform.plugins.registry import PluginRegistry


def build_plugin_activation_profile(
    config: AppConfig,
    available_plugin_ids: set[str],
    enabled_plugin_ids: set[str],
) -> AppConfig:
    """Return a new config containing only a valid nonempty built-in selection."""
    if not available_plugin_ids:
        raise ValueError("no built-in plugins are available")
    if not enabled_plugin_ids:
        raise ValueError("at least one built-in plugin must remain enabled")
    unknown = enabled_plugin_ids - available_plugin_ids
    if unknown:
        raise ValueError(f"unknown built-in plugin IDs: {sorted(unknown)}")

    updated = copy.deepcopy(config)
    updated.plugins.enabled = (
        [] if enabled_plugin_ids == available_plugin_ids else sorted(enabled_plugin_ids)
    )
    return updated


class PluginManagementTab(ttk.Frame):
    """Inspect configured plugins and edit built-in activation."""

    def __init__(
        self, parent: tk.Misc, config: AppConfig, registry: PluginRegistry | None = None,
    ) -> None:
        super().__init__(parent)
        self._config = config
        inventory_config = copy.deepcopy(config)
        inventory_config.plugins.enabled = []
        inventory_config.plugins.allow_external = False
        runner = SimulationPluginRunner(inventory_config)
        self._items = {item.plugin_id: item for item in runner.list_inventory()}
        self._available_ids = set(self._items)
        configured_runner = SimulationPluginRunner(config, registry)
        external = [
            item for item in configured_runner.list_inventory()
            if configured_runner.is_external(item.plugin_id)
        ]
        self._items.update({item.plugin_id: item for item in external})
        self._external_ids = {item.plugin_id for item in external}
        self._enabled_ids = (
            set(config.plugins.enabled) & self._available_ids
            if config.plugins.enabled else set(self._available_ids)
        )
        self._unknown_configured = set(config.plugins.enabled) - self._available_ids

        ttk.Label(self, text="Plugin management", style="App.Heading.TLabel").pack(
            anchor="w", padx=16, pady=(16, 8),
        )
        ttk.Label(
            self,
            text=(
                "Enable or disable built-in plugins and save a new YAML profile. "
                "Changes do not affect this session; restart with the saved profile. "
                "External plugins are configured through the YAML allowlist and execute "
                "trusted, unsandboxed Python, even when supplied a simulated ECU."
            ),
            wraplength=900,
            justify="left",
        ).pack(anchor="w", padx=16, pady=(0, 12))

        table_frame = ttk.Frame(self)
        table_frame.pack(fill="both", expand=True, padx=16)
        self._table = ttk.Treeview(
            table_frame,
            columns=("version", "type", "activation", "simulation"),
            show="tree headings",
            selectmode="extended",
            height=8,
        )
        self._table.heading("#0", text="Plugin ID")
        for column, heading in (
            ("version", "Version"),
            ("type", "Type"),
            ("activation", "Activation"),
            ("simulation", "Simulation launcher"),
        ):
            self._table.heading(column, text=heading)
        self._table.column("#0", width=290)
        self._table.column("version", width=90)
        self._table.column("type", width=110)
        self._table.column("activation", width=100)
        self._table.column("simulation", width=150)
        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self._table.yview)
        self._table.configure(yscrollcommand=scrollbar.set)
        self._table.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        self._table.bind("<<TreeviewSelect>>", self._show_selection)

        actions = ttk.Frame(self)
        actions.pack(anchor="w", padx=16, pady=(8, 0))
        ttk.Button(actions, text="Enable selected", command=self._enable_selected).pack(side="left")
        ttk.Button(actions, text="Disable selected", command=self._disable_selected).pack(
            side="left", padx=(8, 0),
        )
        ttk.Button(actions, text="Save new YAML profile", command=self._save).pack(
            side="left", padx=(8, 0),
        )

        self._status = ttk.Label(self, text="Activation changes are not saved")
        self._status.pack(anchor="w", padx=16, pady=8)
        self._details = Text(self, height=10, wrap="word", state="disabled")
        self._details.pack(fill="both", expand=True, padx=16, pady=(0, 16))

        for item in self._items.values():
            self._table.insert(
                "", "end", iid=item.plugin_id, text=item.plugin_id,
                values=(
                    item.version,
                    item.plugin_type,
                    "External (trusted)" if item.plugin_id in self._external_ids else (
                        "Enabled" if item.plugin_id in self._enabled_ids else "Disabled"
                    ),
                    "Available" if item.simulation_launchable else "Not available",
                ),
            )
        if self._unknown_configured:
            self._status.configure(
                text=f"Unknown configured plugin IDs will be omitted when saving: "
                f"{', '.join(sorted(self._unknown_configured))}",
            )
        if self._items:
            first = next(iter(self._items))
            self._table.selection_set(first)
            self._table.focus(first)
            self._show_selection()
        else:
            self._set_details("No built-in plugins are registered.")

    def _enable_selected(self) -> None:
        self._set_selected_enabled(True)

    def _disable_selected(self) -> None:
        self._set_selected_enabled(False)

    def _set_selected_enabled(self, enabled: bool) -> None:
        selected = self._table.selection()
        if not selected:
            self._status.configure(text="Select one or more built-in plugins.")
            return
        if any(plugin_id in self._external_ids for plugin_id in selected):
            self._status.configure(text="External plugin activation is controlled by the YAML allowlist.")
            return
        if not enabled and set(selected) >= self._enabled_ids:
            self._status.configure(text="At least one built-in plugin must remain enabled.")
            return
        if enabled:
            self._enabled_ids.update(selected)
        else:
            self._enabled_ids.difference_update(selected)
        for plugin_id in selected:
            self._refresh_row(plugin_id)
        self._status.configure(text="Activation changes are not saved")
        self._show_selection()

    def _refresh_row(self, plugin_id: str) -> None:
        item = self._items[plugin_id]
        self._table.item(
            plugin_id,
            values=(
                item.version,
                item.plugin_type,
                "Enabled" if plugin_id in self._enabled_ids else "Disabled",
                "Available" if item.simulation_launchable else "Not available",
            ),
        )

    def _save(self) -> None:
        try:
            profile = build_plugin_activation_profile(
                self._config,
                self._available_ids,
                self._enabled_ids,
            )
        except ValueError as exc:
            self._status.configure(text=f"Unable to build activation profile: {exc}")
            return
        selected = filedialog.asksaveasfilename(
            parent=self,
            title="Save new plugin activation profile",
            defaultextension=".yaml",
            filetypes=[("YAML files", "*.yaml"), ("All files", "*")],
            confirmoverwrite=False,
        )
        if not selected:
            return
        try:
            ConfigLoader().dump_app_config(profile, Path(selected), overwrite=False)
        except (OSError, yaml.YAMLError) as exc:
            self._status.configure(text=f"Unable to save profile: {exc}")
            return
        message = f"Saved {selected}; restart with this profile to use it."
        if self._unknown_configured:
            message += f" Unknown IDs omitted: {', '.join(sorted(self._unknown_configured))}."
        self._status.configure(text=message)

    def _show_selection(self, _event: tk.Event[tk.Misc] | None = None) -> None:
        selected = self._table.selection()
        if selected:
            self._set_details(self._format_details(self._items[selected[0]]))

    def _format_details(self, item: PluginInventoryItem) -> str:
        dependencies = ", ".join(
            f"{name} {constraint}".rstrip() for name, constraint in item.dependencies
        ) or "None"
        errors = "; ".join(item.dependency_errors) or "None"
        return "\n".join((
            f"Plugin ID: {item.plugin_id}",
            f"Activation: {'External (trusted)' if item.plugin_id in self._external_ids else ('Enabled' if item.plugin_id in self._enabled_ids else 'Disabled')}",
            f"Version: {item.version}",
            f"Type: {item.plugin_type}",
            f"API version: {item.api_version}",
            f"Minimum platform version: {item.min_platform_version or 'Not specified'}",
            f"Capabilities: {', '.join(item.capabilities) or 'None'}",
            f"Dependencies: {dependencies}",
            f"Dependency errors: {errors}",
        ))

    def _set_details(self, text: str) -> None:
        self._details.configure(state="normal")
        self._details.delete("1.0", "end")
        self._details.insert("1.0", text)
        self._details.configure(state="disabled")
