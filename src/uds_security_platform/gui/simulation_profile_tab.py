"""Offline editor for saving synthetic ECU profiles."""

from __future__ import annotations

import json
import tkinter as tk
from copy import deepcopy
from pathlib import Path
from tkinter import BooleanVar, StringVar, Text, filedialog, ttk
from typing import Any

import yaml

from uds_security_platform.config.loader import ConfigLoader
from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import ConfigurationError, PlatformError


def build_simulation_profile(
    config: AppConfig,
    did_values: dict[str, str] | None,
    dtcs: list[dict[str, str | int]],
    scenarios: list[dict[str, Any]] | None = None,
) -> AppConfig:
    """Validate an independent simulation profile without opening a transport."""
    if did_values is not None and config.description.file:
        raise ConfigurationError("custom simulation DIDs cannot be combined with an ODX/PDX description")
    updated = deepcopy(config)
    updated.simulation.did_values = deepcopy(did_values)
    updated.simulation.dtcs = deepcopy(dtcs)
    if scenarios is not None:
        updated.simulation.scenarios = deepcopy(scenarios)
    updated.simulation.decoded_did_values()
    updated.simulation.decoded_dtcs()
    updated.simulation.decoded_scenarios()
    return updated


def _byte_value(value: str, name: str) -> int:
    text = value.strip()
    try:
        number = int(text, 16 if text.lower().startswith("0x") else 10)
    except ValueError as exc:
        raise ValueError(f"{name} must be a decimal or 0x-prefixed byte") from exc
    if not 0 <= number <= 255:
        raise ValueError(f"{name} must be in 0..255")
    return number


class SimulationProfileTab(ttk.Frame):
    """Edit synthetic DID/DTC data and scenario rules in a new configuration."""

    def __init__(self, parent: tk.Misc, config: AppConfig) -> None:
        super().__init__(parent)
        self._config = config
        self._custom_dids = BooleanVar(value=config.simulation.did_values is not None)
        self._did = StringVar()
        self._value = StringVar()
        self._code = StringVar()
        self._dtc_status = StringVar()
        self._severity = StringVar()
        ttk.Label(self, text="Synthetic ECU profile", style="App.Heading.TLabel").pack(
            anchor="w", padx=16, pady=(16, 8),
        )
        ttk.Label(
            self,
            text=(
                "Simulation only. Saving creates a new YAML configuration and does not "
                "change the running session. Values are synthetic and saved in reports; "
                "do not enter confidential ECU data."
            ),
            wraplength=900,
            justify="left",
        ).pack(anchor="w", padx=16, pady=(0, 8))
        ttk.Checkbutton(
            self, text="Use custom DID values (unchecked uses defaults or ODX)",
            variable=self._custom_dids,
        ).pack(anchor="w", padx=16)
        did_form = ttk.Frame(self)
        did_form.pack(fill="x", padx=16, pady=4)
        for label, variable in (("DID (4 hex digits)", self._did), ("Value (hex bytes)", self._value)):
            ttk.Label(did_form, text=label).pack(side="left", padx=(0, 4))
            ttk.Entry(did_form, textvariable=variable, width=20).pack(side="left", padx=(0, 8))
        ttk.Button(did_form, text="Add/update DID", command=self._add_did).pack(side="left")
        did_list = ttk.Frame(self)
        did_list.pack(fill="x", padx=16)
        self._dids = ttk.Treeview(
            did_list, columns=("did", "value"), show="headings", height=5,
        )
        for name, title in (("did", "DID"), ("value", "Synthetic value (hex)")):
            self._dids.heading(name, text=title)
        did_scroll = ttk.Scrollbar(did_list, orient="vertical", command=self._dids.yview)
        self._dids.configure(yscrollcommand=did_scroll.set)
        self._dids.pack(side="left", fill="x", expand=True)
        did_scroll.pack(side="right", fill="y")
        for key, value in (config.simulation.did_values or {}).items():
            self._dids.insert("", "end", values=(key, value))
        ttk.Button(self, text="Remove selected DID", command=lambda: self._remove(self._dids)).pack(
            anchor="w", padx=16, pady=4,
        )
        dtc_form = ttk.Frame(self)
        dtc_form.pack(fill="x", padx=16, pady=4)
        for label, variable in (
            ("DTC (6 hex digits)", self._code), ("Status", self._dtc_status),
            ("Severity", self._severity),
        ):
            ttk.Label(dtc_form, text=label).pack(side="left", padx=(0, 4))
            ttk.Entry(dtc_form, textvariable=variable, width=12).pack(side="left", padx=(0, 8))
        ttk.Button(dtc_form, text="Add/update DTC", command=self._add_dtc).pack(side="left")
        dtc_list = ttk.Frame(self)
        dtc_list.pack(fill="x", padx=16)
        self._dtcs = ttk.Treeview(
            dtc_list, columns=("code", "status", "severity"), show="headings", height=5,
        )
        for name in ("code", "status", "severity"):
            self._dtcs.heading(name, text=name.title())
        dtc_scroll = ttk.Scrollbar(dtc_list, orient="vertical", command=self._dtcs.yview)
        self._dtcs.configure(yscrollcommand=dtc_scroll.set)
        self._dtcs.pack(side="left", fill="x", expand=True)
        dtc_scroll.pack(side="right", fill="y")
        for item in config.simulation.dtcs:
            self._dtcs.insert("", "end", values=(item["code"], item["status"], item["severity"]))
        ttk.Label(self, text="Scenario rules (JSON array; first matching rule wins)").pack(
            anchor="w", padx=16, pady=(8, 0),
        )
        self._scenarios = Text(self, height=4, wrap="word")
        self._scenarios.pack(fill="x", padx=16)
        self._scenarios.insert("1.0", json.dumps(config.simulation.scenarios, indent=2))
        actions = ttk.Frame(self)
        actions.pack(anchor="w", padx=16, pady=8)
        ttk.Button(actions, text="Remove selected DTC", command=lambda: self._remove(self._dtcs)).pack(
            side="left",
        )
        ttk.Button(actions, text="Save new YAML profile", command=self._save).pack(
            side="left", padx=8,
        )
        self._status = ttk.Label(self, text="No profile saved")
        self._status.pack(anchor="w", padx=16)

    def _values(self) -> tuple[dict[str, str] | None, list[dict[str, str | int]]]:
        dids = (
            {str(self._dids.set(item, "did")): str(self._dids.set(item, "value"))
             for item in self._dids.get_children()}
            if self._custom_dids.get() else None
        )
        dtcs: list[dict[str, str | int]] = [
            {
                "code": str(self._dtcs.set(item, "code")),
                "status": _byte_value(self._dtcs.set(item, "status"), "Status"),
                "severity": _byte_value(self._dtcs.set(item, "severity"), "Severity"),
            }
            for item in self._dtcs.get_children()
        ]
        return dids, dtcs

    @staticmethod
    def _remove(tree: ttk.Treeview) -> None:
        for item in tree.selection():
            tree.delete(item)

    def _add_did(self) -> None:
        did, value = self._did.get().strip().upper(), self._value.get().strip().upper()
        try:
            build_simulation_profile(self._config, {did: value}, [])
        except (PlatformError, ValueError, TypeError) as exc:
            self._status.configure(text=f"Invalid DID: {exc}")
            return
        for item in self._dids.get_children():
            if self._dids.set(item, "did").upper() == did:
                self._dids.delete(item)
        self._dids.insert("", "end", values=(did, value))
        self._custom_dids.set(True)
        self._status.configure(text="DID added; save a new profile to persist it.")

    def _add_dtc(self) -> None:
        code = self._code.get().strip().upper()
        try:
            status = _byte_value(self._dtc_status.get(), "Status")
            severity = _byte_value(self._severity.get(), "Severity")
            build_simulation_profile(
                self._config, None, [{"code": code, "status": status, "severity": severity}],
            )
        except (PlatformError, ValueError, TypeError) as exc:
            self._status.configure(text=f"Invalid DTC: {exc}")
            return
        for item in self._dtcs.get_children():
            if self._dtcs.set(item, "code").upper() == code:
                self._dtcs.delete(item)
        self._dtcs.insert("", "end", values=(code, status, severity))
        self._status.configure(text="DTC added; save a new profile to persist it.")

    def _save(self) -> None:
        try:
            dids, dtcs = self._values()
            scenarios = json.loads(self._scenarios.get("1.0", "end"))
            if not isinstance(scenarios, list):
                raise TypeError("scenario rules must be a JSON array")
            profile = build_simulation_profile(self._config, dids, dtcs, scenarios)
        except (PlatformError, ValueError, TypeError) as exc:
            self._status.configure(text=f"Invalid simulation profile: {exc}")
            return
        selected = filedialog.asksaveasfilename(
            parent=self, title="Save new simulation profile", defaultextension=".yaml",
            filetypes=[("YAML files", "*.yaml"), ("All files", "*")], confirmoverwrite=False,
        )
        if not selected:
            return
        try:
            ConfigLoader().dump_app_config(profile, Path(selected), overwrite=False)
        except (OSError, yaml.YAMLError) as exc:
            self._status.configure(text=f"Unable to save profile: {exc}")
            return
        self._status.configure(text=f"Saved {selected}; restart with this profile to use it.")
