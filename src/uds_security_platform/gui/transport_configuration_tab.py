"""Offline editor for saving a new CAN transport configuration profile."""

from __future__ import annotations

import copy
import tkinter as tk
from dataclasses import dataclass
from pathlib import Path
from tkinter import BooleanVar, StringVar, filedialog, ttk

import yaml

from uds_security_platform.config.loader import ConfigLoader
from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import PlatformError
from uds_security_platform.transport.can.adapter import PythonCanTransport
from uds_security_platform.transport.models import CanConnectionConfig


@dataclass(frozen=True, slots=True)
class TransportProfileDraft:
    interface: str
    channel: str
    bitrate: str
    request_timeout_ms: str
    p2_timeout_ms: str
    p2_star_timeout_ms: str
    n_bs_timeout_ms: str
    n_cr_timeout_ms: str
    tx_id: str
    rx_id: str
    is_extended_id: bool
    addressing_mode: str
    tx_address: str
    rx_address: str


def build_transport_profile(config: AppConfig, draft: TransportProfileDraft) -> AppConfig:
    """Validate a draft and return an independent configuration without connecting."""
    def positive_integer(value: str, name: str) -> int:
        text = value.strip()
        try:
            number = int(text, 10)
        except ValueError as exc:
            raise ValueError(f"{name} must be a positive decimal integer") from exc
        if not 1 <= number <= 2_147_483_647:
            raise ValueError(f"{name} must be in 1..2147483647")
        return number

    def optional_identifier(value: str, name: str, maximum: int) -> int | None:
        text = value.strip()
        if not text:
            return None
        try:
            number = int(text, 16 if text.lower().startswith("0x") else 10)
        except ValueError as exc:
            raise ValueError(f"{name} must be a decimal or 0x-prefixed integer") from exc
        if not 0 <= number <= maximum:
            raise ValueError(f"{name} must be in 0..{maximum:#x}")
        return number

    interface = draft.interface.strip()
    channel = draft.channel.strip()
    bitrate = positive_integer(draft.bitrate, "Bitrate")
    request_timeout = positive_integer(draft.request_timeout_ms, "Request timeout")
    p2_timeout = positive_integer(draft.p2_timeout_ms, "P2 timeout")
    p2_star_timeout = positive_integer(draft.p2_star_timeout_ms, "P2* timeout")
    n_bs_timeout = (
        positive_integer(draft.n_bs_timeout_ms, "N_Bs timeout")
        if draft.n_bs_timeout_ms.strip() else None
    )
    n_cr_timeout = (
        positive_integer(draft.n_cr_timeout_ms, "N_Cr timeout")
        if draft.n_cr_timeout_ms.strip() else None
    )
    PythonCanTransport(CanConnectionConfig(interface=interface, channel=channel, bitrate=bitrate))
    if not isinstance(draft.is_extended_id, bool):
        raise TypeError("CAN extended-ID setting must be boolean")
    can_id_max = 0x1FFFFFFF if draft.is_extended_id else 0x7FF
    tx_id = optional_identifier(draft.tx_id, "Transmit CAN ID", can_id_max)
    rx_id = optional_identifier(draft.rx_id, "Receive CAN ID", can_id_max)
    if (tx_id is None) != (rx_id is None):
        raise ValueError("Transmit and receive CAN IDs must be configured together")
    if tx_id is not None and tx_id == rx_id:
        raise ValueError("Transmit and receive CAN IDs must differ")

    mode = draft.addressing_mode.strip().lower()
    if mode not in {"normal", "extended", "mixed"}:
        raise ValueError("ISO-TP addressing mode must be normal, extended or mixed")
    tx_address = optional_identifier(draft.tx_address, "Transmit address byte", 0xFF)
    rx_address = optional_identifier(draft.rx_address, "Receive address byte", 0xFF)
    if (tx_address is None) != (rx_address is None):
        raise ValueError("Transmit and receive address bytes must be configured together")
    if mode == "normal" and tx_address is not None:
        raise ValueError("Normal addressing must not include address bytes")
    if mode in {"extended", "mixed"} and tx_address is None:
        raise ValueError(f"{mode.title()} addressing requires paired address bytes")
    if mode == "mixed" and not draft.is_extended_id:
        raise ValueError("Mixed addressing requires 29-bit CAN identifiers")

    updated = copy.deepcopy(config)
    updated.transport.can_interface = interface
    updated.transport.channel = channel
    updated.transport.bitrate = bitrate
    updated.protocol.request_timeout_ms = request_timeout
    updated.protocol.p2_timeout_ms = p2_timeout
    updated.protocol.p2_star_timeout_ms = p2_star_timeout
    updated.protocol.n_bs_timeout_ms = n_bs_timeout
    updated.protocol.n_cr_timeout_ms = n_cr_timeout
    updated.protocol.isotp_timeouts_s()
    updated.assessment.tx_id = tx_id
    updated.assessment.rx_id = rx_id
    updated.assessment.is_extended_id = draft.is_extended_id
    updated.assessment.addressing_mode = mode
    updated.assessment.tx_address = tx_address
    updated.assessment.rx_address = rx_address
    return updated


class TransportConfigurationTab(ttk.Frame):
    """Save validated transport settings as a new YAML profile."""

    def __init__(self, parent: tk.Misc, config: AppConfig) -> None:
        super().__init__(parent)
        self._config = config
        protocol = config.protocol
        values = {
            "interface": config.transport.can_interface,
            "channel": config.transport.channel,
            "bitrate": str(config.transport.bitrate),
            "request_timeout_ms": str(protocol.request_timeout_ms),
            "p2_timeout_ms": str(protocol.p2_timeout_ms),
            "p2_star_timeout_ms": str(protocol.p2_star_timeout_ms),
            "n_bs_timeout_ms": "" if protocol.n_bs_timeout_ms is None else str(protocol.n_bs_timeout_ms),
            "n_cr_timeout_ms": "" if protocol.n_cr_timeout_ms is None else str(protocol.n_cr_timeout_ms),
            "tx_id": "" if config.assessment.tx_id is None else f"0x{config.assessment.tx_id:X}",
            "rx_id": "" if config.assessment.rx_id is None else f"0x{config.assessment.rx_id:X}",
            "is_extended_id": config.assessment.is_extended_id,
            "addressing_mode": config.assessment.addressing_mode or "normal",
            "tx_address": "" if config.assessment.tx_address is None else f"0x{config.assessment.tx_address:02X}",
            "rx_address": "" if config.assessment.rx_address is None else f"0x{config.assessment.rx_address:02X}",
        }
        self._variables = {
            key: BooleanVar(value=value) if key == "is_extended_id" else StringVar(value=value)
            for key, value in values.items()
        }

        ttk.Label(self, text="Transport profile", style="App.Heading.TLabel").pack(
            anchor="w", padx=16, pady=(16, 8),
        )
        ttk.Label(
            self,
            text=(
                "Edit CAN and timing settings and save a new YAML profile. "
                "This does not connect to hardware or change this running GUI. "
                "Target CAN IDs and ISO-TP addressing are saved with the profile. "
                "Restart with the saved profile to use it."
            ),
            wraplength=900,
            justify="left",
        ).pack(anchor="w", padx=16, pady=(0, 12))

        form = ttk.Frame(self)
        form.pack(fill="x", padx=16)
        fields = (
            ("interface", "CAN interface"),
            ("channel", "Channel"),
            ("bitrate", "Bitrate (bit/s)"),
            ("request_timeout_ms", "Request timeout (ms)"),
            ("p2_timeout_ms", "P2 timeout (ms)"),
            ("p2_star_timeout_ms", "P2* timeout (ms)"),
            ("n_bs_timeout_ms", "N_Bs timeout (ms, blank = default)"),
            ("n_cr_timeout_ms", "N_Cr timeout (ms, blank = default)"),
            ("tx_id", "Transmit CAN ID (blank = unset)"),
            ("rx_id", "Receive CAN ID (blank = unset)"),
            ("is_extended_id", "Use 29-bit CAN IDs"),
            ("addressing_mode", "ISO-TP addressing mode"),
            ("tx_address", "Transmit address byte (hex or decimal)"),
            ("rx_address", "Receive address byte (hex or decimal)"),
        )
        for row, (key, label) in enumerate(fields):
            ttk.Label(form, text=label).grid(row=row, column=0, sticky="w", pady=4)
            if key == "interface":
                widget = ttk.Combobox(
                    form, textvariable=self._variables[key],
                    values=sorted(PythonCanTransport.SUPPORTED_INTERFACES), state="readonly",
                )
            elif key == "is_extended_id":
                widget = ttk.Checkbutton(form, variable=self._variables[key])
            elif key == "addressing_mode":
                widget = ttk.Combobox(
                    form, textvariable=self._variables[key],
                    values=("normal", "extended", "mixed"), state="readonly",
                )
            else:
                widget = ttk.Entry(form, textvariable=self._variables[key])
            widget.grid(row=row, column=1, sticky="ew", padx=(16, 0), pady=4)
        form.columnconfigure(1, weight=1)
        ttk.Button(self, text="Save new YAML profile", command=self._save).pack(
            anchor="w", padx=16, pady=(12, 0),
        )
        self._status = ttk.Label(self, text="No profile saved")
        self._status.pack(anchor="w", padx=16, pady=8)

    def _save(self) -> None:
        try:
            draft = TransportProfileDraft(**{
                key: value.get() for key, value in self._variables.items()
            })
            profile = build_transport_profile(self._config, draft)
        except (PlatformError, ValueError, TypeError) as exc:
            self._status.configure(text=f"Invalid transport profile: {exc}")
            return
        selected = filedialog.asksaveasfilename(
            parent=self,
            title="Save new transport profile",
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
        self._status.configure(text=f"Saved {selected}; restart with this profile to use it.")
