"""Read-only viewer for previously generated JSON reports."""

from __future__ import annotations

import json
import tkinter as tk
from pathlib import Path
from tkinter import Text, filedialog, ttk

from uds_security_platform.config.models import AppConfig
from uds_security_platform.reporting.result_reader import load_report_json


class ResultsTab(ttk.Frame):
    """Open and inspect a bounded JSON report selected by the operator."""

    def __init__(self, parent: tk.Misc, config: AppConfig) -> None:
        super().__init__(parent)
        self._initial_dir = config.reporting.output_dir
        ttk.Label(self, text="Results viewer", style="App.Heading.TLabel").pack(
            anchor="w", padx=16, pady=(16, 8)
        )
        ttk.Label(
            self,
            text=(
                "Open a JSON report or campaign snapshot (up to 5 MiB). "
                "Displaying a report does not verify its integrity or authenticity."
            ),
            wraplength=900,
            justify="left",
        ).pack(anchor="w", padx=16, pady=(0, 12))
        ttk.Button(self, text="Open JSON report", command=self._open).pack(
            anchor="w", padx=16
        )
        self._status = ttk.Label(self, text="No report selected")
        self._status.pack(anchor="w", padx=16, pady=8)
        self._output = Text(self, height=20, wrap="none", state="disabled")
        self._output.pack(fill="both", expand=True, padx=16, pady=(0, 16))

    def _open(self) -> None:
        selected = filedialog.askopenfilename(
            parent=self,
            title="Open JSON report",
            initialdir=self._initial_dir,
            filetypes=[("JSON reports", "*.json"), ("All files", "*")],
        )
        if not selected:
            return
        try:
            document = load_report_json(Path(selected))
        except (OSError, ValueError, TypeError) as exc:
            self._status.configure(text=f"Unable to open report: {exc}")
            self._set_output("")
            return
        self._status.configure(text=f"Viewing {selected} (not integrity-verified)")
        self._set_output(json.dumps(document, indent=2, ensure_ascii=False))

    def _set_output(self, value: str) -> None:
        self._output.configure(state="normal")
        self._output.delete("1.0", "end")
        self._output.insert("1.0", value)
        self._output.configure(state="disabled")
