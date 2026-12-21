"""Offline report re-export dashboard."""

from __future__ import annotations

import json
import tkinter as tk
from pathlib import Path
from tkinter import BooleanVar, StringVar, filedialog, ttk

from uds_security_platform.config.models import AppConfig
from uds_security_platform.reporting.comparison import compare_assessments
from uds_security_platform.reporting.dashboard import export_report
from uds_security_platform.reporting.pdf import pdf_export_available
from uds_security_platform.reporting.result_reader import (
    verify_assessment_artifact_hashes,
)


class ReportingDashboardTab(ttk.Frame):
    """Re-export an existing JSON report into supported offline formats."""

    def __init__(self, parent: tk.Misc, config: AppConfig) -> None:
        super().__init__(parent)
        self._source = StringVar()
        self._compare_source = StringVar()
        self._output = StringVar(value=config.reporting.output_dir)
        format_names = ["json", "html", "markdown", "csv"]
        if pdf_export_available():
            format_names.append("pdf")
        self._formats = {
            name: BooleanVar(value=name in {"json", "html", "markdown", "csv"})
            for name in format_names
        }

        ttk.Label(self, text="Report export dashboard", style="App.Heading.TLabel").pack(
            anchor="w", padx=16, pady=(16, 8),
        )
        ttk.Label(
            self,
            text=(
                "Re-export a previously generated JSON report. Source files are read-only; "
                "exports go into a new uniquely named folder. This does not start an assessment "
                "or prove report authenticity. Linked assessment artifact hashes can be checked."
            ),
            wraplength=900,
            justify="left",
        ).pack(anchor="w", padx=16, pady=(0, 12))

        form = ttk.Frame(self)
        form.pack(fill="x", padx=16)
        ttk.Label(form, text="Source JSON").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(form, textvariable=self._source).grid(
            row=0, column=1, sticky="ew", padx=8, pady=4,
        )
        ttk.Button(form, text="Browse...", command=self._browse_source).grid(
            row=0, column=2, pady=4,
        )
        ttk.Label(form, text="Export parent folder").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(form, textvariable=self._output).grid(
            row=1, column=1, sticky="ew", padx=8, pady=4,
        )
        ttk.Button(form, text="Browse...", command=self._browse_output).grid(
            row=1, column=2, pady=4,
        )
        ttk.Label(form, text="Compare with JSON").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(form, textvariable=self._compare_source).grid(
            row=2, column=1, sticky="ew", padx=8, pady=4,
        )
        ttk.Button(form, text="Browse...", command=self._browse_compare).grid(
            row=2, column=2, pady=4,
        )
        form.columnconfigure(1, weight=1)

        formats = ttk.LabelFrame(self, text="Formats")
        formats.pack(fill="x", padx=16, pady=12)
        for column, (name, variable) in enumerate(self._formats.items()):
            ttk.Checkbutton(formats, text=name.upper(), variable=variable).grid(
                row=0, column=column, sticky="w", padx=8, pady=6,
            )
        if not pdf_export_available():
            ttk.Label(
                formats,
                text="PDF needs the optional dependency: pip install -e \".[pdf]\"",
            ).grid(row=1, column=0, columnspan=len(format_names), sticky="w", padx=8, pady=(0, 6))
        actions = ttk.Frame(self)
        actions.pack(anchor="w", padx=16)
        ttk.Button(actions, text="Verify linked hashes", command=self._verify).pack(side="left")
        ttk.Button(actions, text="Generate exports", command=self._export).pack(
            side="left", padx=(8, 0),
        )
        ttk.Button(actions, text="Compare assessments", command=self._compare).pack(
            side="left", padx=(8, 0),
        )
        self._status = ttk.Label(self, text="No export generated")
        self._status.pack(anchor="w", padx=16, pady=8)
        self._output_text = tk.Text(self, height=14, wrap="word", state="disabled")
        self._output_text.pack(fill="both", expand=True, padx=16, pady=(0, 16))

    def _browse_source(self) -> None:
        selected = filedialog.askopenfilename(
            parent=self,
            title="Select source JSON report",
            initialdir=self._output.get(),
            filetypes=[("JSON reports", "*.json"), ("All files", "*")],
        )
        if selected:
            self._source.set(selected)

    def _browse_output(self) -> None:
        selected = filedialog.askdirectory(
            parent=self,
            title="Select export parent folder",
            initialdir=self._output.get(),
            mustexist=True,
        )
        if selected:
            self._output.set(selected)

    def _browse_compare(self) -> None:
        selected = filedialog.askopenfilename(
            parent=self,
            title="Select second assessment JSON",
            initialdir=self._output.get(),
            filetypes=[("JSON reports", "*.json"), ("All files", "*")],
        )
        if selected:
            self._compare_source.set(selected)

    def _compare(self) -> None:
        source = self._source.get().strip()
        other = self._compare_source.get().strip()
        if not source or not other:
            self._show_error("Choose two assessment JSON reports.")
            return
        try:
            comparison = compare_assessments(Path(source), Path(other))
        except (OSError, ValueError, TypeError) as exc:
            self._show_error(f"{type(exc).__name__}: {exc}")
            return
        self._status.configure(text=f"Comparison: {len(comparison['changes'])} differences")
        self._set_output(json.dumps(comparison, indent=2))

    def _export(self) -> None:
        source = self._source.get().strip()
        output = self._output.get().strip()
        formats = [name for name, variable in self._formats.items() if variable.get()]
        if not source or not output:
            self._show_error("Choose a source report and export folder.")
            return
        try:
            artifacts = export_report(Path(source), Path(output), formats)
        except (OSError, ValueError, TypeError, RuntimeError) as exc:
            self._show_error(f"{type(exc).__name__}: {exc}")
            return
        rendered = "\n".join(f"{item.format_name}: {item.output_path}" for item in artifacts)
        self._status.configure(text=f"Generated {len(artifacts)} artifacts")
        self._set_output(rendered)

    def _verify(self) -> None:
        source = self._source.get().strip()
        if not source:
            self._show_error("Choose an assessment JSON report.")
            return
        try:
            result = verify_assessment_artifact_hashes(Path(source))
        except (OSError, ValueError, TypeError, RuntimeError) as exc:
            self._show_error(f"{type(exc).__name__}: {exc}")
            return
        self._status.configure(text=f"Hash check: {result['status']}")
        details = [f"{item['artifact']}: {item['status']}" for item in result["checks"]]
        details.append(result["limitation"])
        self._set_output("\n".join(details))

    def _show_error(self, message: str) -> None:
        self._status.configure(text="Export failed")
        self._set_output(message)

    def _set_output(self, value: str) -> None:
        self._output_text.configure(state="normal")
        self._output_text.delete("1.0", "end")
        self._output_text.insert("1.0", value)
        self._output_text.configure(state="disabled")
