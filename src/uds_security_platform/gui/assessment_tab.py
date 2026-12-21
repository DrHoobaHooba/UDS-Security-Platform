"""Desktop view for the shared bounded read-only assessment runtime."""

from __future__ import annotations

import json
import queue
import tkinter as tk
from threading import Thread
from tkinter import BooleanVar, StringVar, Text, ttk

from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import PlatformError
from uds_security_platform.integration.assessment import AssessmentRunner


class AssessmentTab(ttk.Frame):
    """Run the same explicit-mode assessment used by the CLI without blocking Tk."""

    def __init__(self, parent: tk.Misc, config: AppConfig) -> None:
        super().__init__(parent)
        self._config = config
        self._runner: AssessmentRunner | None = None
        self._worker: Thread | None = None
        self._completed: queue.SimpleQueue[tuple[dict[str, object] | None, str | None]] = (
            queue.SimpleQueue()
        )
        self._mode = StringVar(value="simulation")
        self._authorize = BooleanVar(value=False)

        ttk.Label(self, text="Read-only UDS assessment", style="App.Heading.TLabel").pack(
            anchor="w", padx=16, pady=(16, 8)
        )
        ttk.Label(
            self,
            text=(
                "Uses the configured DID allowlist and assessment limits. Hardware mode "
                "requires the explicit authorization checkbox and configured CAN IDs."
            ),
            wraplength=900,
            justify="left",
            style="App.Body.TLabel",
        ).pack(anchor="w", padx=16, pady=(0, 12))

        controls = ttk.Frame(self)
        controls.pack(fill="x", padx=16, pady=4)
        ttk.Label(controls, text="Mode").pack(side="left")
        self._mode_select = ttk.Combobox(
            controls, textvariable=self._mode, values=("simulation", "hardware"),
            state="readonly", width=14,
        )
        self._mode_select.pack(side="left", padx=(8, 16))
        ttk.Checkbutton(
            controls,
            text="I authorize bounded read-only active testing on an isolated bench",
            variable=self._authorize,
        ).pack(side="left")
        self._run_button = ttk.Button(
            controls, text="Run assessment", command=self._start,
        )
        self._run_button.pack(side="right", padx=(8, 0))
        self._cancel_button = ttk.Button(
            controls, text="Cancel", command=self.cancel, state="disabled",
        )
        self._cancel_button.pack(side="right")

        self._status = ttk.Label(self, text="Ready", style="App.Body.TLabel")
        self._status.pack(anchor="w", padx=16, pady=8)
        self._output = Text(self, height=20, wrap="word", state="disabled")
        self._output.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        self.after(100, self._poll)

    def _start(self) -> None:
        if self.is_running():
            return
        mode = self._mode.get()
        authorized = self._authorize.get()
        if mode == "hardware" and not authorized:
            self._status.configure(
                text="Hardware mode requires explicit isolated-bench authorization."
            )
            return
        try:
            runner = AssessmentRunner(self._config)
        except (PlatformError, OSError, ValueError, RuntimeError) as exc:
            self._status.configure(text=f"Assessment configuration failed: {exc}")
            self._replace_output(f"{type(exc).__name__}: {exc}")
            return
        self._runner = runner
        self._run_button.configure(state="disabled")
        self._cancel_button.configure(state="normal")
        self._status.configure(text=f"Running {mode} assessment...")
        self._worker = Thread(
            target=self._execute, args=(runner, mode, authorized),
            name="uds-gui-assessment", daemon=False,
        )
        self._worker.start()

    def _execute(
        self, runner: AssessmentRunner, mode: str, authorized: bool,
    ) -> None:
        try:
            result = runner.run(mode, active_authorized=authorized)
            self._completed.put((result, None))
        except (PlatformError, OSError, ValueError, RuntimeError) as exc:
            self._completed.put((None, f"{type(exc).__name__}: {exc}"))

    def _poll(self) -> None:
        if not self.winfo_exists():
            return
        try:
            while True:
                result, error = self._completed.get_nowait()
                self._worker = None
                self._runner = None
                self._run_button.configure(state="normal")
                self._cancel_button.configure(state="disabled")
                if error is not None:
                    self._status.configure(text=f"Assessment failed: {error}")
                    self._replace_output(error)
                elif result is not None:
                    artifacts = result.get("artifacts")
                    report_path = (
                        artifacts.get("json", "no report path")
                        if isinstance(artifacts, dict)
                        else "no report path"
                    )
                    self._status.configure(
                        text=f"Assessment {result.get('status')}: "
                        f"{report_path}"
                    )
                    self._replace_output(json.dumps(result, indent=2))
        except queue.Empty:
            pass
        self.after(100, self._poll)

    def _replace_output(self, value: str) -> None:
        self._output.configure(state="normal")
        self._output.delete("1.0", "end")
        self._output.insert("1.0", value)
        self._output.configure(state="disabled")

    def cancel(self) -> None:
        if self._runner is not None:
            self._runner.cancel()
            self._status.configure(text="Cancellation requested; draining active I/O...")

    def is_running(self) -> bool:
        return self._worker is not None and self._worker.is_alive()
