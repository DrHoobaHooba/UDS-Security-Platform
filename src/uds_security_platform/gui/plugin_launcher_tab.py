"""Simulation-only plugin launcher GUI."""

from __future__ import annotations

import asyncio
import json
import queue
import tkinter as tk
from dataclasses import asdict
from threading import Lock, Thread
from tkinter import StringVar, Text, messagebox, ttk

from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import PlatformError
from uds_security_platform.core.models import PluginResult
from uds_security_platform.gui.plugin_runner import SimulationPluginRunner
from uds_security_platform.plugins.registry import PluginExecutionResult, PluginRegistry


class PluginLauncherTab(ttk.Frame):
    """Launch a registered plugin with a virtual ECU client."""

    def __init__(
        self, parent: tk.Misc, config: AppConfig, registry: PluginRegistry | None = None,
    ) -> None:
        super().__init__(parent)
        self._executor = SimulationPluginRunner(config, registry)
        self._worker: Thread | None = None
        self._completed: queue.SimpleQueue[
            tuple[PluginExecutionResult | None, str | None]
        ] = (
            queue.SimpleQueue()
        )
        self._task_lock = Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._task: asyncio.Task[object] | None = None
        self._plugin_id = StringVar()
        self._max_cases = StringVar(value="256")

        ttk.Label(self, text="Simulation plugin launcher", style="App.Heading.TLabel").pack(
            anchor="w", padx=16, pady=(16, 8)
        )
        ttk.Label(
            self,
            text=(
                "Supplies a virtual ECU to registered async attack plugins. "
                "External plugins are trusted Python code, not sandboxed, and can access "
                "hardware, files and networks or ignore limits independently of the supplied client."
            ),
            wraplength=900,
            justify="left",
            style="App.Body.TLabel",
        ).pack(anchor="w", padx=16, pady=(0, 12))

        controls = ttk.Frame(self)
        controls.pack(fill="x", padx=16, pady=4)
        plugin_ids = self._executor.list_plugin_ids()
        if plugin_ids:
            self._plugin_id.set(plugin_ids[0])
        ttk.Label(controls, text="Plugin").pack(side="left")
        self._plugin_select = ttk.Combobox(
            controls,
            textvariable=self._plugin_id,
            values=plugin_ids,
            state="readonly",
            width=30,
        )
        self._plugin_select.pack(side="left", padx=(8, 16))
        ttk.Label(controls, text="Maximum cases").pack(side="left")
        self._case_limit = ttk.Spinbox(
            controls, from_=1, to=10000, textvariable=self._max_cases, width=8,
        )
        self._case_limit.pack(side="left", padx=(8, 16))
        self._run_button = ttk.Button(
            controls, text="Run simulation", command=self._start,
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
        if not plugin_ids:
            self._status.configure(text="No async attack plugins are enabled.")
            self._run_button.configure(state="disabled")
        self.after(100, self._poll)

    def _start(self) -> None:
        if self.is_running():
            return
        try:
            max_cases = int(self._max_cases.get())
            if not 1 <= max_cases <= 10000:
                raise ValueError("case limit must be in 1..10000")
        except ValueError as exc:
            self._status.configure(text=f"Invalid case limit: {exc}")
            return
        if self._executor.is_external(self._plugin_id.get()) and not messagebox.askyesno(
            "Run trusted external plugin?",
            "This plugin runs arbitrary Python with your permissions. Simulation does not "
            "sandbox it or enforce case limits, or prevent hardware and network access. "
            "Continue only if you trust it.",
            parent=self,
        ):
            return
        self._run_button.configure(state="disabled")
        self._cancel_button.configure(state="normal")
        self._plugin_select.configure(state="disabled")
        self._case_limit.configure(state="disabled")
        self._status.configure(text=f"Running {self._plugin_id.get()} in simulation...")
        self._worker = Thread(
            target=self._execute,
            args=(self._plugin_id.get(), max_cases),
            name="uds-gui-plugin-runner",
            daemon=False,
        )
        self._worker.start()

    def _execute(self, plugin_id: str, max_cases: int) -> None:
        async def run() -> PluginExecutionResult:
            with self._task_lock:
                self._loop = asyncio.get_running_loop()
                self._task = asyncio.current_task()
            return await self._executor.execute(plugin_id, max_cases=max_cases)

        try:
            result = asyncio.run(run())
            self._completed.put((result, None))
        except asyncio.CancelledError:
            self._completed.put((None, "Cancellation requested; active I/O was drained."))
        except (PlatformError, OSError, ValueError, RuntimeError, TypeError) as exc:
            self._completed.put((None, f"{type(exc).__name__}: {exc}"))
        finally:
            with self._task_lock:
                self._loop = None
                self._task = None

    def _poll(self) -> None:
        if not self.winfo_exists():
            return
        try:
            while True:
                result, error = self._completed.get_nowait()
                self._worker = None
                self._run_button.configure(state="normal")
                self._cancel_button.configure(state="disabled")
                self._plugin_select.configure(state="readonly")
                self._case_limit.configure(state="normal")
                if error is not None:
                    self._status.configure(text=f"Plugin run ended: {error}")
                    self._replace_output(error)
                elif result is None:
                    self._status.configure(text="Plugin run returned no result.")
                else:
                    output = result.output
                    value = {
                        "plugin_id": result.plugin_id,
                        "success": result.success,
                        "error": result.error,
                        "output": asdict(output) if isinstance(output, PluginResult) else output,
                    }
                    self._status.configure(text="Plugin run finished.")
                    self._replace_output(json.dumps(value, indent=2, default=str))
        except queue.Empty:
            pass
        self.after(100, self._poll)

    def _replace_output(self, value: str) -> None:
        self._output.configure(state="normal")
        self._output.delete("1.0", "end")
        self._output.insert("1.0", value)
        self._output.configure(state="disabled")

    def cancel(self) -> None:
        with self._task_lock:
            loop = self._loop
            task = self._task
        if loop is not None and task is not None:
            loop.call_soon_threadsafe(task.cancel)
            self._status.configure(text="Cancellation requested; draining active I/O...")

    def is_running(self) -> bool:
        return self._worker is not None and self._worker.is_alive()
