"""Simulation-only single-request UDS console."""

from __future__ import annotations

import asyncio
import json
import queue
import tkinter as tk
from threading import Lock, Thread
from tkinter import StringVar, Text, ttk

from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import PlatformError

from .simulation_runtime import run_simulated_sequence


class RequestConsoleTab(ttk.Frame):
    """Send a bounded request sequence to the virtual ECU without hardware access."""

    def __init__(self, parent: tk.Misc, config: AppConfig) -> None:
        super().__init__(parent)
        self._config = config
        self._worker: Thread | None = None
        self._completed: queue.SimpleQueue[tuple[dict[str, object] | None, str | None]] = (
            queue.SimpleQueue()
        )
        self._task_lock = Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._task: asyncio.Task[dict[str, object]] | None = None
        self._request = StringVar(value="22 F1 90")

        ttk.Label(self, text="UDS request console", style="App.Heading.TLabel").pack(
            anchor="w", padx=16, pady=(16, 8)
        )
        ttk.Label(
            self,
            text=(
                "Simulation only. Enter hex requests separated by semicolons (up to 32). "
                "A sequence shares one simulated connection; each Send starts a new one. "
                "Hardware transport is not available in this console."
            ),
            wraplength=900,
            justify="left",
            style="App.Body.TLabel",
        ).pack(anchor="w", padx=16, pady=(0, 12))

        controls = ttk.Frame(self)
        controls.pack(fill="x", padx=16, pady=4)
        ttk.Label(controls, text="Request bytes / sequence").pack(side="left")
        self._request_entry = ttk.Entry(controls, textvariable=self._request)
        self._request_entry.pack(side="left", fill="x", expand=True, padx=8)
        self._send_button = ttk.Button(controls, text="Send in simulation", command=self._start)
        self._send_button.pack(side="right", padx=(8, 0))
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
        try:
            requests = [bytes.fromhex(part) for part in self._request.get().split(";")]
            if not requests or len(requests) > 32 or any(not request for request in requests):
                raise ValueError("enter 1..32 nonempty requests")
        except ValueError as exc:
            self._status.configure(text=f"Invalid hex request: {exc}")
            return
        self._send_button.configure(state="disabled")
        self._cancel_button.configure(state="normal")
        self._request_entry.configure(state="disabled")
        self._status.configure(text="Exchanging request with the simulated ECU...")
        self._worker = Thread(
            target=self._execute,
            args=(requests,),
            name="uds-gui-request-console",
            daemon=False,
        )
        self._worker.start()

    def _execute(self, requests: list[bytes]) -> None:
        async def run() -> dict[str, object]:
            with self._task_lock:
                self._loop = asyncio.get_running_loop()
                self._task = asyncio.current_task()
            results = await run_simulated_sequence(self._config, requests)
            if len(results) == 1:
                return dict(results[0])
            return {"classification": "sequence_completed", "steps": results}

        try:
            self._completed.put((asyncio.run(run()), None))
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
                self._send_button.configure(state="normal")
                self._cancel_button.configure(state="disabled")
                self._request_entry.configure(state="normal")
                if error is not None:
                    self._status.configure(text=f"Request failed: {error}")
                    self._replace_output(error)
                elif result is not None:
                    self._status.configure(text=f"Response: {result['classification']}")
                    self._replace_output(json.dumps(result, indent=2))
                else:
                    self._status.configure(text="Request returned no result.")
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
