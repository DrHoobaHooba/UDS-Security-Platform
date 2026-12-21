"""GUI for explicitly started listen-only PCAN monitoring."""

from __future__ import annotations

import queue
import tkinter as tk
from threading import Event, Lock, Thread
from tkinter import ttk

from uds_security_platform.config.models import AppConfig
from uds_security_platform.transport.base import TransportFrame
from uds_security_platform.utils.logging import get_logger

from .can_monitor import observe_passive_can

logger = get_logger(__name__)


class CanMonitorTab(ttk.Frame):
    """Display bounded raw receive traffic without transmitting."""

    def __init__(self, parent: tk.Misc, config: AppConfig) -> None:
        super().__init__(parent)
        self._config = config
        self._stop = Event()
        self._connected = Event()
        self._worker: Thread | None = None
        self._frames: queue.Queue[TransportFrame] = queue.Queue(maxsize=2000)
        self._completed: queue.SimpleQueue[str] = queue.SimpleQueue()
        self._dropped = 0
        self._drop_lock = Lock()

        ttk.Label(self, text="Passive CAN monitor", style="App.Heading.TLabel").pack(
            anchor="w", padx=16, pady=(16, 8)
        )
        ttk.Label(
            self,
            text=(
                "PCAN listen-only; no frames are transmitted. This opens a separate "
                "connection and may conflict with an assessment using the same channel. "
                "Frames are displayed in memory only."
            ),
            wraplength=900,
            justify="left",
        ).pack(anchor="w", padx=16, pady=(0, 12))
        controls = ttk.Frame(self)
        controls.pack(fill="x", padx=16)
        self._start_button = ttk.Button(controls, text="Start passive monitor", command=self._start)
        self._start_button.pack(side="left")
        self._stop_button = ttk.Button(controls, text="Stop", command=self.cancel, state="disabled")
        self._stop_button.pack(side="left", padx=8)
        self._status = ttk.Label(self, text="Stopped")
        self._status.pack(anchor="w", padx=16, pady=8)
        self._tree = ttk.Treeview(
            self, columns=("time", "id", "flags", "data"), show="headings", height=20
        )
        for name, title, width in (
            ("time", "Timestamp", 180), ("id", "CAN ID", 120),
            ("flags", "Flags", 150), ("data", "Data (hex)", 550),
        ):
            self._tree.heading(name, text=title)
            self._tree.column(name, width=width, stretch=name == "data")
        self._tree.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        self.after(100, self._poll)

    def _start(self) -> None:
        if self.is_running():
            return
        self._stop.clear()
        self._connected.clear()
        with self._drop_lock:
            self._dropped = 0
        while True:
            try:
                self._frames.get_nowait()
            except queue.Empty:
                break
        children = self._tree.get_children()
        if children:
            self._tree.delete(*children)
        self._start_button.configure(state="disabled")
        self._stop_button.configure(state="normal")
        self._status.configure(text="Connecting in passive mode...")
        self._worker = Thread(target=self._run, name="uds-gui-can-monitor", daemon=False)
        self._worker.start()

    def _run(self) -> None:
        try:
            observe_passive_can(
                self._config, self._stop, self._enqueue,
                on_connected=self._connected.set,
            )
        except Exception as exc:
            logger.exception("Passive CAN monitor failed")
            self._completed.put(f"Monitor failed: {type(exc).__name__}: {exc}")
        else:
            self._completed.put("Stopped")

    def _enqueue(self, frame: TransportFrame) -> None:
        try:
            self._frames.put_nowait(frame)
        except queue.Full:
            with self._drop_lock:
                self._dropped += 1

    def _poll(self) -> None:
        if not self.winfo_exists():
            return
        for _ in range(200):
            try:
                frame = self._frames.get_nowait()
            except queue.Empty:
                break
            flags = ", ".join(
                flag for flag, enabled in (
                    ("29-bit" if frame.is_extended_id else "11-bit", True),
                    ("FD", frame.is_fd), ("error", frame.is_error_frame),
                    ("remote", frame.is_remote_frame),
                ) if enabled
            )
            self._tree.insert(
                "", "end",
                values=(
                    "" if frame.timestamp is None else f"{frame.timestamp:.6f}",
                    f"0x{frame.arbitration_id:X}", flags, frame.payload.hex(" ").upper(),
                ),
            )
        children = self._tree.get_children()
        if len(children) > 1000:
            self._tree.delete(*children[:-1000])
        try:
            status = self._completed.get_nowait()
        except queue.Empty:
            if self.is_running():
                with self._drop_lock:
                    dropped = self._dropped
                state = (
                    "Stopping" if self._stop.is_set()
                    else "Monitoring" if self._connected.is_set()
                    else "Connecting"
                )
                self._status.configure(text=f"{state} (queue drops: {dropped})")
        else:
            with self._drop_lock:
                dropped = self._dropped
            self._status.configure(text=f"{status} (queue drops: {dropped})")
            self._start_button.configure(state="normal")
            self._stop_button.configure(state="disabled")
        self.after(100, self._poll)

    def cancel(self) -> None:
        self._stop.set()
        self._status.configure(text="Stopping; waiting for receive to finish...")

    def is_running(self) -> bool:
        return self._worker is not None and self._worker.is_alive()
