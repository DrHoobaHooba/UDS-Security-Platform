"""Desktop application shell and navigation composition."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from .controller import AppShellController
from .tabs import TabRegistry
from .theme import apply_dark_theme


class AppShell(tk.Tk):
    """Top-level GUI shell with sidebar and extensible content tabs."""

    def __init__(self, controller: AppShellController, tab_registry: TabRegistry) -> None:
        super().__init__()

        self._controller = controller
        self._registry = tab_registry
        self._tab_frames: dict[str, ttk.Frame] = {}

        self.title("UDS Security Platform")
        self.geometry("1400x860")
        self.minsize(1100, 720)

        apply_dark_theme(self)

        self._build_layout()
        self._populate_navigation_and_tabs()
        self._refresh_status()
        self._closing = False
        self.protocol("WM_DELETE_WINDOW", self._request_close)

    def _request_close(self) -> None:
        self._closing = True
        active = [
            frame for frame in self._tab_frames.values()
            if self._tab_is_running(frame)
        ]
        for frame in active:
            cancel = getattr(frame, "cancel", None)
            if callable(cancel):
                cancel()
        if active:
            self._status_label.configure(text="Waiting for active I/O to finish before closing...")
            self.after(100, self._finish_close)
        else:
            self.destroy()

    def _finish_close(self) -> None:
        if not self._closing:
            return
        if any(
            self._tab_is_running(frame)
            for frame in self._tab_frames.values()
        ):
            self.after(100, self._finish_close)
            return
        self.destroy()

    @staticmethod
    def _tab_is_running(frame: ttk.Frame) -> bool:
        is_running = getattr(frame, "is_running", None)
        return bool(is_running()) if callable(is_running) else False

    def _build_layout(self) -> None:
        container = ttk.Frame(self, style="App.TFrame")
        container.pack(fill=tk.BOTH, expand=True)

        container.columnconfigure(0, weight=0)
        container.columnconfigure(1, weight=1)
        container.rowconfigure(0, weight=1)
        container.rowconfigure(1, weight=0)

        self._sidebar = ttk.Frame(container, style="App.Nav.TFrame", width=260)
        self._sidebar.grid(row=0, column=0, sticky="nsew", padx=(12, 6), pady=(12, 6))
        self._sidebar.grid_propagate(False)

        self._content_panel = ttk.Frame(container, style="App.Panel.TFrame")
        self._content_panel.grid(row=0, column=1, sticky="nsew", padx=(6, 12), pady=(12, 6))

        self._status_label = ttk.Label(container, text="", style="App.Status.TLabel", anchor=tk.W)
        self._status_label.grid(row=1, column=0, columnspan=2, sticky="ew", padx=12, pady=(0, 10))

        nav_heading = ttk.Label(self._sidebar, text="Navigation", style="App.Nav.TLabel")
        nav_heading.pack(anchor=tk.W, padx=12, pady=(12, 8))

        self._nav_listbox = tk.Listbox(
            self._sidebar,
            background="#1B2230",
            foreground="#E8EDF4",
            selectbackground="#3399FF",
            selectforeground="#0C1118",
            highlightthickness=0,
            relief=tk.FLAT,
            borderwidth=0,
            activestyle="none",
            font=("Segoe UI", 10),
        )
        self._nav_listbox.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))
        self._nav_listbox.bind("<<ListboxSelect>>", self._on_nav_selected)

        self._notebook = ttk.Notebook(self._content_panel, style="App.TNotebook")
        self._notebook.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)
        self._notebook.bind("<<NotebookTabChanged>>", self._on_notebook_tab_changed)

    def _populate_navigation_and_tabs(self) -> None:
        shell_vm = self._controller.build_shell_view_model()

        for tab in shell_vm.navigation_items:
            self._nav_listbox.insert(tk.END, tab.title)

            tab_definition = next(item for item in self._registry.list_ordered() if item.tab_id == tab.tab_id)
            tab_frame = tab_definition.factory(self._notebook)
            self._tab_frames[tab.tab_id] = tab_frame
            self._notebook.add(tab_frame, text=tab.title)

        self._select_tab(shell_vm.selected_tab_id)

    def _select_tab(self, tab_id: str) -> None:
        ordered = self._registry.list_ordered()
        for index, definition in enumerate(ordered):
            if definition.tab_id == tab_id:
                self._notebook.select(index)
                self._nav_listbox.selection_clear(0, tk.END)
                self._nav_listbox.selection_set(index)
                self._nav_listbox.activate(index)
                self._controller.set_selected_tab(tab_id)
                self._refresh_status()
                break

    def _on_nav_selected(self, _event: tk.Event[tk.Misc]) -> None:
        selection = self._nav_listbox.curselection()
        if not selection:
            return
        index = selection[0]
        definition = self._registry.list_ordered()[index]
        self._select_tab(definition.tab_id)

    def _on_notebook_tab_changed(self, _event: tk.Event[tk.Misc]) -> None:
        index = self._notebook.index(self._notebook.select())
        definition = self._registry.list_ordered()[index]
        self._controller.set_selected_tab(definition.tab_id)

        self._nav_listbox.selection_clear(0, tk.END)
        self._nav_listbox.selection_set(index)
        self._nav_listbox.activate(index)
        self._refresh_status()

    def _refresh_status(self) -> None:
        vm = self._controller.build_shell_view_model()
        self._status_label.configure(text=vm.status)
