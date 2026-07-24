"""Dark theme styling for the desktop GUI shell."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk


def apply_dark_theme(root: tk.Tk) -> None:
    """Apply a professional dark theme using ttk style tokens."""
    bg = "#151A21"
    panel = "#1B2230"
    accent = "#3399FF"
    text = "#E8EDF4"
    muted = "#9FB0C5"
    border = "#2C3A4D"

    root.configure(background=bg)

    style = ttk.Style(root)
    style.theme_use("clam")

    style.configure(".", background=bg, foreground=text, fieldbackground=panel)
    style.configure("App.TFrame", background=bg)
    style.configure("App.Panel.TFrame", background=panel)
    style.configure("App.Heading.TLabel", background=panel, foreground=text, font=("Segoe UI", 12, "bold"))
    style.configure("App.Body.TLabel", background=panel, foreground=muted, font=("Segoe UI", 10))
    style.configure("App.Status.TLabel", background=bg, foreground=muted, font=("Segoe UI", 9))

    style.configure("App.TNotebook", background=bg, borderwidth=0)
    style.configure("App.TNotebook.Tab", background=panel, foreground=muted, padding=(14, 8))
    style.map(
        "App.TNotebook.Tab",
        background=[("selected", accent)],
        foreground=[("selected", "#0C1118")],
    )

    style.configure("App.Nav.TFrame", background=panel, borderwidth=1, relief="solid")
    style.configure("App.Nav.TLabel", background=panel, foreground=text, font=("Segoe UI", 10, "bold"))

    style.configure("Vertical.TScrollbar", background=panel, troughcolor=bg, bordercolor=border, arrowcolor=muted)
