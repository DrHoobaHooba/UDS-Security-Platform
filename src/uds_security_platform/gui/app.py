"""Application bootstrap for the UDS Security Platform desktop GUI."""

from __future__ import annotations

from .controller import AppShellController
from .shell import AppShell
from .tabs import create_default_tab_registry


def run_gui() -> int:
    """Build and run the GUI application shell."""
    registry = create_default_tab_registry()
    controller = AppShellController(tab_registry=registry)

    app = AppShell(controller=controller, tab_registry=registry)
    app.mainloop()
    return 0
