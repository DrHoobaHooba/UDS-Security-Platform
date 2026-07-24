"""MVVM controller for the UDS Security Platform desktop shell."""

from __future__ import annotations

from uds_security_platform.gui.base import GuiControllerInterface, GuiViewModel

from .tabs import TabRegistry
from .viewmodels import AppShellViewModel, NavigationItemViewModel


class AppShellController(GuiControllerInterface):
    """Controller that projects shell state for navigation and status."""

    def __init__(self, tab_registry: TabRegistry) -> None:
        self._registry = tab_registry
        ordered = self._registry.list_ordered()
        self._selected_tab_id = ordered[0].tab_id if ordered else ""
        self._status = "Ready"

    def set_selected_tab(self, tab_id: str) -> None:
        """Update selected tab if it exists in the tab registry."""
        if any(item.tab_id == tab_id for item in self._registry.list_ordered()):
            self._selected_tab_id = tab_id
            self._status = f"Viewing: {tab_id.replace('_', ' ').title()}"

    def build_shell_view_model(self) -> AppShellViewModel:
        """Build richer shell view model used by GUI composition."""
        nav = [
            NavigationItemViewModel(tab_id=item.tab_id, title=item.title, order=item.order)
            for item in self._registry.list_ordered()
        ]
        return AppShellViewModel(
            title="UDS Security Platform",
            status=self._status,
            selected_tab_id=self._selected_tab_id,
            navigation_items=nav,
        )

    def build_view_model(self) -> GuiViewModel:
        """Build base interface view model compatibility snapshot."""
        shell_vm = self.build_shell_view_model()
        return GuiViewModel(title=shell_vm.title, status=shell_vm.status)
