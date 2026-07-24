"""MVVM view models for the desktop GUI shell."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class NavigationItemViewModel:
    """Represents one navigation entry in the sidebar."""

    tab_id: str
    title: str
    order: int


@dataclass(slots=True)
class AppShellViewModel:
    """Top-level GUI state projected by the controller."""

    title: str
    status: str
    selected_tab_id: str
    navigation_items: list[NavigationItemViewModel] = field(default_factory=list)
