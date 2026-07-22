"""GUI contracts and data models."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(slots=True)
class GuiViewModel:
    """High-level view model placeholder for GUI state projection."""

    title: str
    status: str


class GuiControllerInterface(ABC):
    """Contract for GUI controllers interacting with platform services."""

    @abstractmethod
    def build_view_model(self) -> GuiViewModel:
        """Build and return the current GUI view model snapshot."""
