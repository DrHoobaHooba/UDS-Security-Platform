"""GUI abstractions for future desktop or web clients."""

from .base import GuiControllerInterface, GuiViewModel
from .controller import AppShellController
from .tabs import TabDefinition, TabRegistry, create_default_tab_registry
from .viewmodels import AppShellViewModel, NavigationItemViewModel

__all__ = [
	"AppShellController",
	"AppShellViewModel",
	"GuiControllerInterface",
	"GuiViewModel",
	"NavigationItemViewModel",
	"TabDefinition",
	"TabRegistry",
	"create_default_tab_registry",
]
