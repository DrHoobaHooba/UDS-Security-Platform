"""Plugin registry interfaces and placeholder implementation types."""

from __future__ import annotations

from dataclasses import dataclass, field

from .base import BasePlugin


@dataclass(slots=True)
class PluginRegistry:
    """In-memory plugin registry skeleton.

    Future responsibilities include dependency resolution, compatibility checks,
    and deterministic plugin ordering.
    """

    _plugins: dict[str, BasePlugin] = field(default_factory=dict)

    def register(self, plugin: BasePlugin) -> None:
        """Register a plugin instance by its metadata identifier."""
        self._plugins[plugin.metadata.plugin_id] = plugin

    def get(self, plugin_id: str) -> BasePlugin | None:
        """Retrieve a registered plugin by identifier."""
        return self._plugins.get(plugin_id)

    def list_ids(self) -> list[str]:
        """List all registered plugin identifiers."""
        return sorted(self._plugins.keys())
