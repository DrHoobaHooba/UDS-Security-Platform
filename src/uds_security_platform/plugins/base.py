"""Base plugin models and lifecycle abstractions."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from uds_security_platform.core.models import CampaignContext


@dataclass(slots=True)
class PluginMetadata:
    """Identifies and describes a plugin package.

    Attributes:
        plugin_id: Stable unique plugin identifier.
        version: Plugin semantic version string.
        capabilities: Declared capability identifiers.
        plugin_type: Plugin role such as attack, discovery, reporting.
        api_version: Plugin API version compatibility marker.
        plugin_dependencies: Dependency constraints on other plugin IDs.
        min_platform_version: Minimum platform/framework version required.
    """

    plugin_id: str
    version: str
    capabilities: list[str] = field(default_factory=list)
    plugin_type: str = "generic"
    api_version: str = "1.0.0"
    plugin_dependencies: dict[str, str] = field(default_factory=dict)
    min_platform_version: str | None = None


@dataclass(slots=True)
class PluginContext:
    """Context object passed to plugin lifecycle methods.

    This context acts as the future composition root for services,
    settings, and execution-scoped resources.
    """

    values: dict[str, Any] = field(default_factory=dict)

    def to_campaign_context(self, run_id: str) -> CampaignContext:
        """Create a CampaignContext view from plugin context values."""
        return CampaignContext(run_id=run_id, metadata=dict(self.values))


class BasePlugin(ABC):
    """Common lifecycle contract for all plugin types."""

    metadata: PluginMetadata

    @abstractmethod
    def validate(self, context: PluginContext) -> None:
        """Validate plugin prerequisites against runtime context."""

    @abstractmethod
    def setup(self, context: PluginContext) -> None:
        """Allocate plugin resources before execution."""

    @abstractmethod
    def teardown(self, context: PluginContext) -> None:
        """Release plugin resources after execution."""
