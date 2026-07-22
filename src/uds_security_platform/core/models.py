"""Core shared models for campaign execution and plugin contracts."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class TargetDescriptor:
    """Represents a discovered target endpoint.

    Attributes:
        target_id: Stable identifier for the target.
        metadata: Structured target metadata captured during discovery.
    """

    target_id: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class PluginResult:
    """Standardized plugin execution result envelope.

    Attributes:
        plugin_id: Identifier for the plugin that produced the result.
        success: Whether execution succeeded.
        data: Structured output payload.
        warnings: Non-fatal warnings captured during execution.
    """

    plugin_id: str
    success: bool
    data: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


@dataclass(slots=True)
class CampaignContext:
    """Cross-layer campaign context passed through orchestration boundaries.

    Attributes:
        run_id: Stable run identifier.
        config: Effective runtime configuration values.
        metadata: Additional runtime metadata.
    """

    run_id: str
    config: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
