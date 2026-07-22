"""Specialized plugin interfaces for discovery, attack, and reporting roles."""

from __future__ import annotations

from abc import abstractmethod

from uds_security_platform.core.models import PluginResult, TargetDescriptor

from .base import BasePlugin, PluginContext


class DiscoveryPlugin(BasePlugin):
    """Plugin contract for target discovery and capability enumeration."""

    @abstractmethod
    def discover(self, context: PluginContext) -> list[TargetDescriptor]:
        """Discover targets and return normalized target descriptors."""


class AttackPlugin(BasePlugin):
    """Plugin contract for security test strategy execution."""

    @abstractmethod
    def execute(self, context: PluginContext) -> PluginResult:
        """Execute attack routines and return normalized result payload."""


class ReporterPlugin(BasePlugin):
    """Plugin contract for rendering or exporting campaign outputs."""

    @abstractmethod
    def render(self, context: PluginContext) -> list[str]:
        """Render report artifacts and return produced file paths."""
