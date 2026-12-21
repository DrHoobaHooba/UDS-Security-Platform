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
    """Plugin contract for loop-native security test strategy execution."""

    @abstractmethod
    async def execute_async(self, context: PluginContext) -> PluginResult:
        """Execute on the caller's event loop; implementations own lifecycle/cleanup."""


class ReporterPlugin(BasePlugin):
    """Plugin contract for rendering or exporting campaign outputs."""

    @abstractmethod
    def render(self, context: PluginContext) -> list[str]:
        """Render report artifacts and return produced file paths."""


class DecodingPlugin(BasePlugin):
    """Plugin contract for protocol/data decoding extensions."""

    @abstractmethod
    def decode(self, payload: bytes, context: PluginContext) -> dict[str, object]:
        """Decode payload and return normalized decoded data."""


class SecurityAccessAlgorithmPlugin(BasePlugin):
    """Plugin contract for OEM-specific SecurityAccess key algorithms."""

    @abstractmethod
    def calculate_key(self, seed: bytes, security_level: int, context: PluginContext) -> bytes:
        """Calculate key bytes from seed for the provided security level."""
