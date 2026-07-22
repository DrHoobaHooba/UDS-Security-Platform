"""Interfaces for discovery and profile-building flows."""

from __future__ import annotations

from abc import ABC, abstractmethod

from uds_security_platform.core.models import TargetDescriptor


class DiscoveryServiceInterface(ABC):
    """Contract for endpoint discovery services."""

    @abstractmethod
    def scan(self) -> list[TargetDescriptor]:
        """Scan transport space and return normalized target descriptors."""
