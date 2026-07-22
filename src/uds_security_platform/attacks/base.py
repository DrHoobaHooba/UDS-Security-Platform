"""Base attack framework interfaces and models."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from uds_security_platform.core.models import PluginResult


@dataclass(slots=True)
class AttackPlan:
    """Represents an ordered set of attack strategy identifiers."""

    plan_id: str
    strategies: list[str] = field(default_factory=list)


class AttackExecutorInterface(ABC):
    """Contract for attack plan executors."""

    @abstractmethod
    def execute_plan(self, plan: AttackPlan) -> list[PluginResult]:
        """Execute the provided plan and return normalized plugin results."""
