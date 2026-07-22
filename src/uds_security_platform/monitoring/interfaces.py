"""Monitoring event contracts for telemetry and anomaly pipelines."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class MonitoringEvent:
    """Represents one normalized monitoring event."""

    event_type: str
    classification: str
    metadata: dict[str, Any] = field(default_factory=dict)


class MonitorInterface(ABC):
    """Contract for monitoring subsystems collecting runtime events."""

    @abstractmethod
    def record(self, event: MonitoringEvent) -> None:
        """Record a single monitoring event."""

    @abstractmethod
    def snapshot(self) -> list[MonitoringEvent]:
        """Return a point-in-time snapshot of monitoring events."""
