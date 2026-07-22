"""Lifecycle contract for stateful components."""

from __future__ import annotations

from abc import ABC, abstractmethod


class LifecycleComponent(ABC):
    """Abstract lifecycle interface for startup/shutdown-aware components."""

    @abstractmethod
    def initialize(self) -> None:
        """Initialize internal resources required by the component."""

    @abstractmethod
    def start(self) -> None:
        """Start runtime behavior for the component."""

    @abstractmethod
    def stop(self) -> None:
        """Stop runtime behavior and release volatile resources."""

    @abstractmethod
    def dispose(self) -> None:
        """Release all resources and prepare the component for teardown."""
