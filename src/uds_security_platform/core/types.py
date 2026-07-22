"""Core type definitions used across module boundaries."""

from __future__ import annotations

from enum import Enum


class ComponentState(str, Enum):
    """Lifecycle state values for platform components.

    These states provide a shared vocabulary for orchestrator, plugins,
    and adapters.
    """

    CREATED = "created"
    INITIALIZED = "initialized"
    RUNNING = "running"
    STOPPED = "stopped"
    FAILED = "failed"
