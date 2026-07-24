"""Lightweight dependency injection container for application composition."""

from __future__ import annotations

from dataclasses import dataclass
from threading import RLock
from typing import Any, Callable

from uds_security_platform.core.exceptions import PlatformError


class DependencyResolutionError(PlatformError):
    """Raised when container dependencies cannot be resolved."""


@dataclass(slots=True)
class ServiceDefinition:
    """Container registration record."""

    factory: Callable[["ServiceContainer"], Any]
    singleton: bool = True


class ServiceContainer:
    """Simple service container with singleton and transient support."""

    def __init__(self) -> None:
        self._definitions: dict[str, ServiceDefinition] = {}
        self._singletons: dict[str, Any] = {}
        self._resolving: set[str] = set()
        self._lock = RLock()

    def register_instance(self, service_id: str, instance: Any) -> None:
        """Register a prebuilt singleton service instance."""
        with self._lock:
            self._singletons[service_id] = instance
            self._definitions[service_id] = ServiceDefinition(factory=lambda _container: instance, singleton=True)

    def register_factory(
        self,
        service_id: str,
        factory: Callable[["ServiceContainer"], Any],
        singleton: bool = True,
    ) -> None:
        """Register a factory-based service definition."""
        with self._lock:
            self._definitions[service_id] = ServiceDefinition(factory=factory, singleton=singleton)
            if service_id in self._singletons:
                del self._singletons[service_id]

    def resolve(self, service_id: str) -> Any:
        """Resolve a registered service by id."""
        with self._lock:
            if service_id in self._singletons:
                return self._singletons[service_id]

            definition = self._definitions.get(service_id)
            if definition is None:
                raise DependencyResolutionError(f"Service not registered: {service_id}")

            if service_id in self._resolving:
                raise DependencyResolutionError(f"Circular dependency detected for service: {service_id}")

            self._resolving.add(service_id)
        try:
            instance = definition.factory(self)
        except DependencyResolutionError:
            raise
        except Exception as exc:
            raise DependencyResolutionError(f"Failed to resolve service {service_id}: {exc}") from exc
        finally:
            with self._lock:
                self._resolving.remove(service_id)

        if definition.singleton:
            with self._lock:
                self._singletons[service_id] = instance

        return instance

    def has(self, service_id: str) -> bool:
        """Check whether a service definition or instance is available."""
        with self._lock:
            return service_id in self._definitions or service_id in self._singletons

    def list_services(self) -> list[str]:
        """Return all registered service ids."""
        with self._lock:
            return sorted(set(self._definitions.keys()) | set(self._singletons.keys()))
