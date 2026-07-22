"""UDS service registry for service management."""

from __future__ import annotations

from threading import RLock
from typing import Type

from uds_security_platform.protocol.uds.base import UDSService
from uds_security_platform.protocol.uds.exceptions import UDSServiceNotSupportedError
from uds_security_platform.utils.logging import get_logger


class UDSServiceRegistry:
    """Registry for UDS service implementations.

    Provides centralized management of available services and service lookup.
    Thread-safe for concurrent access.
    """

    def __init__(self) -> None:
        """Initialize service registry."""
        self._logger = get_logger(__name__)
        self._lock = RLock()
        self._services: dict[int, Type[UDSService]] = {}
        self._instances: dict[int, UDSService] = {}

    def register(self, service_class: Type[UDSService]) -> None:
        """Register a UDS service implementation.

        Args:
            service_class: Service class inheriting from UDSService.

        Raises:
            ValueError: If service_id is not set or duplicate.
        """
        with self._lock:
            if not hasattr(service_class, "service_id") or service_class.service_id == 0x00:
                raise ValueError(f"Service class {service_class.__name__} has no service_id")

            service_id = service_class.service_id

            if service_id in self._services:
                raise ValueError(
                    f"Service 0x{service_id:02X} already registered "
                    f"({self._services[service_id].__name__})"
                )

            self._services[service_id] = service_class
            self._logger.info(
                "service_registered",
                extra={
                    "structured": {
                        "event": "uds.service.registered",
                        "service_id": service_id,
                        "service_name": service_class.__name__,
                    }
                },
            )

    def unregister(self, service_id: int) -> None:
        """Unregister a service.

        Args:
            service_id: Service ID to unregister.

        Raises:
            UDSServiceNotSupportedError: If service not registered.
        """
        with self._lock:
            if service_id not in self._services:
                raise UDSServiceNotSupportedError(f"Service 0x{service_id:02X} not registered")

            del self._services[service_id]
            self._instances.pop(service_id, None)

    def get_service(self, service_id: int) -> UDSService:
        """Get or create service instance.

        Args:
            service_id: Service ID to retrieve.

        Returns:
            UDSService instance.

        Raises:
            UDSServiceNotSupportedError: If service not registered.
        """
        with self._lock:
            if service_id not in self._services:
                raise UDSServiceNotSupportedError(f"Service 0x{service_id:02X} not registered")

            # Return cached instance if available
            if service_id in self._instances:
                return self._instances[service_id]

            # Create new instance
            service_class = self._services[service_id]
            instance = service_class()
            self._instances[service_id] = instance

            return instance

    def is_supported(self, service_id: int) -> bool:
        """Check if service is registered.

        Args:
            service_id: Service ID to check.

        Returns:
            True if service is registered.
        """
        with self._lock:
            return service_id in self._services

    def list_services(self) -> list[int]:
        """Get list of registered service IDs.

        Returns:
            Sorted list of service IDs.
        """
        with self._lock:
            return sorted(self._services.keys())

    def get_service_name(self, service_id: int) -> str:
        """Get human-readable service name.

        Args:
            service_id: Service ID.

        Returns:
            Service class name or "Unknown".
        """
        with self._lock:
            if service_id in self._services:
                return self._services[service_id].__name__
            return f"Unknown(0x{service_id:02X})"
