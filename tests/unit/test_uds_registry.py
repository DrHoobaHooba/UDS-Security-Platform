"""Unit tests for UDS service registry."""

from __future__ import annotations

import pytest

from uds_security_platform.protocol.uds.base import UDSRequest, UDSResponse, UDSService
from uds_security_platform.protocol.uds.exceptions import UDSServiceNotSupportedError
from uds_security_platform.protocol.uds.registry import UDSServiceRegistry
from uds_security_platform.protocol.uds.services import (
    DiagnosticSessionControlService,
    ECUResetService,
    ReadDataByIdentifierService,
)


class TestUDSServiceRegistry:
    """Tests for UDSServiceRegistry."""

    def test_register_service(self) -> None:
        """Test registering a service."""
        registry = UDSServiceRegistry()
        registry.register(DiagnosticSessionControlService)
        
        assert registry.is_supported(0x10)
        assert 0x10 in registry.list_services()

    def test_register_multiple_services(self) -> None:
        """Test registering multiple services."""
        registry = UDSServiceRegistry()
        registry.register(DiagnosticSessionControlService)
        registry.register(ECUResetService)
        registry.register(ReadDataByIdentifierService)
        
        assert registry.is_supported(0x10)
        assert registry.is_supported(0x11)
        assert registry.is_supported(0x22)
        assert len(registry.list_services()) == 3

    def test_register_duplicate(self) -> None:
        """Test that duplicate registration raises error."""
        registry = UDSServiceRegistry()
        registry.register(DiagnosticSessionControlService)
        
        with pytest.raises(ValueError, match="already registered"):
            registry.register(DiagnosticSessionControlService)

    def test_get_service(self) -> None:
        """Test retrieving service instance."""
        registry = UDSServiceRegistry()
        registry.register(DiagnosticSessionControlService)
        
        service = registry.get_service(0x10)
        assert service is not None
        assert isinstance(service, DiagnosticSessionControlService)

    def test_get_service_not_registered(self) -> None:
        """Test retrieving unregistered service."""
        registry = UDSServiceRegistry()
        
        with pytest.raises(UDSServiceNotSupportedError, match="not registered"):
            registry.get_service(0x10)

    def test_get_service_singleton(self) -> None:
        """Test that retrieved service instances are cached."""
        registry = UDSServiceRegistry()
        registry.register(DiagnosticSessionControlService)
        
        service1 = registry.get_service(0x10)
        service2 = registry.get_service(0x10)
        
        assert service1 is service2  # Same instance

    def test_unregister_service(self) -> None:
        """Test unregistering a service."""
        registry = UDSServiceRegistry()
        registry.register(DiagnosticSessionControlService)
        assert registry.is_supported(0x10)
        
        registry.unregister(0x10)
        
        assert not registry.is_supported(0x10)
        with pytest.raises(UDSServiceNotSupportedError):
            registry.get_service(0x10)

    def test_unregister_not_registered(self) -> None:
        """Test unregistering service that's not registered."""
        registry = UDSServiceRegistry()
        
        with pytest.raises(UDSServiceNotSupportedError):
            registry.unregister(0x10)

    def test_list_services_ordered(self) -> None:
        """Test that list_services returns sorted IDs."""
        registry = UDSServiceRegistry()
        registry.register(ReadDataByIdentifierService)
        registry.register(DiagnosticSessionControlService)
        registry.register(ECUResetService)
        
        services = registry.list_services()
        
        assert services == sorted([0x22, 0x10, 0x11])

    def test_get_service_name(self) -> None:
        """Test getting service name."""
        registry = UDSServiceRegistry()
        registry.register(DiagnosticSessionControlService)
        
        assert registry.get_service_name(0x10) == "DiagnosticSessionControlService"
        assert "Unknown" in registry.get_service_name(0x99)

    def test_thread_safety(self) -> None:
        """Test concurrent registry access."""
        import threading

        registry = UDSServiceRegistry()
        errors = []

        def register_services() -> None:
            try:
                for i in range(10):
                    # Create dummy service class
                    service_class = type(
                        f"Service{i}",
                        (UDSService,),
                        {
                            "service_id": 0x10 + i,
                            "build_request": lambda self, **kw: UDSRequest(0x10 + i, b"\x10"),
                            "parse_response": lambda self, r: None,
                        },
                    )
                    registry.register(service_class)
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=register_services) for _ in range(3)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        # May have errors due to concurrent duplicate registrations, which is expected
        # The important thing is the registry doesn't crash
        assert registry.is_supported(0x10)
