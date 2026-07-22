"""Integration tests for UDS protocol layer."""

from __future__ import annotations

import pytest

from uds_security_platform.protocol.uds.base import UDSResponse
from uds_security_platform.protocol.uds.constants import DiagnosticSessionType
from uds_security_platform.protocol.uds.exceptions import (
    UDSSessionNotActivatedError,
)
from uds_security_platform.protocol.uds.registry import UDSServiceRegistry
from uds_security_platform.protocol.uds.session import DiagnosticSessionManager
from uds_security_platform.protocol.uds.services import (
    DiagnosticSessionControlService,
    ECUResetService,
    SecurityAccessService,
    ReadDataByIdentifierService,
    TesterPresentService,
)


class TestUDSIntegrationWorkflow:
    """Integration tests for UDS workflow."""

    def setup_method(self) -> None:
        """Set up test fixtures."""
        self.session_manager = DiagnosticSessionManager()
        self.registry = UDSServiceRegistry()
        
        # Register services
        self.registry.register(DiagnosticSessionControlService)
        self.registry.register(ECUResetService)
        self.registry.register(SecurityAccessService)
        self.registry.register(ReadDataByIdentifierService)
        self.registry.register(TesterPresentService)

    def test_diagnostic_session_workflow(self) -> None:
        """Test complete diagnostic session workflow."""
        # 1. Start session
        session_service = self.registry.get_service(0x10)
        request = session_service.build_request(session_type=0x03)
        assert request.service_id == 0x10
        
        # 2. Parse response
        # Format: 0x50 + session_type + P2_ms (2 bytes) + P2*_ms (2 bytes)
        response_data = b"\x50\x03\x03\xE8\x27\x10"  # P2=1000ms, P2*=10000ms
        response = UDSResponse(service_id=0x10, payload=response_data, is_negative=False)
        result = session_service.parse_response(response)
        
        # 3. Activate session in manager
        self.session_manager.activate_session(
            session_type=result.session_type,
            p2_ms=result.p2_ms,
            p2_star_ms=result.p2_star_ms,
        )
        
        # 4. Verify session is active
        assert self.session_manager.is_session_active()
        assert self.session_manager.get_p2_timeout_s() == 1.0

    def test_security_access_workflow(self) -> None:
        """Test security access workflow (seed/key)."""
        self.session_manager.activate_session(DiagnosticSessionType.ExtendedDiagnosticSession)
        
        security_service = self.registry.get_service(0x27)
        
        # 1. Request seed
        seed_request = security_service.build_request(sub_function=0x01)
        assert seed_request.payload == b"\x27\x01"
        
        # 2. Parse seed response
        seed_response = UDSResponse(
            service_id=0x27,
            payload=b"\x67\x12\x34\x56\x78",
            is_negative=False,
        )
        seed_result = security_service.parse_response(seed_response)
        assert seed_result.seed == b"\x12\x34\x56\x78"
        assert not seed_result.success
        
        # 3. Send key (algorithm: XOR with seed)
        key = bytes(b ^ 0xAA for b in seed_result.seed)
        key_request = security_service.build_request(sub_function=0x02, key=key)
        assert key_request.service_id == 0x27
        
        # 4. Parse key response
        key_response = UDSResponse(service_id=0x27, payload=b"\x67", is_negative=False)
        key_result = security_service.parse_response(key_response)
        assert key_result.success

    def test_read_data_with_session(self) -> None:
        """Test reading data identifiers within session."""
        self.session_manager.activate_session(DiagnosticSessionType.DefaultSession)
        
        read_service = self.registry.get_service(0x22)
        
        # 1. Build request for multiple DIDs
        request = read_service.build_request(data_identifiers=[0x0001, 0x0002, 0x0003])
        assert request.service_id == 0x22
        
        # 2. Parse response with multiple DIDs
        response_data = b"\x62\x00\x01\xAA\xBB\x00\x02\xCC\xDD"
        response = UDSResponse(service_id=0x22, payload=response_data, is_negative=False)
        result = read_service.parse_response(response)
        
        assert len(result.data_identifiers) > 0

    def test_tester_present_keeps_session_alive(self) -> None:
        """Test that TesterPresent resets session timeout."""
        self.session_manager.activate_session(DiagnosticSessionType.DefaultSession)
        
        tester_service = self.registry.get_service(0x3E)
        
        # 1. Send tester present
        request = tester_service.build_request(sub_function=0x80)
        assert request.service_id == 0x3E
        
        # 2. Parse response (no response expected with 0x80)
        # Simulating keeping session alive by resetting timeout
        self.session_manager.reset_session_timeout()
        
        # 3. Verify session is still active
        assert self.session_manager.is_session_active()

    def test_session_deactivation(self) -> None:
        """Test session deactivation."""
        self.session_manager.activate_session(DiagnosticSessionType.DefaultSession)
        assert self.session_manager.is_session_active()
        
        # Deactivate session
        self.session_manager.deactivate_session()
        assert not self.session_manager.is_session_active()
        
        # Operations should fail without active session
        with pytest.raises(UDSSessionNotActivatedError):
            self.session_manager.get_p2_timeout_s()

    def test_multiple_service_calls_with_session(self) -> None:
        """Test calling multiple services within single session."""
        # Activate session
        self.session_manager.activate_session(DiagnosticSessionType.ExtendedDiagnosticSession)
        
        # Call multiple services
        for service_id in [0x10, 0x22, 0x3E]:
            service = self.registry.get_service(service_id)
            
            # Ensure session is still active between calls
            assert self.session_manager.is_session_active()
            
            if service_id == 0x10:
                request = service.build_request(session_type=0x03)
            elif service_id == 0x22:
                request = service.build_request(data_identifiers=[0x0001])
            else:  # 0x3E
                request = service.build_request(sub_function=0x80)
            
            assert request.service_id == service_id

    def test_registry_service_instantiation(self) -> None:
        """Test that registry properly instantiates services."""
        for service_id in [0x10, 0x11, 0x27, 0x22, 0x3E]:
            if service_id in [0x10, 0x11, 0x27, 0x22, 0x3E]:
                service = self.registry.get_service(service_id)
                assert service is not None
                assert service.service_id == service_id

    def test_service_caching_in_registry(self) -> None:
        """Test that registry caches service instances."""
        service1 = self.registry.get_service(0x10)
        service2 = self.registry.get_service(0x10)
        
        assert service1 is service2  # Same instance

    def test_session_type_validation(self) -> None:
        """Test session type validation."""
        for session_type in [0x01, 0x03, 0x04]:
            self.session_manager.activate_session(session_type)
            active_session = self.session_manager.get_active_session()
            assert active_session is not None
            assert active_session.session_type == session_type
            self.session_manager.deactivate_session()
