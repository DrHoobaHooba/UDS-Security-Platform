"""Unit tests for UDS services."""

from __future__ import annotations

import pytest

from uds_security_platform.protocol.uds.base import UDSResponse
from uds_security_platform.protocol.uds.exceptions import UDSRequestError, UDSResponseError
from uds_security_platform.protocol.uds.services import (
    DiagnosticSessionControlService,
    ECUResetService,
    SecurityAccessService,
    CommunicationControlService,
    ReadDataByIdentifierService,
    WriteDataByIdentifierService,
    RoutineControlService,
    TesterPresentService,
    RequestDownloadService,
    TransferDataService,
    RequestTransferExitService,
)


class TestDiagnosticSessionControlService:
    """Tests for DiagnosticSessionControl service (0x10)."""

    def test_build_request(self) -> None:
        """Test building session control request."""
        service = DiagnosticSessionControlService()
        request = service.build_request(session_type=0x03)
        
        assert request.service_id == 0x10
        assert request.payload == b"\x10\x03"

    def test_build_request_missing_session_type(self) -> None:
        """Test that session_type is required."""
        service = DiagnosticSessionControlService()
        with pytest.raises(UDSRequestError, match="session_type is required"):
            service.build_request()

    def test_parse_response(self) -> None:
        """Test parsing session control response."""
        service = DiagnosticSessionControlService()
        response_data = b"\x50\x03\x03\xE8\x00\x27"  # SID + type + P2 + P2*
        response = UDSResponse(service_id=0x10, payload=response_data, is_negative=False)
        
        result = service.parse_response(response)
        
        assert result.session_type == 0x03
        assert result.p2_ms == 1000
        assert result.p2_star_ms == 39


class TestECUResetService:
    """Tests for ECUReset service (0x11)."""

    def test_build_request_hard_reset(self) -> None:
        """Test building hard reset request."""
        service = ECUResetService()
        request = service.build_request(reset_type=0x01)
        
        assert request.service_id == 0x11
        assert request.payload == b"\x11\x01"

    def test_parse_response(self) -> None:
        """Test parsing ECU reset response."""
        service = ECUResetService()
        response_data = b"\x51\x01"
        response = UDSResponse(service_id=0x11, payload=response_data, is_negative=False)
        
        result = service.parse_response(response)
        
        assert result.reset_type == 0x01


class TestSecurityAccessService:
    """Tests for SecurityAccess service (0x27)."""

    def test_build_seed_request(self) -> None:
        """Test building seed request (odd sub-function)."""
        service = SecurityAccessService()
        request = service.build_request(sub_function=0x01)
        
        assert request.service_id == 0x27
        assert request.payload == b"\x27\x01"

    def test_build_key_request(self) -> None:
        """Test building key request (even sub-function)."""
        service = SecurityAccessService()
        request = service.build_request(sub_function=0x02, key=b"\x12\x34\x56\x78")
        
        assert request.service_id == 0x27
        assert request.payload == b"\x27\x02\x12\x34\x56\x78"

    def test_key_request_without_key(self) -> None:
        """Test that key request requires key parameter."""
        service = SecurityAccessService()
        with pytest.raises(UDSRequestError, match="requires key parameter"):
            service.build_request(sub_function=0x02)

    def test_parse_seed_response(self) -> None:
        """Test parsing seed response."""
        service = SecurityAccessService()
        response_data = b"\x67\xAA\xBB\xCC\xDD"
        response = UDSResponse(service_id=0x27, payload=response_data, is_negative=False)
        
        result = service.parse_response(response)
        
        assert result.seed == b"\xAA\xBB\xCC\xDD"
        assert not result.success

    def test_parse_key_response(self) -> None:
        """Test parsing key submission response."""
        service = SecurityAccessService()
        response_data = b"\x67"
        response = UDSResponse(service_id=0x27, payload=response_data, is_negative=False)
        
        result = service.parse_response(response)
        
        assert result.seed is None
        assert result.success


class TestReadDataByIdentifierService:
    """Tests for ReadDataByIdentifier service (0x22)."""

    def test_build_request_single_did(self) -> None:
        """Test building request for single DID."""
        service = ReadDataByIdentifierService()
        request = service.build_request(data_identifiers=[0x0001])
        
        assert request.service_id == 0x22
        assert request.payload == b"\x22\x00\x01"

    def test_build_request_multiple_dids(self) -> None:
        """Test building request for multiple DIDs."""
        service = ReadDataByIdentifierService()
        request = service.build_request(data_identifiers=[0x0001, 0x0002])
        
        assert request.service_id == 0x22
        assert request.payload == b"\x22\x00\x01\x00\x02"

    def test_parse_response(self) -> None:
        """Test parsing read data response."""
        service = ReadDataByIdentifierService()
        response_data = b"\x62\x00\x01\xAA\xBB"
        response = UDSResponse(service_id=0x22, payload=response_data, is_negative=False)
        
        result = service.parse_response(response)
        
        assert 0x0001 in result.data_identifiers


class TestTesterPresentService:
    """Tests for TesterPresent service (0x3E)."""

    def test_build_request_no_response(self) -> None:
        """Test building tester present without response."""
        service = TesterPresentService()
        request = service.build_request(sub_function=0x80)
        
        assert request.service_id == 0x3E
        assert request.payload == b"\x3E\x80"

    def test_build_request_with_response(self) -> None:
        """Test building tester present with response."""
        service = TesterPresentService()
        request = service.build_request(sub_function=0x00)
        
        assert request.service_id == 0x3E
        assert request.payload == b"\x3E\x00"

    def test_parse_response(self) -> None:
        """Test parsing tester present response."""
        service = TesterPresentService()
        response_data = b"\x7E\x00"
        response = UDSResponse(service_id=0x3E, payload=response_data, is_negative=False)
        
        result = service.parse_response(response)
        
        assert result.sub_function == 0x00


class TestRequestDownloadService:
    """Tests for RequestDownload service (0x34)."""

    def test_build_request(self) -> None:
        """Test building download request."""
        service = RequestDownloadService()
        request = service.build_request(
            address=0x40000000,
            length=0x1000,
            data_format_identifier=0x00,
            address_length=4,
            length_format=4,
        )
        
        assert request.service_id == 0x34
        assert b"\x40\x00\x00\x00" in request.payload  # Address
        assert b"\x00\x00\x10\x00" in request.payload  # Length

    def test_parse_response(self) -> None:
        """Test parsing download response."""
        service = RequestDownloadService()
        # Format: SID + LFID + max_block_length(4 bytes) + unused_address(4 bytes)
        # LFID 0x44 = 4-byte address format, 4-byte length format
        # The parser reads max_block_length from [2:2+length_len]
        response_data = b"\x74\x44\x00\x00\x08\x00\x00\x00\x00\x00"
        response = UDSResponse(service_id=0x34, payload=response_data, is_negative=False)
        
        result = service.parse_response(response)
        
        assert result.max_block_length == 0x0800
        assert result.length_format == 4


class TestTransferDataService:
    """Tests for TransferData service (0x36)."""

    def test_build_request(self) -> None:
        """Test building transfer data request."""
        service = TransferDataService()
        request = service.build_request(
            block_sequence_counter=0x01,
            transfer_request_parameter=b"\x11\x22\x33",
        )
        
        assert request.service_id == 0x36
        assert request.payload == b"\x36\x01\x11\x22\x33"

    def test_parse_response(self) -> None:
        """Test parsing transfer data response."""
        service = TransferDataService()
        response_data = b"\x76\x01\xFF"
        response = UDSResponse(service_id=0x36, payload=response_data, is_negative=False)
        
        result = service.parse_response(response)
        
        assert result.block_sequence_counter == 0x01
        assert result.transfer_request_parameter == b"\xFF"
