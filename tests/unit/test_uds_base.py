"""Unit tests for UDS protocol base classes."""

from __future__ import annotations

import pytest

from uds_security_platform.protocol.uds.base import UDSRequest, UDSResponse, UDSService
from uds_security_platform.protocol.uds.exceptions import (
    UDSNegativeResponseError,
    UDSResponseError,
)


class TestUDSRequest:
    """Tests for UDSRequest class."""

    def test_valid_request(self) -> None:
        """Test creating valid UDS request."""
        request = UDSRequest(service_id=0x22, payload=b"\x22\x00\x01")
        assert request.service_id == 0x22
        assert request.payload == b"\x22\x00\x01"

    def test_invalid_service_id_too_low(self) -> None:
        """Test that service_id below 0x10 is rejected."""
        with pytest.raises(ValueError, match="Invalid service ID"):
            UDSRequest(service_id=0x0F, payload=b"\x0F")

    def test_invalid_service_id_too_high(self) -> None:
        """Test that service_id above 0x3E is rejected."""
        with pytest.raises(ValueError, match="Invalid service ID"):
            UDSRequest(service_id=0x3F, payload=b"\x3F")

    def test_payload_mismatch(self) -> None:
        """Test that payload must start with service_id."""
        with pytest.raises(ValueError, match="Payload must start with service ID"):
            UDSRequest(service_id=0x22, payload=b"\x23\x00\x01")

    def test_payload_too_large(self) -> None:
        """Test that oversized payload is rejected."""
        large_payload = bytes([0x22]) + b"\x00" * 4095
        with pytest.raises(ValueError, match="Payload too large"):
            UDSRequest(service_id=0x22, payload=large_payload)


class TestUDSResponse:
    """Tests for UDSResponse class."""

    def test_parse_positive_response(self) -> None:
        """Test parsing positive response."""
        # 0x62 = 0x40 + 0x22 (ReadDataByIdentifier response)
        response_bytes = b"\x62\x00\x01\xAA\xBB"
        response = UDSResponse.from_bytes(response_bytes)
        
        assert response.service_id == 0x22
        assert response.payload == response_bytes
        assert not response.is_negative

    def test_parse_negative_response(self) -> None:
        """Test parsing negative response."""
        # Format: 0x7F <original_sid> <error_code>
        response_bytes = b"\x7F\x22\x35"  # SecurityAccessDenied
        
        with pytest.raises(UDSNegativeResponseError) as exc_info:
            UDSResponse.from_bytes(response_bytes)
        
        error = exc_info.value
        assert error.service_id == 0x22
        assert error.response_code == 0x35

    def test_empty_response(self) -> None:
        """Test that empty response is rejected."""
        with pytest.raises(UDSResponseError, match="Response cannot be empty"):
            UDSResponse.from_bytes(b"")

    def test_response_too_short(self) -> None:
        """Test that response with only 1 byte is rejected."""
        with pytest.raises(UDSResponseError, match="Response too short"):
            UDSResponse.from_bytes(b"\x62")

    def test_invalid_response_sid(self) -> None:
        """Test that invalid response SID is rejected."""
        # SID 0x22 is valid request but not valid response
        with pytest.raises(UDSResponseError, match="Invalid response SID"):
            UDSResponse.from_bytes(b"\x22\x00\x01")

    def test_negative_response_too_short(self) -> None:
        """Test that negative response with missing code is rejected."""
        with pytest.raises(UDSResponseError, match="Negative response too short"):
            UDSResponse.from_bytes(b"\x7F\x22")


class _TestService(UDSService):
    """Test service implementation."""

    service_id = 0x22

    def build_request(self, **kwargs: object) -> UDSRequest:
        """Build test request."""
        return UDSRequest(service_id=0x22, payload=b"\x22\x00\x01")

    def parse_response(self, response: UDSResponse) -> object:
        """Parse test response."""
        return response.payload[1:]


class TestUDSServiceBase:
    """Tests for UDSService base class."""

    def test_validate_response_negative_raises(self) -> None:
        """Test that validate_response raises on negative response."""
        service = _TestService()
        response = UDSResponse(service_id=0x22, payload=b"\x62", is_negative=False)
        response.is_negative = True
        
        with pytest.raises(UDSResponseError, match="negative response"):
            service.validate_response_format(response)

    def test_validate_response_too_short(self) -> None:
        """Test that validate_response raises on short payload."""
        service = _TestService()
        response = UDSResponse(service_id=0x22, payload=b"\x62", is_negative=False)
        
        with pytest.raises(UDSResponseError, match="Response too short"):
            service.validate_response_format(response, min_length=5)

    def test_validate_response_sid_mismatch(self) -> None:
        """Test that validate_response raises on SID mismatch."""
        service = _TestService()
        response = UDSResponse(service_id=0x23, payload=b"\x63\x00\x01", is_negative=False)
        
        with pytest.raises(UDSResponseError, match="Response service ID mismatch"):
            service.validate_response_format(response)

    def test_validate_response_valid(self) -> None:
        """Test that validate_response passes for valid response."""
        service = _TestService()
        response = UDSResponse(service_id=0x22, payload=b"\x62\x00\x01", is_negative=False)
        
        # Should not raise
        service.validate_response_format(response, min_length=1)
