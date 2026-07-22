"""Unit tests for UDS request builder and response parser."""

from __future__ import annotations

import pytest

from uds_security_platform.protocol.uds.base import UDSRequest, UDSResponse
from uds_security_platform.protocol.uds.exceptions import UDSRequestError, UDSResponseError
from uds_security_platform.protocol.uds.request import UDSRequestBuilder
from uds_security_platform.protocol.uds.response import UDSResponseParser


class TestUDSRequestBuilder:
    """Tests for UDSRequestBuilder."""

    def test_build_simple_request(self) -> None:
        """Test building simple request."""
        request = UDSRequestBuilder.build(0x10, sub_function=0x03)
        
        assert request.service_id == 0x10
        assert request.payload == b"\x10\x03"

    def test_build_request_with_data(self) -> None:
        """Test building request with additional data."""
        request = UDSRequestBuilder.build(
            0x22,
            data1=b"\x00\x01",
            data2=b"\x00\x02",
        )
        
        assert request.service_id == 0x22
        assert b"\x00\x01" in request.payload
        assert b"\x00\x02" in request.payload

    def test_append_data(self) -> None:
        """Test appending data to existing request."""
        request = UDSRequestBuilder.build(0x22)
        request = UDSRequestBuilder.append_data(request, b"\x00\x01")
        
        assert request.payload == b"\x22\x00\x01"

    def test_append_multiple_data(self) -> None:
        """Test appending multiple data items."""
        request = UDSRequestBuilder.build(0x22)
        request = UDSRequestBuilder.append_data(request, b"\x00\x01", b"\x00\x02")
        
        assert request.payload == b"\x22\x00\x01\x00\x02"

    def test_with_data_identifier(self) -> None:
        """Test building request with data identifiers."""
        request = UDSRequestBuilder.with_data_identifier(0x22, 0x0001)
        
        assert request.service_id == 0x22
        assert request.payload == b"\x22\x00\x01"

    def test_invalid_service_id(self) -> None:
        """Test that invalid service ID raises error."""
        with pytest.raises(UDSRequestError, match="Invalid service ID"):
            UDSRequestBuilder.build(0x0F)

    def test_request_too_large(self) -> None:
        """Test that oversized request raises error."""
        with pytest.raises(UDSRequestError, match="too large"):
            UDSRequestBuilder.build(0x22, data=b"\x00" * 4095)


class TestUDSResponseParser:
    """Tests for UDSResponseParser."""

    def test_extract_bytes(self) -> None:
        """Test extracting bytes from response."""
        response = UDSResponse(service_id=0x22, payload=b"\x62\x00\x01\xAA\xBB", is_negative=False)
        
        data = UDSResponseParser.extract_bytes(response, start_index=1)
        
        assert data == b"\x00\x01\xAA\xBB"

    def test_extract_bytes_with_length(self) -> None:
        """Test extracting specific number of bytes."""
        response = UDSResponse(service_id=0x22, payload=b"\x62\x00\x01\xAA\xBB", is_negative=False)
        
        data = UDSResponseParser.extract_bytes(response, start_index=1, length=2)
        
        assert data == b"\x00\x01"

    def test_extract_uint8(self) -> None:
        """Test extracting 8-bit value."""
        response = UDSResponse(service_id=0x22, payload=b"\x62\xAA", is_negative=False)
        
        value = UDSResponseParser.extract_uint8(response, index=1)
        
        assert value == 0xAA

    def test_extract_uint16(self) -> None:
        """Test extracting 16-bit big-endian value."""
        response = UDSResponse(service_id=0x22, payload=b"\x62\x12\x34", is_negative=False)
        
        value = UDSResponseParser.extract_uint16(response, index=1, big_endian=True)
        
        assert value == 0x1234

    def test_extract_uint16_little_endian(self) -> None:
        """Test extracting 16-bit little-endian value."""
        response = UDSResponse(service_id=0x22, payload=b"\x62\x34\x12", is_negative=False)
        
        value = UDSResponseParser.extract_uint16(response, index=1, big_endian=False)
        
        assert value == 0x1234

    def test_extract_uint32(self) -> None:
        """Test extracting 32-bit value."""
        response = UDSResponse(service_id=0x22, payload=b"\x62\x12\x34\x56\x78", is_negative=False)
        
        value = UDSResponseParser.extract_uint32(response, index=1)
        
        assert value == 0x12345678

    def test_extract_security_key_seed(self) -> None:
        """Test extracting security key seed."""
        response = UDSResponse(service_id=0x27, payload=b"\x67\xAA\xBB\xCC\xDD", is_negative=False)
        
        seed = UDSResponseParser.extract_security_key_seed(response)
        
        assert seed == b"\xAA\xBB\xCC\xDD"

    def test_extract_security_key_seed_empty(self) -> None:
        """Test extracting security key seed with no seed data."""
        response = UDSResponse(service_id=0x27, payload=b"\x67\x00", is_negative=False)
        
        seed = UDSResponseParser.extract_security_key_seed(response)
        
        assert seed == b"\x00"

    def test_extract_bytes_out_of_range(self) -> None:
        """Test that out of range extraction raises error."""
        response = UDSResponse(service_id=0x22, payload=b"\x62\x01", is_negative=False)
        
        with pytest.raises(UDSResponseError, match="out of range"):
            UDSResponseParser.extract_bytes(response, start_index=10)

    def test_extract_uint16_too_short(self) -> None:
        """Test that extracting uint16 from short payload raises error."""
        response = UDSResponse(service_id=0x22, payload=b"\x62\x01", is_negative=False)
        
        with pytest.raises(UDSResponseError, match="Cannot extract uint16"):
            UDSResponseParser.extract_uint16(response, index=1)

    def test_extract_uint32_too_short(self) -> None:
        """Test that extracting uint32 from short payload raises error."""
        response = UDSResponse(service_id=0x22, payload=b"\x62\x01\x02", is_negative=False)
        
        with pytest.raises(UDSResponseError, match="Cannot extract uint32"):
            UDSResponseParser.extract_uint32(response, index=1)

    def test_extract_security_seed_too_short(self) -> None:
        """Test that security seed from short response raises error."""
        response = UDSResponse(service_id=0x27, payload=b"", is_negative=False)
        
        with pytest.raises(UDSResponseError, match="too short"):
            UDSResponseParser.extract_security_key_seed(response)
