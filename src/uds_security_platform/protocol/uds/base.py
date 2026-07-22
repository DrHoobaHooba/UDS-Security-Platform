"""Base classes for UDS protocol services."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from uds_security_platform.protocol.uds.constants import (
    NEGATIVE_RESPONSE_SID,
    POSITIVE_RESPONSE_OFFSET,
    UDSServiceId,
)
from uds_security_platform.protocol.uds.exceptions import (
    UDSNegativeResponseError,
    UDSResponseError,
)


@dataclass(slots=True)
class UDSRequest:
    """Represents a UDS service request.

    Attributes:
        service_id: UDS service identifier (0x10-0x3E).
        payload: Request data bytes (including service ID and sub-function).
    """

    service_id: int
    payload: bytes

    def __post_init__(self) -> None:
        """Validate request structure."""
        if not 0x10 <= self.service_id <= 0x3E:
            raise ValueError(f"Invalid service ID: 0x{self.service_id:02X}")
        if not self.payload or self.payload[0] != self.service_id:
            raise ValueError("Payload must start with service ID")
        if len(self.payload) > 4095:
            raise ValueError(f"Payload too large: {len(self.payload)} bytes")


@dataclass(slots=True)
class UDSResponse:
    """Represents a UDS service response.

    Attributes:
        service_id: Original service ID (for positive responses).
        payload: Response data bytes.
        is_negative: Whether this is a negative response (0x7F).
    """

    service_id: int
    payload: bytes
    is_negative: bool = False

    @classmethod
    def from_bytes(cls, data: bytes) -> UDSResponse:
        """Parse UDS response from bytes.

        Args:
            data: Raw response bytes.

        Returns:
            Parsed UDSResponse object.

        Raises:
            UDSResponseError: If response format is invalid.
        """
        if not data:
            raise UDSResponseError("Response cannot be empty")

        if len(data) < 2:
            raise UDSResponseError(f"Response too short: {len(data)} bytes")

        response_sid = data[0]

        # Negative response format: 0x7F <original_sid> <negative_code>
        if response_sid == NEGATIVE_RESPONSE_SID:
            if len(data) < 3:
                raise UDSResponseError("Negative response too short")
            original_sid = data[1]
            negative_code = data[2]
            raise UDSNegativeResponseError(original_sid, negative_code)

        # Positive response: 0x40 + original_sid
        if response_sid < POSITIVE_RESPONSE_OFFSET:
            raise UDSResponseError(
                f"Invalid response SID: 0x{response_sid:02X}. "
                f"Expected 0x7F or >= 0x40"
            )

        original_sid = response_sid - POSITIVE_RESPONSE_OFFSET
        return cls(service_id=original_sid, payload=data, is_negative=False)


class UDSService(ABC):
    """Base class for UDS service implementations.

    Each UDS service (0x10, 0x22, etc.) should inherit from this class
    and implement the build_request and parse_response methods.
    """

    service_id: int = 0x00

    @abstractmethod
    def build_request(self, **kwargs: object) -> UDSRequest:
        """Build a UDS request for this service.

        Args:
            **kwargs: Service-specific parameters.

        Returns:
            UDSRequest object ready for transmission.

        Raises:
            UDSRequestError: If request parameters are invalid.
        """

    @abstractmethod
    def parse_response(self, response: UDSResponse) -> object:
        """Parse UDS response from this service.

        Args:
            response: UDSResponse object from ECU.

        Returns:
            Service-specific response object or parsed data.

        Raises:
            UDSResponseError: If response format is invalid.
        """

    def validate_response_format(self, response: UDSResponse, min_length: int = 2) -> None:
        """Validate basic response format.

        Args:
            response: Response to validate.
            min_length: Minimum expected payload length.

        Raises:
            UDSResponseError: If response is invalid.
        """
        if response.is_negative:
            raise UDSResponseError(
                f"Service 0x{self.service_id:02X} received negative response"
            )

        if len(response.payload) < min_length:
            raise UDSResponseError(
                f"Response too short: {len(response.payload)} bytes, "
                f"expected >= {min_length}"
            )

        if response.service_id != self.service_id:
            raise UDSResponseError(
                f"Response service ID mismatch: got 0x{response.service_id:02X}, "
                f"expected 0x{self.service_id:02X}"
            )
