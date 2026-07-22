"""ECUReset service (0x11)."""

from __future__ import annotations

from dataclasses import dataclass

from uds_security_platform.protocol.uds.base import UDSRequest, UDSResponse, UDSService
from uds_security_platform.protocol.uds.constants import ECUResetType, UDSServiceId
from uds_security_platform.protocol.uds.exceptions import UDSRequestError
from uds_security_platform.protocol.uds.request import UDSRequestBuilder
from uds_security_platform.protocol.uds.response import UDSResponseParser


@dataclass(slots=True)
class ECUResetResponse:
    """Response from ECUReset service."""

    reset_type: int


class ECUResetService(UDSService):
    """ECUReset service (0x11).

    Used to reset the ECU:
    - Hard Reset (0x01)
    - Key Off/On Reset (0x02)
    - Soft Reset (0x03)
    - Enable/Disable Rapid Power Shutdown
    """

    service_id = 0x11

    def build_request(self, reset_type: int | None = None, **kwargs: object) -> UDSRequest:
        """Build ECUReset request.

        Args:
            reset_type: ECUResetType value (0x01-0x05).

        Returns:
            UDSRequest for ECU reset.

        Raises:
            UDSRequestError: If parameters are invalid.
        """
        if reset_type is None:
            raise UDSRequestError("reset_type is required")

        if not isinstance(reset_type, int) or not 0x01 <= reset_type <= 0x05:
            raise UDSRequestError(f"Invalid reset_type: 0x{reset_type:02X}")

        return UDSRequestBuilder.build(self.service_id, sub_function=reset_type)

    def parse_response(self, response: UDSResponse) -> ECUResetResponse:
        """Parse ECUReset response.

        Response format:
            [0] = 0x51 (service ID + 0x40)
            [1] = Reset type echo

        Args:
            response: UDSResponse from service.

        Returns:
            ECUResetResponse with parsed values.

        Raises:
            UDSResponseError: If response format is invalid.
        """
        self.validate_response_format(response, min_length=2)

        reset_type = UDSResponseParser.extract_uint8(response, 1)

        return ECUResetResponse(reset_type=reset_type)
