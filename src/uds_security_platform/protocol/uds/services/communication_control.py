"""CommunicationControl service (0x28)."""

from __future__ import annotations

from dataclasses import dataclass

from uds_security_platform.protocol.uds.base import UDSRequest, UDSResponse, UDSService
from uds_security_platform.protocol.uds.constants import CommunicationControlType, UDSServiceId
from uds_security_platform.protocol.uds.exceptions import UDSRequestError
from uds_security_platform.protocol.uds.request import UDSRequestBuilder
from uds_security_platform.protocol.uds.response import UDSResponseParser


@dataclass(slots=True)
class CommunicationControlResponse:
    """Response from CommunicationControl service."""

    control_type: int


class CommunicationControlService(UDSService):
    """CommunicationControl service (0x28).

    Control network communication:
    - Enable RX and TX (0x00)
    - Enable RX, Disable TX (0x01)
    - Disable RX, Enable TX (0x02)
    - Disable RX and TX (0x03)
    """

    service_id = 0x28

    def build_request(
        self,
        control_type: int | None = None,
        communication_type: int = 0x01,
        **kwargs: object,
    ) -> UDSRequest:
        """Build CommunicationControl request.

        Args:
            control_type: CommunicationControlType value (0x00-0x03).
            communication_type: Communication type (0x01=CAN, default).

        Returns:
            UDSRequest for communication control.

        Raises:
            UDSRequestError: If parameters are invalid.
        """
        if control_type is None:
            raise UDSRequestError("control_type is required")

        if not isinstance(control_type, int) or not 0x00 <= control_type <= 0x03:
            raise UDSRequestError(f"Invalid control_type: 0x{control_type:02X}")

        if not isinstance(communication_type, int) or not 0x01 <= communication_type <= 0xFF:
            raise UDSRequestError(f"Invalid communication_type: 0x{communication_type:02X}")

        return UDSRequestBuilder.build(
            self.service_id,
            sub_function=control_type,
            comm_type=bytes([communication_type]),
        )

    def parse_response(self, response: UDSResponse) -> CommunicationControlResponse:
        """Parse CommunicationControl response.

        Response format:
            [0] = 0x68 (service ID + 0x40)
            [1] = Control type echo

        Args:
            response: UDSResponse from service.

        Returns:
            CommunicationControlResponse with parsed values.

        Raises:
            UDSResponseError: If response format is invalid.
        """
        self.validate_response_format(response, min_length=2)

        control_type = UDSResponseParser.extract_uint8(response, 1)

        return CommunicationControlResponse(control_type=control_type)
