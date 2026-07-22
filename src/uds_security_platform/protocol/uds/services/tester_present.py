"""TesterPresent service (0x3E)."""

from __future__ import annotations

from dataclasses import dataclass

from uds_security_platform.protocol.uds.base import UDSRequest, UDSResponse, UDSService
from uds_security_platform.protocol.uds.constants import UDSServiceId
from uds_security_platform.protocol.uds.request import UDSRequestBuilder
from uds_security_platform.protocol.uds.response import UDSResponseParser


@dataclass(slots=True)
class TesterPresentResponse:
    """Response from TesterPresent service."""

    sub_function: int


class TesterPresentService(UDSService):
    """TesterPresent service (0x3E).

    Keep diagnostic session alive by periodically sending TesterPresent.
    Does not trigger any action, just resets the session timeout.
    """

    service_id = 0x3E

    def build_request(self, sub_function: int = 0x80, **kwargs: object) -> UDSRequest:
        """Build TesterPresent request.

        Args:
            sub_function: Sub-function (0x80=no response, 0x00=response).

        Returns:
            UDSRequest for tester present.

        Raises:
            UDSRequestError: If parameters are invalid.
        """
        # Bit 7 = 1: ECU does not send response
        # Bit 7 = 0: ECU sends response
        return UDSRequestBuilder.build(self.service_id, sub_function=sub_function)

    def parse_response(self, response: UDSResponse) -> TesterPresentResponse:
        """Parse TesterPresent response.

        Response format (if requested):
            [0] = 0x7E (service ID + 0x40)
            [1] = Sub-function echo (with bit 7 set to 0)

        Args:
            response: UDSResponse from service.

        Returns:
            TesterPresentResponse with parsed values.

        Raises:
            UDSResponseError: If response format is invalid.
        """
        self.validate_response_format(response, min_length=2)

        sub_function = UDSResponseParser.extract_uint8(response, 1)

        return TesterPresentResponse(sub_function=sub_function)
