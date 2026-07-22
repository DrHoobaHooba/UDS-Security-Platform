"""RequestTransferExit service (0x37)."""

from __future__ import annotations

from dataclasses import dataclass

from uds_security_platform.protocol.uds.base import UDSRequest, UDSResponse, UDSService
from uds_security_platform.protocol.uds.constants import UDSServiceId
from uds_security_platform.protocol.uds.request import UDSRequestBuilder
from uds_security_platform.protocol.uds.response import UDSResponseParser


@dataclass(slots=True)
class RequestTransferExitResponse:
    """Response from RequestTransferExit service."""

    transfer_request_parameter: bytes


class RequestTransferExitService(UDSService):
    """RequestTransferExit service (0x37).

    Terminate data transfer after TransferData blocks.
    Used to finalize firmware/software download programming.
    """

    service_id = 0x37

    def build_request(
        self,
        transfer_request_parameter: bytes | None = None,
        **kwargs: object,
    ) -> UDSRequest:
        """Build RequestTransferExit request.

        Args:
            transfer_request_parameter: Optional exit parameters.

        Returns:
            UDSRequest for transfer exit.

        Raises:
            UDSRequestError: If parameters are invalid.
        """
        request = UDSRequestBuilder.build(self.service_id)

        if transfer_request_parameter is not None:
            if not isinstance(transfer_request_parameter, (bytes, bytearray)):
                raise ValueError("transfer_request_parameter must be bytes")
            request = UDSRequestBuilder.append_data(request, transfer_request_parameter)

        return request

    def parse_response(self, response: UDSResponse) -> RequestTransferExitResponse:
        """Parse RequestTransferExit response.

        Response format:
            [0] = 0x77 (service ID + 0x40)
            [1:] = Transfer request parameter (optional)

        Args:
            response: UDSResponse from service.

        Returns:
            RequestTransferExitResponse with parsed values.

        Raises:
            UDSResponseError: If response format is invalid.
        """
        self.validate_response_format(response, min_length=1)

        transfer_param = UDSResponseParser.extract_bytes(response, 1)

        return RequestTransferExitResponse(transfer_request_parameter=transfer_param)
