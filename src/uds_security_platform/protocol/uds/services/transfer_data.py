"""TransferData service (0x36)."""

from __future__ import annotations

from dataclasses import dataclass

from uds_security_platform.protocol.uds.base import UDSRequest, UDSResponse, UDSService
from uds_security_platform.protocol.uds.constants import UDSServiceId
from uds_security_platform.protocol.uds.exceptions import UDSRequestError
from uds_security_platform.protocol.uds.request import UDSRequestBuilder
from uds_security_platform.protocol.uds.response import UDSResponseParser


@dataclass(slots=True)
class TransferDataResponse:
    """Response from TransferData service."""

    block_sequence_counter: int
    transfer_request_parameter: bytes


class TransferDataService(UDSService):
    """TransferData service (0x36).

    Transfer data blocks after RequestDownload.
    Used for firmware/software download programming.
    """

    service_id = 0x36

    def build_request(
        self,
        block_sequence_counter: int | None = None,
        transfer_request_parameter: bytes | None = None,
        **kwargs: object,
    ) -> UDSRequest:
        """Build TransferData request.

        Args:
            block_sequence_counter: Counter (0x00-0xFF, wraps around).
            transfer_request_parameter: Data block to transfer.

        Returns:
            UDSRequest for data transfer.

        Raises:
            UDSRequestError: If parameters are invalid.
        """
        if block_sequence_counter is None:
            raise UDSRequestError("block_sequence_counter is required")

        if not isinstance(block_sequence_counter, int) or not 0x00 <= block_sequence_counter <= 0xFF:
            raise UDSRequestError(f"Invalid block_sequence_counter: {block_sequence_counter}")

        if transfer_request_parameter is None:
            raise UDSRequestError("transfer_request_parameter (data) is required")

        if not isinstance(transfer_request_parameter, (bytes, bytearray)):
            raise UDSRequestError("transfer_request_parameter must be bytes")

        request = UDSRequestBuilder.build(
            self.service_id,
            sub_function=block_sequence_counter,
        )
        request = UDSRequestBuilder.append_data(request, transfer_request_parameter)

        return request

    def parse_response(self, response: UDSResponse) -> TransferDataResponse:
        """Parse TransferData response.

        Response format:
            [0] = 0x76 (service ID + 0x40)
            [1] = Block sequence counter
            [2:] = Transfer request parameter (optional)

        Args:
            response: UDSResponse from service.

        Returns:
            TransferDataResponse with parsed values.

        Raises:
            UDSResponseError: If response format is invalid.
        """
        self.validate_response_format(response, min_length=2)

        block_seq = UDSResponseParser.extract_uint8(response, 1)
        transfer_param = UDSResponseParser.extract_bytes(response, 2)

        return TransferDataResponse(
            block_sequence_counter=block_seq,
            transfer_request_parameter=transfer_param,
        )
