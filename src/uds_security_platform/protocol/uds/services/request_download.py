"""RequestDownload service (0x34)."""

from __future__ import annotations

from dataclasses import dataclass

from uds_security_platform.protocol.uds.base import UDSRequest, UDSResponse, UDSService
from uds_security_platform.protocol.uds.constants import AddressLengthFormatIdentifier, UDSServiceId
from uds_security_platform.protocol.uds.exceptions import UDSRequestError
from uds_security_platform.protocol.uds.request import UDSRequestBuilder
from uds_security_platform.protocol.uds.response import UDSResponseParser


@dataclass(slots=True)
class RequestDownloadResponse:
    """Response from RequestDownload service."""

    max_block_length: int
    length_format: int


class RequestDownloadService(UDSService):
    """RequestDownload service (0x34).

    Prepare ECU for receiving firmware/data download via TransferData.
    """

    service_id = 0x34

    def build_request(
        self,
        address: int | None = None,
        length: int | None = None,
        data_format_identifier: int = 0x00,
        address_length: int = 4,
        length_format: int = 4,
        **kwargs: object,
    ) -> UDSRequest:
        """Build RequestDownload request.

        Args:
            address: Download address (0x00000000-0xFFFFFFFF).
            length: Data length to download.
            data_format_identifier: Format (0x00=uncompressed, 0x10=compressed, etc.).
            address_length: Address field length (1-8 bytes).
            length_format: Length field length (1-8 bytes).

        Returns:
            UDSRequest for download request.

        Raises:
            UDSRequestError: If parameters are invalid.
        """
        if address is None or length is None:
            raise UDSRequestError("address and length are required")

        if not 0x00000000 <= address <= 0xFFFFFFFF:
            raise UDSRequestError(f"Invalid address: 0x{address:08X}")

        if length < 0 or length > 0xFFFFFFFF:
            raise UDSRequestError(f"Invalid length: {length}")

        alfid = AddressLengthFormatIdentifier.create(address_length, length_format)

        address_bytes = address.to_bytes(address_length, byteorder="big")
        length_bytes = length.to_bytes(length_format, byteorder="big")

        return UDSRequestBuilder.build(
            self.service_id,
            sub_function=data_format_identifier,
            alfid=bytes([alfid]),
            addr=address_bytes,
            length=length_bytes,
        )

    def parse_response(self, response: UDSResponse) -> RequestDownloadResponse:
        """Parse RequestDownload response.

        Response format:
            [0] = 0x74 (service ID + 0x40)
            [1] = Length format identifier (LFID)
            [2:] = Max block length

        Args:
            response: UDSResponse from service.

        Returns:
            RequestDownloadResponse with max block length.

        Raises:
            UDSResponseError: If response format is invalid.
        """
        self.validate_response_format(response, min_length=2)

        params = UDSResponseParser.extract_transfer_parameters(response)

        return RequestDownloadResponse(
            max_block_length=params.max_block_length,
            length_format=params.length_format,
        )
