"""ReadDataByIdentifier service (0x22)."""

from __future__ import annotations

from dataclasses import dataclass

from uds_security_platform.protocol.uds.base import UDSRequest, UDSResponse, UDSService
from uds_security_platform.protocol.uds.constants import UDSServiceId
from uds_security_platform.protocol.uds.exceptions import UDSRequestError
from uds_security_platform.protocol.uds.request import UDSRequestBuilder
from uds_security_platform.protocol.uds.response import UDSResponseParser


@dataclass(slots=True)
class ReadDataByIdentifierResponse:
    """Response from ReadDataByIdentifier service."""

    data_identifiers: dict[int, bytes]


class ReadDataByIdentifierService(UDSService):
    """ReadDataByIdentifier service (0x22).

    Read data from ECU by data identifier (DID).
    Multiple DIDs can be read in a single request.
    """

    service_id = 0x22

    def build_request(self, data_identifiers: list[int] | None = None, **kwargs: object) -> UDSRequest:
        """Build ReadDataByIdentifier request.

        Args:
            data_identifiers: List of DIDs to read (0x0000-0xFFFF).

        Returns:
            UDSRequest for reading data.

        Raises:
            UDSRequestError: If parameters are invalid.
        """
        if data_identifiers is None:
            raise UDSRequestError("data_identifiers is required")

        if not isinstance(data_identifiers, list) or not data_identifiers:
            raise UDSRequestError("data_identifiers must be non-empty list")

        request = UDSRequestBuilder.build(self.service_id)

        for did in data_identifiers:
            if not isinstance(did, int) or not 0x0000 <= did <= 0xFFFF:
                raise UDSRequestError(f"Invalid DID: 0x{did:04X}")

            did_bytes = did.to_bytes(2, byteorder="big")
            request = UDSRequestBuilder.append_data(request, did_bytes)

        return request

    def parse_response(self, response: UDSResponse) -> ReadDataByIdentifierResponse:
        """Parse ReadDataByIdentifier response.

        Response format:
            [0] = 0x62 (service ID + 0x40)
            [1:] = DID data (may contain multiple DIDs with their values)

        Args:
            response: UDSResponse from service.

        Returns:
            ReadDataByIdentifierResponse with parsed DIDs and values.

        Raises:
            UDSResponseError: If response format is invalid.
        """
        self.validate_response_format(response, min_length=1)

        data_ids = UDSResponseParser.extract_data_identifiers(response)

        return ReadDataByIdentifierResponse(data_identifiers=data_ids)
