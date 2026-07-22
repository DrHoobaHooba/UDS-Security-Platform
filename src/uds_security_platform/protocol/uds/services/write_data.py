"""WriteDataByIdentifier service (0x2E)."""

from __future__ import annotations

from dataclasses import dataclass

from uds_security_platform.protocol.uds.base import UDSRequest, UDSResponse, UDSService
from uds_security_platform.protocol.uds.constants import UDSServiceId
from uds_security_platform.protocol.uds.exceptions import UDSRequestError
from uds_security_platform.protocol.uds.request import UDSRequestBuilder
from uds_security_platform.protocol.uds.response import UDSResponseParser


@dataclass(slots=True)
class WriteDataByIdentifierResponse:
    """Response from WriteDataByIdentifier service."""

    data_identifiers: list[int]


class WriteDataByIdentifierService(UDSService):
    """WriteDataByIdentifier service (0x2E).

    Write data to ECU by data identifier (DID).
    Multiple DIDs can be written in a single request.
    """

    service_id = 0x2E

    def build_request(
        self,
        data_identifiers: dict[int, bytes] | None = None,
        **kwargs: object,
    ) -> UDSRequest:
        """Build WriteDataByIdentifier request.

        Args:
            data_identifiers: Dictionary mapping DID to data bytes.

        Returns:
            UDSRequest for writing data.

        Raises:
            UDSRequestError: If parameters are invalid.
        """
        if data_identifiers is None:
            raise UDSRequestError("data_identifiers is required")

        if not isinstance(data_identifiers, dict) or not data_identifiers:
            raise UDSRequestError("data_identifiers must be non-empty dict")

        request = UDSRequestBuilder.build(self.service_id)

        for did, data in data_identifiers.items():
            if not isinstance(did, int) or not 0x0000 <= did <= 0xFFFF:
                raise UDSRequestError(f"Invalid DID: 0x{did:04X}")

            if not isinstance(data, (bytes, bytearray)):
                raise UDSRequestError(f"Data for DID 0x{did:04X} must be bytes")

            did_bytes = did.to_bytes(2, byteorder="big")
            request = UDSRequestBuilder.append_data(request, did_bytes, data)

        return request

    def parse_response(self, response: UDSResponse) -> WriteDataByIdentifierResponse:
        """Parse WriteDataByIdentifier response.

        Response format:
            [0] = 0x6E (service ID + 0x40)
            [1:] = DIDs written (2 bytes each)

        Args:
            response: UDSResponse from service.

        Returns:
            WriteDataByIdentifierResponse with list of written DIDs.

        Raises:
            UDSResponseError: If response format is invalid.
        """
        self.validate_response_format(response, min_length=1)

        dids = []
        index = 1
        while index + 2 <= len(response.payload):
            did = int.from_bytes(response.payload[index : index + 2], byteorder="big")
            dids.append(did)
            index += 2

        return WriteDataByIdentifierResponse(data_identifiers=dids)
