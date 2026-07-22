"""RoutineControl service (0x31)."""

from __future__ import annotations

from dataclasses import dataclass

from uds_security_platform.protocol.uds.base import UDSRequest, UDSResponse, UDSService
from uds_security_platform.protocol.uds.constants import RoutineControlType, UDSServiceId
from uds_security_platform.protocol.uds.exceptions import UDSRequestError
from uds_security_platform.protocol.uds.request import UDSRequestBuilder
from uds_security_platform.protocol.uds.response import UDSResponseParser


@dataclass(slots=True)
class RoutineControlResponse:
    """Response from RoutineControl service."""

    routine_id: int
    sub_function: int
    result: bytes


class RoutineControlService(UDSService):
    """RoutineControl service (0x31).

    Control diagnostic routines:
    - Start Routine (0x01)
    - Stop Routine (0x02)
    - Request Routine Results (0x03)
    """

    service_id = 0x31

    def build_request(
        self,
        routine_id: int | None = None,
        sub_function: int = 0x01,
        routine_option_record: bytes | None = None,
        **kwargs: object,
    ) -> UDSRequest:
        """Build RoutineControl request.

        Args:
            routine_id: Routine identifier (0x0000-0xFFFF).
            sub_function: RoutineControlType (0x01, 0x02, or 0x03).
            routine_option_record: Optional routine parameters.

        Returns:
            UDSRequest for routine control.

        Raises:
            UDSRequestError: If parameters are invalid.
        """
        if routine_id is None:
            raise UDSRequestError("routine_id is required")

        if not isinstance(routine_id, int) or not 0x0000 <= routine_id <= 0xFFFF:
            raise UDSRequestError(f"Invalid routine_id: 0x{routine_id:04X}")

        if not isinstance(sub_function, int) or not 0x01 <= sub_function <= 0x03:
            raise UDSRequestError(f"Invalid sub_function: 0x{sub_function:02X}")

        routine_id_bytes = routine_id.to_bytes(2, byteorder="big")
        request = UDSRequestBuilder.build(
            self.service_id,
            sub_function=sub_function,
            rid=routine_id_bytes,
        )

        if routine_option_record is not None:
            if not isinstance(routine_option_record, (bytes, bytearray)):
                raise UDSRequestError("routine_option_record must be bytes")
            request = UDSRequestBuilder.append_data(request, routine_option_record)

        return request

    def parse_response(self, response: UDSResponse) -> RoutineControlResponse:
        """Parse RoutineControl response.

        Response format:
            [0] = 0x71 (service ID + 0x40)
            [1] = Sub-function
            [2:4] = Routine ID
            [4:] = Result

        Args:
            response: UDSResponse from service.

        Returns:
            RoutineControlResponse with parsed values.

        Raises:
            UDSResponseError: If response format is invalid.
        """
        self.validate_response_format(response, min_length=4)

        sub_function = UDSResponseParser.extract_uint8(response, 1)
        routine_id = UDSResponseParser.extract_uint16(response, 2)
        result = UDSResponseParser.extract_routine_result(response)

        return RoutineControlResponse(
            routine_id=routine_id,
            sub_function=sub_function,
            result=result,
        )
