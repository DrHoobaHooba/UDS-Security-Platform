"""DiagnosticSessionControl service (0x10)."""

from __future__ import annotations

from dataclasses import dataclass

from uds_security_platform.protocol.uds.base import UDSRequest, UDSResponse, UDSService
from uds_security_platform.protocol.uds.constants import DiagnosticSessionType, UDSServiceId
from uds_security_platform.protocol.uds.exceptions import UDSRequestError
from uds_security_platform.protocol.uds.request import UDSRequestBuilder
from uds_security_platform.protocol.uds.response import UDSResponseParser


@dataclass(slots=True)
class SessionControlResponse:
    """Response from DiagnosticSessionControl service."""

    session_type: int
    p2_ms: int
    p2_star_ms: int


class DiagnosticSessionControlService(UDSService):
    """DiagnosticSessionControl service (0x10).

    Used to switch between different diagnostic session types:
    - Default Session (0x01)
    - Programming Session (0x10)
    - Extended Diagnostic Session (0x03)
    - Safety System Diagnostic Session (0x04)
    """

    service_id = 0x10

    def build_request(self, session_type: int | None = None, **kwargs: object) -> UDSRequest:
        """Build DiagnosticSessionControl request.

        Args:
            session_type: DiagnosticSessionType value (0x01-0x04).

        Returns:
            UDSRequest for session control.

        Raises:
            UDSRequestError: If parameters are invalid.
        """
        if session_type is None:
            raise UDSRequestError("session_type is required")

        if not isinstance(session_type, int) or not 0x01 <= session_type <= 0x04:
            raise UDSRequestError(f"Invalid session_type: 0x{session_type:02X}")

        return UDSRequestBuilder.build(self.service_id, sub_function=session_type)

    def parse_response(self, response: UDSResponse) -> SessionControlResponse:
        """Parse DiagnosticSessionControl response.

        Response format:
            [0] = 0x50 (service ID + 0x40)
            [1] = Session type
            [2:4] = P2 timeout (milliseconds)
            [4:6] = P2* timeout (milliseconds)

        Args:
            response: UDSResponse from service.

        Returns:
            SessionControlResponse with parsed values.

        Raises:
            UDSResponseError: If response format is invalid.
        """
        self.validate_response_format(response, min_length=6)

        session_type = UDSResponseParser.extract_uint8(response, 1)
        p2_ms = UDSResponseParser.extract_uint16(response, 2)
        p2_star_ms = UDSResponseParser.extract_uint16(response, 4)

        return SessionControlResponse(
            session_type=session_type,
            p2_ms=p2_ms,
            p2_star_ms=p2_star_ms,
        )
