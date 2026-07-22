"""SecurityAccess service (0x27)."""

from __future__ import annotations

from dataclasses import dataclass

from uds_security_platform.protocol.uds.base import UDSRequest, UDSResponse, UDSService
from uds_security_platform.protocol.uds.constants import UDSServiceId
from uds_security_platform.protocol.uds.exceptions import UDSRequestError, UDSResponseError
from uds_security_platform.protocol.uds.request import UDSRequestBuilder
from uds_security_platform.protocol.uds.response import UDSResponseParser


@dataclass(slots=True)
class SecurityAccessResponse:
    """Response from SecurityAccess service."""

    seed: bytes | None = None  # For seed request
    success: bool = False  # For key submission


class SecurityAccessService(UDSService):
    """SecurityAccess service (0x27).

    Two-level authentication:
    1. Request seed (odd sub-function: 0x01, 0x03, 0x05, ...)
    2. Send security key (even sub-function: 0x02, 0x04, 0x06, ...)
    """

    service_id = 0x27

    def build_request(
        self,
        sub_function: int | None = None,
        key: bytes | None = None,
        **kwargs: object,
    ) -> UDSRequest:
        """Build SecurityAccess request.

        Args:
            sub_function: Security level (0x01-0xFE, odd=seed, even=key).
            key: Security key for even sub-functions.

        Returns:
            UDSRequest for security access.

        Raises:
            UDSRequestError: If parameters are invalid.
        """
        if sub_function is None:
            raise UDSRequestError("sub_function is required")

        if not isinstance(sub_function, int) or not 0x01 <= sub_function <= 0xFE:
            raise UDSRequestError(f"Invalid sub_function: 0x{sub_function:02X}")

        # Even sub-functions are key submission and require key parameter
        if sub_function % 2 == 0 and key is None:
            raise UDSRequestError(
                f"Sending key (sub-function 0x{sub_function:02X}) requires key parameter"
            )

        if key is not None and not isinstance(key, (bytes, bytearray)):
            raise UDSRequestError(f"key must be bytes, got {type(key)}")

        request = UDSRequestBuilder.build(self.service_id, sub_function=sub_function)
        if key is not None:
            request = UDSRequestBuilder.append_data(request, key)

        return request

    def parse_response(self, response: UDSResponse) -> SecurityAccessResponse:
        """Parse SecurityAccess response.

        Response format for seed:
            [0] = 0x67 (service ID + 0x40)
            [1:] = Seed bytes

        Response format for key:
            [0] = 0x67 (service ID + 0x40)
            (no additional data = success)

        Args:
            response: UDSResponse from service.

        Returns:
            SecurityAccessResponse with parsed values.

        Raises:
            UDSResponseError: If response format is invalid.
        """
        self.validate_response_format(response, min_length=1)

        if len(response.payload) > 1:
            # Seed response
            seed = response.payload[1:]
            return SecurityAccessResponse(seed=seed, success=False)
        else:
            # Key submission success
            return SecurityAccessResponse(seed=None, success=True)
