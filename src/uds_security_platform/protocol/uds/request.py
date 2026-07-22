"""UDS request builder utilities."""

from __future__ import annotations

from uds_security_platform.protocol.uds.base import UDSRequest
from uds_security_platform.protocol.uds.exceptions import UDSRequestError


class UDSRequestBuilder:
    """Builder for constructing UDS requests with validation.

    This class provides helper methods for building properly formatted
    UDS requests according to ISO 14229-1.
    """

    @staticmethod
    def build(service_id: int, sub_function: int | None = None, **data: bytes) -> UDSRequest:
        """Build a UDS request.

        Args:
            service_id: UDS service identifier (0x10-0x3E).
            sub_function: Optional sub-function byte.
            **data: Additional data to append (keyed by arbitrary names).

        Returns:
            Constructed UDSRequest.

        Raises:
            UDSRequestError: If request construction fails.
        """
        if not 0x10 <= service_id <= 0x3E:
            raise UDSRequestError(f"Invalid service ID: 0x{service_id:02X}")

        payload = bytearray([service_id])

        if sub_function is not None:
            if not 0x00 <= sub_function <= 0xFF:
                raise UDSRequestError(f"Invalid sub-function: 0x{sub_function:02X}")
            payload.append(sub_function)

        # Append additional data in order of values
        for value in data.values():
            if isinstance(value, bytes):
                payload.extend(value)
            elif isinstance(value, bytearray):
                payload.extend(value)
            elif isinstance(value, int):
                payload.append(value)
            else:
                raise UDSRequestError(f"Invalid data type: {type(value)}")

        if len(payload) > 4095:
            raise UDSRequestError(f"Request too large: {len(payload)} bytes")

        return UDSRequest(service_id=service_id, payload=bytes(payload))

    @staticmethod
    def append_data(request: UDSRequest, *data_items: bytes | bytearray | int) -> UDSRequest:
        """Append data to an existing request.

        Args:
            request: Base request to extend.
            *data_items: Data to append.

        Returns:
            New UDSRequest with appended data.

        Raises:
            UDSRequestError: If data cannot be appended.
        """
        payload = bytearray(request.payload)

        for item in data_items:
            if isinstance(item, (bytes, bytearray)):
                payload.extend(item)
            elif isinstance(item, int):
                payload.append(item)
            else:
                raise UDSRequestError(f"Invalid data type: {type(item)}")

        if len(payload) > 4095:
            raise UDSRequestError(f"Request too large: {len(payload)} bytes")

        return UDSRequest(service_id=request.service_id, payload=bytes(payload))

    @staticmethod
    def with_data_identifier(service_id: int, data_id: int, **data: bytes) -> UDSRequest:
        """Build request for data identifier services (0x22, 0x2E).

        Args:
            service_id: Service ID (0x22 or 0x2E).
            data_id: Data identifier (0x0000-0xFFFF, 2 bytes).
            **data: Optional additional data.

        Returns:
            Constructed UDSRequest.

        Raises:
            UDSRequestError: If request construction fails.
        """
        if not 0x0000 <= data_id <= 0xFFFF:
            raise UDSRequestError(f"Invalid data ID: 0x{data_id:04X}")

        data_id_bytes = data_id.to_bytes(2, byteorder="big")
        return UDSRequestBuilder.build(service_id, None, did=data_id_bytes, **data)

    @staticmethod
    def with_routine_id(
        routine_id: int,
        sub_function: int = 0x01,
        **data: bytes,
    ) -> UDSRequest:
        """Build request for RoutineControl service (0x31).

        Args:
            routine_id: Routine identifier (0x0000-0xFFFF, 2 bytes).
            sub_function: Start (0x01), Stop (0x02), or Results (0x03).
            **data: Optional additional data.

        Returns:
            Constructed UDSRequest.

        Raises:
            UDSRequestError: If request construction fails.
        """
        if not 0x0000 <= routine_id <= 0xFFFF:
            raise UDSRequestError(f"Invalid routine ID: 0x{routine_id:04X}")
        if not 0x01 <= sub_function <= 0x03:
            raise UDSRequestError(f"Invalid sub-function: 0x{sub_function:02X}")

        routine_id_bytes = routine_id.to_bytes(2, byteorder="big")
        return UDSRequestBuilder.build(0x31, sub_function, rid=routine_id_bytes, **data)

    @staticmethod
    def parse_multi_did_response(payload: bytes, start_index: int = 1) -> dict[int, bytes]:
        """Parse response containing multiple data identifiers.

        Args:
            payload: Response payload starting with service ID.
            start_index: Index where DID data begins (after service ID).

        Returns:
            Dictionary mapping DID to their data.

        Raises:
            UDSRequestError: If format is invalid.
        """
        if len(payload) < start_index:
            raise UDSRequestError(f"Payload too short: {len(payload)} bytes")

        result = {}
        index = start_index

        while index + 2 <= len(payload):
            data_id = int.from_bytes(payload[index : index + 2], byteorder="big")
            index += 2

            # Find length (until next DID or end of payload)
            next_did_index = index
            while next_did_index + 2 <= len(payload):
                potential_did = int.from_bytes(payload[next_did_index : next_did_index + 2], byteorder="big")
                # Simple heuristic: DIDs are typically in ranges, assume if we see typical pattern
                next_did_index += 1

            data = payload[index:next_did_index]
            result[data_id] = data
            index = next_did_index

        return result
