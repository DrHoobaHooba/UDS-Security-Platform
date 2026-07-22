"""UDS response parser utilities."""

from __future__ import annotations

from dataclasses import dataclass

from uds_security_platform.protocol.uds.base import UDSResponse
from uds_security_platform.protocol.uds.constants import AddressLengthFormatIdentifier
from uds_security_platform.protocol.uds.exceptions import UDSResponseError


class UDSResponseParser:
    """Parser for UDS responses with format validation."""

    @staticmethod
    def extract_bytes(
        response: UDSResponse,
        start_index: int = 1,
        length: int | None = None,
    ) -> bytes:
        """Extract data from response payload.

        Args:
            response: UDSResponse object.
            start_index: Byte offset to start extraction (default: after SID).
            length: Number of bytes to extract (None = remaining).

        Returns:
            Extracted bytes.

        Raises:
            UDSResponseError: If extraction fails.
        """
        if start_index < 0 or start_index >= len(response.payload):
            raise UDSResponseError(
                f"Start index {start_index} out of range (payload length: {len(response.payload)})"
            )

        data = response.payload[start_index:]
        if length is not None:
            if length < 0 or length > len(data):
                raise UDSResponseError(
                    f"Cannot extract {length} bytes from {len(data)} available"
                )
            data = data[:length]

        return data

    @staticmethod
    def extract_uint8(response: UDSResponse, index: int = 1) -> int:
        """Extract 8-bit unsigned integer from response."""
        if index < 0 or index >= len(response.payload):
            raise UDSResponseError(f"Index {index} out of range")
        return response.payload[index]

    @staticmethod
    def extract_uint16(response: UDSResponse, index: int = 1, big_endian: bool = True) -> int:
        """Extract 16-bit unsigned integer from response."""
        if index < 0 or index + 2 > len(response.payload):
            raise UDSResponseError(f"Cannot extract uint16 at index {index}")
        byteorder = "big" if big_endian else "little"
        return int.from_bytes(response.payload[index : index + 2], byteorder=byteorder)

    @staticmethod
    def extract_uint32(response: UDSResponse, index: int = 1, big_endian: bool = True) -> int:
        """Extract 32-bit unsigned integer from response."""
        if index < 0 or index + 4 > len(response.payload):
            raise UDSResponseError(f"Cannot extract uint32 at index {index}")
        byteorder = "big" if big_endian else "little"
        return int.from_bytes(response.payload[index : index + 4], byteorder=byteorder)

    @staticmethod
    def extract_data_identifiers(response: UDSResponse) -> dict[int, bytes]:
        """Extract data identifiers and their values from ReadDataByIdentifier response.

        Args:
            response: Response from 0x22 service.

        Returns:
            Dictionary mapping DID to data bytes.

        Raises:
            UDSResponseError: If format is invalid.
        """
        result = {}
        index = 1  # Skip service ID

        while index < len(response.payload):
            if index + 2 > len(response.payload):
                raise UDSResponseError("Incomplete DID in response")

            did = int.from_bytes(response.payload[index : index + 2], byteorder="big")
            index += 2

            # Remaining payload is data for this DID
            if index < len(response.payload):
                data = response.payload[index:]
                result[did] = data
                break
            else:
                result[did] = b""

        return result

    @staticmethod
    def extract_security_key_seed(response: UDSResponse) -> bytes:
        """Extract security key seed from SecurityAccess response.

        Args:
            response: Response from 0x27 service (request seed).

        Returns:
            Security key seed bytes.

        Raises:
            UDSResponseError: If format is invalid.
        """
        if len(response.payload) < 2:
            raise UDSResponseError("Security seed response too short")
        return response.payload[1:]  # Skip service ID

    @staticmethod
    def extract_transfer_parameters(response: UDSResponse) -> TransferParameters:
        """Extract transfer parameters from RequestDownload response.

        Args:
            response: Response from 0x34 service.

        Returns:
            TransferParameters object.

        Raises:
            UDSResponseError: If format is invalid.
        """
        if len(response.payload) < 2:
            raise UDSResponseError("RequestDownload response too short")

        lfid = response.payload[1]  # Length format identifier
        address_len, length_len = AddressLengthFormatIdentifier.parse(lfid)

        if len(response.payload) < 2 + address_len + length_len:
            raise UDSResponseError(
                f"RequestDownload response too short: need {2 + address_len + length_len} bytes"
            )

        max_block_length = int.from_bytes(
            response.payload[2 : 2 + length_len],
            byteorder="big",
        )

        return TransferParameters(
            max_block_length=max_block_length,
            length_format=length_len,
        )

    @staticmethod
    def extract_routine_result(response: UDSResponse) -> bytes:
        """Extract routine result from RoutineControl response.

        Args:
            response: Response from 0x31 service.

        Returns:
            Routine result bytes.

        Raises:
            UDSResponseError: If format is invalid.
        """
        if len(response.payload) < 4:
            raise UDSResponseError("RoutineControl response too short")
        # Format: SID + sub-function + routine_id (2 bytes) + result
        return response.payload[4:]


@dataclass(slots=True)
class TransferParameters:
    """Parameters for data transfer operations."""

    max_block_length: int
    length_format: int


@dataclass(slots=True)
class SessionInfo:
    """Information about active diagnostic session."""

    session_type: int
    p2_ms: int  # Standard response timeout
    p2_star_ms: int  # Extended response timeout
