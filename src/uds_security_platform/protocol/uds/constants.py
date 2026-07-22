"""UDS protocol constants following ISO 14229-1."""

from __future__ import annotations

from enum import IntEnum


class UDSServiceId(IntEnum):
    """UDS service identifiers per ISO 14229-1."""

    DiagnosticSessionControl = 0x10
    ECUReset = 0x11
    SecurityAccess = 0x27
    CommunicationControl = 0x28
    ReadDataByIdentifier = 0x22
    WriteDataByIdentifier = 0x2E
    RoutineControl = 0x31
    TesterPresent = 0x3E
    RequestDownload = 0x34
    TransferData = 0x36
    RequestTransferExit = 0x37


class DiagnosticSessionType(IntEnum):
    """Diagnostic session types (sub-function of 0x10)."""

    DefaultSession = 0x01
    ProgrammingSession = 0x10
    ExtendedDiagnosticSession = 0x03
    SafetySystemDiagnosticSession = 0x04


class ECUResetType(IntEnum):
    """ECU reset types (sub-function of 0x11)."""

    HardReset = 0x01
    KeyOffOnReset = 0x02
    SoftReset = 0x03
    EnableRapidPowerShutDown = 0x04
    DisableRapidPowerShutDown = 0x05


class CommunicationControlType(IntEnum):
    """Communication control types (sub-function of 0x28)."""

    EnableRxAndTx = 0x00
    EnableRxAndDisableTx = 0x01
    DisableRxAndEnableTx = 0x02
    DisableRxAndTx = 0x03


class RoutineControlType(IntEnum):
    """Routine control types (sub-function of 0x31)."""

    StartRoutine = 0x01
    StopRoutine = 0x02
    RequestRoutineResults = 0x03


class DownloadDataFormatIdentifier(IntEnum):
    """Data format identifier for RequestDownload (0x34)."""

    Uncompressed = 0x00
    Compressed = 0x10
    Encrypted = 0x20
    CompressedAndEncrypted = 0x30


class NegativeResponseCode(IntEnum):
    """Negative response codes (0x7F + service ID)."""

    GeneralReject = 0x10
    ServiceNotSupported = 0x11
    SubFunctionNotSupported = 0x12
    IncorrectMessageLengthOrInvalidFormat = 0x13
    ResponseTooLong = 0x14
    BusyRepeatRequest = 0x21
    ConditionsNotCorrect = 0x22
    RequestSequenceError = 0x24
    NoAccessToRequestedResource = 0x33
    SecurityAccessDenied = 0x35
    InvalidKey = 0x35
    ExceededNumberOfAttempts = 0x36
    RequiredTimeDelayNotExpired = 0x37
    DownloadNotAccepted = 0x70
    TransferDataNotAccepted = 0x71
    TransferExitNotAccepted = 0x72
    RequestTransferExitNotAccepted = 0x72
    RequestCodeNotReceived = 0x78
    RequestCodeReceivedExpired = 0x7E
    SecurityAccessRequestOutOfSequence = 0x24
    GeneralSecurityViolation = 0x33
    EngineIsRunning = 0x82
    EngineIsNotRunning = 0x83


class AddressLengthFormatIdentifier:
    """Address and length format identifier (0x34, 0x36, 0x37)."""

    @staticmethod
    def parse(identifier: int) -> tuple[int, int]:
        """Parse ALFID to get address length and data length bytes.

        Args:
            identifier: ALFID byte.

        Returns:
            Tuple of (address_bytes, data_length_bytes).
        """
        address_len = (identifier >> 4) & 0x0F
        data_len = identifier & 0x0F
        return address_len, data_len

    @staticmethod
    def create(address_len: int, data_len: int) -> int:
        """Create ALFID from address and data length.

        Args:
            address_len: Number of address bytes (1-8).
            data_len: Number of data length bytes (1-8).

        Returns:
            ALFID byte.
        """
        if not 1 <= address_len <= 8 or not 1 <= data_len <= 8:
            raise ValueError("address_len and data_len must be 1-8")
        return ((address_len & 0x0F) << 4) | (data_len & 0x0F)


# UDS response format constants
POSITIVE_RESPONSE_OFFSET = 0x40
NEGATIVE_RESPONSE_SID = 0x7F

# Timeout defaults (in seconds)
DEFAULT_P2_TIMEOUT = 1.0  # Standard timeout for response
DEFAULT_P2_STAR_TIMEOUT = 10.0  # Extended timeout for server-triggered operations

# Session timing parameters (per ISO 14229-1)
SESSION_TIMEOUT_MS = 5000  # Session inactivity timeout
TESTER_PRESENT_INTERVAL_MS = 3000  # TesterPresent keep-alive interval
