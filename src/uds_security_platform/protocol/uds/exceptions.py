"""UDS protocol-specific exceptions."""

from __future__ import annotations

from uds_security_platform.core import ProtocolError
from uds_security_platform.protocol.uds.constants import NegativeResponseCode


class UDSError(ProtocolError):
    """Base exception for UDS protocol errors."""


class UDSRequestError(UDSError):
    """Raised when UDS request construction fails."""


class UDSResponseError(UDSError):
    """Raised when UDS response parsing fails."""


class UDSNegativeResponseError(UDSResponseError):
    """Raised when ECU returns a negative response (0x7F)."""

    def __init__(
        self,
        service_id: int,
        response_code: int,
        message: str | None = None,
    ) -> None:
        """Initialize negative response error.

        Args:
            service_id: Original service ID that was rejected.
            response_code: Negative response code (0x10-0x7E).
            message: Optional custom message.
        """
        self.service_id = service_id
        self.response_code = response_code
        self.code_name = self._get_code_name(response_code)
        
        if message is None:
            message = f"Negative response: {self.code_name} (0x{response_code:02X})"
        
        super().__init__(message)

    @staticmethod
    def _get_code_name(code: int) -> str:
        """Get human-readable name for response code."""
        try:
            return NegativeResponseCode(code).name
        except ValueError:
            return f"Unknown(0x{code:02X})"


class UDSServiceNotSupportedError(UDSError):
    """Raised when requested UDS service is not supported."""


class UDSSessionError(UDSError):
    """Raised when diagnostic session operations fail."""


class UDSSessionNotActivatedError(UDSSessionError):
    """Raised when operation requires active session but none is active."""


class UDSSessionTimeoutError(UDSSessionError):
    """Raised when diagnostic session times out."""


class UDSSecurityAccessError(UDSError):
    """Raised when security access fails."""


class UDSInvalidSecurityKeyError(UDSSecurityAccessError):
    """Raised when invalid security key is provided."""


class UDSSecurityAccessDeniedError(UDSSecurityAccessError):
    """Raised when ECU denies security access."""


class UDSDownloadError(UDSError):
    """Raised when download (flash programming) operations fail."""


class UDSTransferError(UDSError):
    """Raised when data transfer operations fail."""


class UDSDataFormatError(UDSError):
    """Raised when UDS message format is invalid."""


class UDSTimeoutError(UDSError):
    """Raised when UDS operation times out."""


class UDSSequenceError(UDSError):
    """Raised when UDS service call sequence is incorrect."""
