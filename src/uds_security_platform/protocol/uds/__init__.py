"""UDS protocol layer for ISO 14229-1 diagnostic services."""

from uds_security_platform.protocol.uds.base import UDSRequest, UDSResponse, UDSService
from uds_security_platform.protocol.uds.constants import (
    DiagnosticSessionType,
    ECUResetType,
    NegativeResponseCode,
    RoutineControlType,
    UDSServiceId,
)
from uds_security_platform.protocol.uds.exceptions import (
    UDSError,
    UDSNegativeResponseError,
    UDSRequestError,
    UDSResponseError,
    UDSServiceNotSupportedError,
    UDSSessionError,
    UDSSessionNotActivatedError,
    UDSSessionTimeoutError,
)
from uds_security_platform.protocol.uds.registry import UDSServiceRegistry
from uds_security_platform.protocol.uds.request import UDSRequestBuilder
from uds_security_platform.protocol.uds.response import UDSResponseParser, SessionInfo, TransferParameters
from uds_security_platform.protocol.uds.session import DiagnosticSessionManager
from uds_security_platform.protocol.uds.services import (
    CommunicationControlService,
    DiagnosticSessionControlService,
    ECUResetService,
    ReadDataByIdentifierService,
    RequestDownloadService,
    RequestTransferExitService,
    RoutineControlService,
    SecurityAccessService,
    TesterPresentService,
    TransferDataService,
    WriteDataByIdentifierService,
)

# Legacy interfaces (for backward compatibility)
try:
    from .interfaces import UdsClientInterface, UdsResponse as UdsClientResponse
except ImportError:
    UdsClientInterface = None
    UdsClientResponse = None

__all__ = [
    "UDSRequest",
    "UDSResponse",
    "UDSService",
    "UDSServiceId",
    "DiagnosticSessionType",
    "ECUResetType",
    "RoutineControlType",
    "NegativeResponseCode",
    "UDSError",
    "UDSRequestError",
    "UDSResponseError",
    "UDSNegativeResponseError",
    "UDSServiceNotSupportedError",
    "UDSSessionError",
    "UDSSessionNotActivatedError",
    "UDSSessionTimeoutError",
    "UDSRequestBuilder",
    "UDSResponseParser",
    "SessionInfo",
    "TransferParameters",
    "DiagnosticSessionManager",
    "UDSServiceRegistry",
    "DiagnosticSessionControlService",
    "ECUResetService",
    "SecurityAccessService",
    "CommunicationControlService",
    "ReadDataByIdentifierService",
    "WriteDataByIdentifierService",
    "RoutineControlService",
    "TesterPresentService",
    "RequestDownloadService",
    "TransferDataService",
    "RequestTransferExitService",
]
