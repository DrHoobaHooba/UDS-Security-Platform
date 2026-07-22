"""UDS Client Framework - High-level diagnostic client."""

from uds_security_platform.client.ecu_client import (
    ECUClient,
    ECUClientConfig,
    ECUClientError,
)
from uds_security_platform.client.session_manager import (
    SessionManager,
    SessionInfo,
    SessionError,
)
from uds_security_platform.client.security_manager import (
    SecurityManager,
    SecurityAlgorithm,
    XORSecurityAlgorithm,
    SecurityError,
    SecurityAccessDeniedError,
)
from uds_security_platform.client.request_scheduler import (
    RequestScheduler,
    RequestPriority,
    ScheduledRequest,
    RequestStats,
    SchedulerError,
)
from uds_security_platform.client.transport_adapter import (
    TransportAdapter,
    TransportConfig,
    TransportError,
    TransportTimeoutError,
    MockTransportAdapter,
)

__all__ = [
    "ECUClient",
    "ECUClientConfig",
    "ECUClientError",
    "SessionManager",
    "SessionInfo",
    "SessionError",
    "SecurityManager",
    "SecurityAlgorithm",
    "XORSecurityAlgorithm",
    "SecurityError",
    "SecurityAccessDeniedError",
    "RequestScheduler",
    "RequestPriority",
    "ScheduledRequest",
    "RequestStats",
    "SchedulerError",
    "TransportAdapter",
    "TransportConfig",
    "TransportError",
    "TransportTimeoutError",
    "MockTransportAdapter",
]
