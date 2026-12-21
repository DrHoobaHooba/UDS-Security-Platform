"""UDS Client Framework - High-level diagnostic client."""

from uds_security_platform.client.ecu_client import (
    ECUClient,
    ECUClientConfig,
    ECUClientError,
)
from uds_security_platform.client.doip_adapter import DoipTransportAdapter
from uds_security_platform.client.health import HealthMonitor
from uds_security_platform.client.isotp_adapter import IsoTpTransportAdapter
from uds_security_platform.client.request_scheduler import (
    RequestPriority,
    RequestScheduler,
    RequestStats,
    ScheduledRequest,
    SchedulerError,
)
from uds_security_platform.client.security_manager import (
    SecurityAccessDeniedError,
    SecurityAlgorithm,
    SecurityError,
    SecurityManager,
    XORSecurityAlgorithm,
)
from uds_security_platform.client.session_manager import (
    SessionError,
    SessionInfo,
    SessionManager,
)
from uds_security_platform.client.transport_adapter import (
    MockTransportAdapter,
    TransportAdapter,
    TransportConfig,
    TransportError,
    TransportTimeoutError,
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
    "IsoTpTransportAdapter",
    "DoipTransportAdapter",
    "HealthMonitor",
]
