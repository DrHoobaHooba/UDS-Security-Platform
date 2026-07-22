"""UDS protocol contracts for service-level request and response handling."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from uds_security_platform.protocol.base import ProtocolRequest


@dataclass(slots=True)
class UdsResponse:
    """Normalized UDS response envelope.

    Attributes:
        raw: Raw payload bytes returned from ECU.
        is_positive: Whether the response is positive.
        service_id: Response SID if available.
        nrc: Negative response code when available.
        response_time_ms: Measured response duration in milliseconds.
    """

    raw: bytes
    is_positive: bool
    service_id: int | None
    nrc: int | None = None
    response_time_ms: int | None = None


class UdsClientInterface(ABC):
    """Contract for UDS service invocation against a target ECU."""

    @abstractmethod
    def send_service(self, request: ProtocolRequest) -> UdsResponse:
        """Send a UDS service request and return a normalized response."""
