"""Crash and anomaly detection framework for UDS fuzzing campaigns."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class AnomalyRecord:
    """Structured record of a detected anomaly or crash."""

    anomaly_type: str
    severity: str  # CRITICAL / HIGH / MEDIUM / LOW
    request_hex: str
    response_hex: str | None
    description: str
    detector_name: str
    metadata: dict[str, Any] = field(default_factory=dict)


class AnomalyDetector(ABC):
    """Base class for pluggable anomaly detectors."""

    name: str = "base"

    @abstractmethod
    def detect(
        self,
        request: bytes,
        response: bytes | None,
        error: Exception | None,
        timing_ms: float,
    ) -> AnomalyRecord | None:
        """Inspect a request/response exchange and return anomaly if found."""


class TimeoutDetector(AnomalyDetector):
    """Detect response timeouts (potential ECU hang or DoS)."""

    name = "timeout_detector"

    def __init__(self, timeout_threshold_ms: float = 5000.0) -> None:
        self.threshold = timeout_threshold_ms

    def detect(self, request: bytes, response: bytes | None,
               error: Exception | None, timing_ms: float) -> AnomalyRecord | None:
        if response is None and error is None and timing_ms >= self.threshold:
            return AnomalyRecord(
                anomaly_type="TIMEOUT",
                severity="HIGH",
                request_hex=request.hex().upper(),
                response_hex=None,
                description=f"No response received after {timing_ms:.1f}ms (threshold: {self.threshold}ms)",
                detector_name=self.name,
                metadata={"timing_ms": timing_ms},
            )
        return None


class ExceptionCrashDetector(AnomalyDetector):
    """Detect transport-layer exceptions as potential crash indicators."""

    name = "exception_detector"

    def detect(self, request: bytes, response: bytes | None,
               error: Exception | None, timing_ms: float) -> AnomalyRecord | None:
        if error is None:
            return None
        return AnomalyRecord(
            anomaly_type="EXCEPTION",
            severity="HIGH",
            request_hex=request.hex().upper(),
            response_hex=None,
            description=f"Transport exception: {type(error).__name__}: {error}",
            detector_name=self.name,
            metadata={"exception_type": type(error).__name__, "exception_msg": str(error)},
        )


class MalformedResponseDetector(AnomalyDetector):
    """Detect malformed or protocol-violating responses."""

    name = "malformed_response_detector"

    def detect(self, request: bytes, response: bytes | None,
               error: Exception | None, timing_ms: float) -> AnomalyRecord | None:
        if response is None or len(response) == 0 or error is not None:
            return None

        first = response[0]
        # Not a valid positive or negative response SID
        if first != 0x7F and first < 0x40:
            return AnomalyRecord(
                anomaly_type="MALFORMED_RESPONSE",
                severity="MEDIUM",
                request_hex=request.hex().upper(),
                response_hex=response.hex().upper(),
                description=f"Response SID 0x{first:02X} is neither positive (>=0x40) nor NRC (0x7F)",
                detector_name=self.name,
            )

        # NRC too short
        if first == 0x7F and len(response) < 3:
            return AnomalyRecord(
                anomaly_type="MALFORMED_NEGATIVE_RESPONSE",
                severity="MEDIUM",
                request_hex=request.hex().upper(),
                response_hex=response.hex().upper(),
                description=f"Negative response too short: {len(response)} bytes (minimum 3)",
                detector_name=self.name,
            )
        return None


class TimingAnomalyDetector(AnomalyDetector):
    """Detect statistically unusual response times."""

    name = "timing_anomaly_detector"

    def __init__(self, slow_threshold_ms: float = 2000.0) -> None:
        self.slow_threshold = slow_threshold_ms
        self._timings: list[float] = []

    def detect(self, request: bytes, response: bytes | None,
               error: Exception | None, timing_ms: float) -> AnomalyRecord | None:
        self._timings.append(timing_ms)
        if timing_ms > self.slow_threshold:
            return AnomalyRecord(
                anomaly_type="SLOW_RESPONSE",
                severity="LOW",
                request_hex=request.hex().upper(),
                response_hex=response.hex().upper() if response else None,
                description=f"Unusually slow response: {timing_ms:.1f}ms (threshold: {self.slow_threshold}ms)",
                detector_name=self.name,
                metadata={"timing_ms": timing_ms},
            )
        return None


class UnexpectedPositiveResponseDetector(AnomalyDetector):
    """Flag positive responses to requests that should have been rejected."""

    name = "unexpected_positive_detector"

    def __init__(self, reject_service_ids: set[int] | None = None) -> None:
        # Services that should always NRC in default session
        self.reject_sids = reject_service_ids or {0x34, 0x36, 0x37, 0x2E}

    def detect(self, request: bytes, response: bytes | None,
               error: Exception | None, timing_ms: float) -> AnomalyRecord | None:
        if response is None or error is not None or not request:
            return None

        sid = request[0]
        if sid in self.reject_sids and response[0] == (sid + 0x40):
            return AnomalyRecord(
                anomaly_type="UNEXPECTED_POSITIVE_RESPONSE",
                severity="CRITICAL",
                request_hex=request.hex().upper(),
                response_hex=response.hex().upper(),
                description=(
                    f"Service 0x{sid:02X} returned positive response — "
                    f"this service should require authentication/session elevation"
                ),
                detector_name=self.name,
            )
        return None


class CrashDetector:
    """Composite crash and anomaly detector aggregating multiple detectors."""

    def __init__(self, detectors: list[AnomalyDetector] | None = None) -> None:
        self._detectors: list[AnomalyDetector] = detectors or [
            TimeoutDetector(),
            ExceptionCrashDetector(),
            MalformedResponseDetector(),
            TimingAnomalyDetector(),
            UnexpectedPositiveResponseDetector(),
        ]

    def register(self, detector: AnomalyDetector) -> None:
        """Add a custom anomaly detector."""
        self._detectors.append(detector)

    def inspect(
        self,
        request: bytes,
        response: bytes | None,
        error: Exception | None,
        timing_ms: float,
    ) -> list[AnomalyRecord]:
        """Run all detectors and return all anomalies found."""
        anomalies: list[AnomalyRecord] = []
        for detector in self._detectors:
            record = detector.detect(request, response, error, timing_ms)
            if record is not None:
                anomalies.append(record)
        return anomalies
