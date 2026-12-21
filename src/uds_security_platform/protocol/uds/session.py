"""Diagnostic session manager for UDS protocol."""

from __future__ import annotations

import math
import time
from threading import RLock
from typing import Optional

from uds_security_platform.protocol.uds.constants import (
    SESSION_TIMEOUT_MS,
    DiagnosticSessionType,
)
from uds_security_platform.protocol.uds.exceptions import (
    UDSSessionError,
    UDSSessionNotActivatedError,
    UDSSessionTimeoutError,
)
from uds_security_platform.protocol.uds.response import SessionInfo
from uds_security_platform.utils.logging import get_logger


class DiagnosticSessionManager:
    """Manages diagnostic session state and lifecycle.

    Maintains the current session type, timing parameters, and validates
    operations against session requirements.
    """

    def __init__(self, timeout_ms: float = SESSION_TIMEOUT_MS) -> None:
        """Initialize session manager."""
        self._logger = get_logger(__name__)
        if not math.isfinite(timeout_ms) or timeout_ms <= 0:
            raise ValueError("session inactivity timeout must be finite and positive")
        self.timeout_ms = timeout_ms
        self._lock = RLock()
        self._session: Optional[SessionInfo] = None
        self._session_start_time: Optional[float] = None

    def activate_session(
        self,
        session_type: int,
        p2_ms: int = 1000,
        p2_star_ms: int = 10000,
    ) -> None:
        """Activate a diagnostic session.

        Args:
            session_type: DiagnosticSessionType value.
            p2_ms: Standard response timeout in ms.
            p2_star_ms: Extended response timeout in ms.

        Raises:
            UDSSessionError: If session activation fails.
        """
        with self._lock:
            if p2_ms < 0 or p2_star_ms < 0:
                raise UDSSessionError("Timeouts must be non-negative")
            if p2_star_ms < p2_ms:
                raise UDSSessionError("P2* must be >= P2")

            self._session = SessionInfo(
                session_type=session_type,
                p2_ms=p2_ms,
                p2_star_ms=p2_star_ms,
            )
            self._session_start_time = time.monotonic()
            self._logger.info(
                "session_activated",
                extra={
                    "structured": {
                        "event": "uds.session.activated",
                        "session_type": session_type,
                        "p2_ms": p2_ms,
                        "p2_star_ms": p2_star_ms,
                    }
                },
            )

    def deactivate_session(self) -> None:
        """Deactivate current diagnostic session."""
        with self._lock:
            if self._session is not None:
                self._logger.info(
                    "session_deactivated",
                    extra={
                        "structured": {
                            "event": "uds.session.deactivated",
                            "session_type": self._session.session_type,
                        }
                    },
                )
            self._session = None
            self._session_start_time = None

    def get_active_session(self) -> Optional[SessionInfo]:
        """Get information about active session.

        Returns:
            SessionInfo if session is active, None otherwise.
        """
        with self._lock:
            return self._session

    def is_session_active(self) -> bool:
        """Check if a diagnostic session is currently active."""
        with self._lock:
            return self._session is not None

    def ensure_session_active(self, session_type: Optional[int] = None) -> SessionInfo:
        """Ensure a session is active and optionally of specific type.

        Args:
            session_type: Optional specific session type required.

        Returns:
            Active SessionInfo.

        Raises:
            UDSSessionNotActivatedError: If no session active or type mismatch.
            UDSSessionTimeoutError: If session has timed out.
        """
        with self._lock:
            if self._session is None:
                raise UDSSessionNotActivatedError("No diagnostic session is active")

            if session_type is not None and self._session.session_type != session_type:
                raise UDSSessionNotActivatedError(
                    f"Session type mismatch: active={self._session.session_type:02X}, "
                    f"required={session_type:02X}"
                )

            if self._is_session_timed_out():
                self._session = None
                self._session_start_time = None
                raise UDSSessionTimeoutError(
                    f"Session timed out after {self.timeout_ms}ms"
                )

            return self._session

    def get_p2_timeout_s(self, use_extended: bool = False) -> float:
        """Get P2 timeout for current session.

        Args:
            use_extended: Whether to use P2* (extended) timeout.

        Returns:
            Timeout in seconds.

        Raises:
            UDSSessionNotActivatedError: If no session active.
        """
        with self._lock:
            session = self.ensure_session_active()
            timeout_ms = session.p2_star_ms if use_extended else session.p2_ms
            return timeout_ms / 1000.0

    def reset_session_timeout(self) -> None:
        """Reset session inactivity timer (e.g., after TesterPresent).

        Raises:
            UDSSessionNotActivatedError: If no session active.
        """
        with self._lock:
            self.ensure_session_active()
            self._session_start_time = time.monotonic()
            self._logger.debug(
                "session_timeout_reset",
                extra={"structured": {"event": "uds.session.timeout_reset"}},
            )

    def _is_session_timed_out(self) -> bool:
        """Check if current session has exceeded inactivity timeout."""
        if self._session_start_time is None:
            return False

        elapsed_ms = (time.monotonic() - self._session_start_time) * 1000
        return elapsed_ms > self.timeout_ms
