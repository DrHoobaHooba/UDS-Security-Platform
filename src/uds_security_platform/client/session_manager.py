"""UDS Session Manager - Session lifecycle and TesterPresent handling."""

from __future__ import annotations

import asyncio
import logging
import math
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Optional

from uds_security_platform.core import ProtocolError
from uds_security_platform.protocol.uds.constants import DiagnosticSessionType
from uds_security_platform.protocol.uds.session import DiagnosticSessionManager
from uds_security_platform.protocol.uds.transaction import session_timing
from uds_security_platform.utils.logging import get_logger

logger = get_logger(__name__)


@dataclass(slots=True)
class SessionInfo:
    """Current session information."""

    is_active: bool = False
    session_type: Optional[int] = None
    p2_ms: int = 1000
    p2_star_ms: int = 10000
    activated_at: float = 0.0
    last_tester_present_at: float | None = None
    tester_present_error: str | None = None


class SessionError(ProtocolError):
    """Raised when session operation fails."""

    pass


class SessionManager:
    """Manages UDS diagnostic sessions and TesterPresent."""

    def __init__(
        self,
        send_request: Callable[[bytes], Awaitable[bytes]],
        tester_present_interval_ms: int = 3000,
        session_timeout_ms: int = 5000,
    ) -> None:
        """Initialize session manager.

        Args:
            send_request: Async function to send UDS requests.
            tester_present_interval_ms: TesterPresent send interval.
            session_timeout_ms: Session inactivity timeout.
        """
        if (
            not math.isfinite(tester_present_interval_ms) or tester_present_interval_ms <= 0
            or not math.isfinite(session_timeout_ms) or session_timeout_ms <= 0
            or tester_present_interval_ms >= session_timeout_ms
        ):
            raise ValueError("TesterPresent interval must be positive and below the session timeout")
        self.send_request = send_request
        self.tester_present_interval_ms = tester_present_interval_ms
        self.session_timeout_ms = session_timeout_ms
        self.info = SessionInfo()
        self._manager = DiagnosticSessionManager(timeout_ms=session_timeout_ms)
        self._tester_present_task: Optional[asyncio.Task[None]] = None
        self._lock = asyncio.Lock()
        self._activated_monotonic = 0.0

    async def open_session(
        self,
        session_type: int = DiagnosticSessionType.ExtendedDiagnosticSession,
    ) -> SessionInfo:
        """Open a diagnostic session.

        Args:
            session_type: DiagnosticSessionType value.

        Returns:
            Updated session info.

        Raises:
            SessionError: If session opening fails.
        """
        async with self._lock:
            if type(session_type) is not int and not isinstance(session_type, DiagnosticSessionType):
                raise SessionError("session type must be an integer")
            if not 1 <= session_type <= 0x7F:
                raise SessionError("session type must be in [1, 127] without suppression")
            await self._stop_tester_present()
            self.info.is_active = False
            self.info.session_type = None
            self._manager.deactivate_session()
            # Build and send DiagnosticSessionControl request (0x10)
            request = bytes([0x10, session_type])

            try:
                logger.info(
                    f"Opening diagnostic session: {session_type}",
                    extra={"session_type": session_type},
                )

                response = await asyncio.wait_for(
                    self.send_request(request),
                    timeout=5.0,
                )

                p2_ms, p2_star_ms = session_timing(request, response)
                response_session_type = response[1]

                # Activate session in internal manager
                self._manager.activate_session(
                    session_type=response_session_type,
                    p2_ms=p2_ms,
                    p2_star_ms=p2_star_ms,
                )

                # Update info
                self.info.is_active = True
                self.info.session_type = response_session_type
                self.info.p2_ms = p2_ms
                self.info.p2_star_ms = p2_star_ms
                self.info.activated_at = time.time()
                self._activated_monotonic = time.perf_counter()
                self.info.tester_present_error = None
                self.info.last_tester_present_at = None

                logger.info(
                    "Diagnostic session opened",
                    extra={
                        "session_type": response_session_type,
                        "p2_ms": p2_ms,
                        "p2*_ms": p2_star_ms,
                    },
                )

                # Start TesterPresent task
                if session_type != DiagnosticSessionType.DefaultSession:
                    await self._start_tester_present()

                return self.info

            except asyncio.TimeoutError:
                raise SessionError("Session open timeout")
            except Exception as exc:
                raise SessionError(f"Session open failed: {exc}") from exc

    async def close_session(self) -> None:
        """Close the active session.

        Raises:
            SessionError: If session closing fails.
        """
        async with self._lock:
            # Stop TesterPresent
            await self._stop_tester_present()

            # Send DiagnosticSessionControl with DefaultSession (0x01)
            try:
                if self.info.is_active:
                    request = bytes([0x10, DiagnosticSessionType.DefaultSession])
                    logger.info("Closing diagnostic session")

                    response = await asyncio.wait_for(
                        self.send_request(request),
                        timeout=5.0,
                    )

                    session_timing(request, response)

                # Deactivate in internal manager
                self._manager.deactivate_session()

                # Update info
                self.info.is_active = False
                self.info.session_type = None
                self.info.activated_at = 0.0

                logger.info("Diagnostic session closed")

            except asyncio.TimeoutError:
                raise SessionError("Session close timeout")
            except Exception as exc:
                logger.error(f"Session close error: {exc}")
                raise SessionError(f"Session close failed; target session unknown: {exc}") from exc
            finally:
                self.info.is_active = False
                self.info.session_type = None
                self.info.activated_at = 0.0
                self._manager.deactivate_session()

    async def _start_tester_present(self) -> None:
        """Start periodic TesterPresent task."""
        if self._tester_present_task is not None:
            return

        self._tester_present_task = asyncio.create_task(
            self._tester_present_loop()
        )
        logger.debug(
            "TesterPresent task started",
            extra={"interval_ms": self.tester_present_interval_ms},
        )

    async def _stop_tester_present(self) -> None:
        """Stop periodic TesterPresent task."""
        if self._tester_present_task is None:
            return

        self._tester_present_task.cancel()
        try:
            await self._tester_present_task
        except asyncio.CancelledError:
            pass

        self._tester_present_task = None
        logger.debug("TesterPresent task stopped")

    async def _tester_present_loop(self) -> None:
        """Periodic TesterPresent sender loop."""
        try:
            while True:
                # Wait for interval
                await asyncio.sleep(self.tester_present_interval_ms / 1000.0)

                if not self.info.is_active:
                    break

                try:
                    # Send TesterPresent (0x3E 0x80 = no response)
                    request = bytes([0x3E, 0x80])
                    response = await asyncio.wait_for(
                        self.send_request(request),
                        timeout=max(1.0, self.info.p2_star_ms / 1000.0),
                    )
                    if response not in (b"", b"\x7e\x00"):
                        raise SessionError(f"Invalid TesterPresent response: {response.hex()}")

                    # No response expected with 0x80 sub-function
                    # But reset session timeout
                    self._manager.reset_session_timeout()
                    self.info.last_tester_present_at = time.time()
                    self.info.tester_present_error = None

                    logger.debug(
                        "TesterPresent sent",
                        extra={
                            "response_len": len(response) if response else 0,
                        },
                    )

                except Exception as exc:
                    self.info.tester_present_error = f"{type(exc).__name__}: {exc}"
                    logger.warning(
                        f"TesterPresent failed: {exc}",
                        extra={"error": str(exc)},
                    )
                    self.info.is_active = False
                    self._manager.deactivate_session()
                    break

        except asyncio.CancelledError:
            pass

    def is_session_active(self) -> bool:
        """Check if session is active.

        Returns:
            True if session is active.
        """
        return self.info.is_active

    def get_session_info(self) -> SessionInfo:
        """Get current session information.

        Returns:
            Session info.
        """
        return self.info

    def get_session_age_ms(self) -> float:
        """Get session age in milliseconds.

        Returns:
            Age of session in milliseconds, 0 if not active.
        """
        if not self.info.is_active:
            return 0.0

        return (time.perf_counter() - self._activated_monotonic) * 1000
