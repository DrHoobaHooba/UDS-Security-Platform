"""Unit tests for UDS session manager."""

from __future__ import annotations

import pytest
import time

from uds_security_platform.protocol.uds.constants import DiagnosticSessionType
from uds_security_platform.protocol.uds.exceptions import (
    UDSSessionError,
    UDSSessionNotActivatedError,
    UDSSessionTimeoutError,
)
from uds_security_platform.protocol.uds.session import DiagnosticSessionManager


class TestDiagnosticSessionManager:
    """Tests for DiagnosticSessionManager."""

    def test_activate_session(self) -> None:
        """Test activating a session."""
        manager = DiagnosticSessionManager()
        manager.activate_session(
            session_type=DiagnosticSessionType.ExtendedDiagnosticSession,
            p2_ms=1000,
            p2_star_ms=10000,
        )
        
        assert manager.is_session_active()
        session = manager.get_active_session()
        assert session is not None
        assert session.session_type == DiagnosticSessionType.ExtendedDiagnosticSession

    def test_deactivate_session(self) -> None:
        """Test deactivating a session."""
        manager = DiagnosticSessionManager()
        manager.activate_session(DiagnosticSessionType.ExtendedDiagnosticSession)
        assert manager.is_session_active()
        
        manager.deactivate_session()
        assert not manager.is_session_active()

    def test_no_session_initially(self) -> None:
        """Test that no session is active initially."""
        manager = DiagnosticSessionManager()
        assert not manager.is_session_active()
        assert manager.get_active_session() is None

    def test_ensure_session_active_success(self) -> None:
        """Test ensure_session_active when session is active."""
        manager = DiagnosticSessionManager()
        manager.activate_session(DiagnosticSessionType.ExtendedDiagnosticSession)
        
        session = manager.ensure_session_active()
        assert session is not None

    def test_ensure_session_active_failure(self) -> None:
        """Test ensure_session_active when no session is active."""
        manager = DiagnosticSessionManager()
        
        with pytest.raises(UDSSessionNotActivatedError):
            manager.ensure_session_active()

    def test_ensure_session_type_match(self) -> None:
        """Test ensure_session_active with specific type."""
        manager = DiagnosticSessionManager()
        manager.activate_session(DiagnosticSessionType.ExtendedDiagnosticSession)
        
        # Should work with correct type
        session = manager.ensure_session_active(
            DiagnosticSessionType.ExtendedDiagnosticSession
        )
        assert session is not None

    def test_ensure_session_type_mismatch(self) -> None:
        """Test ensure_session_active with wrong type."""
        manager = DiagnosticSessionManager()
        manager.activate_session(DiagnosticSessionType.ExtendedDiagnosticSession)
        
        with pytest.raises(UDSSessionNotActivatedError, match="Session type mismatch"):
            manager.ensure_session_active(DiagnosticSessionType.DefaultSession)

    def test_get_p2_timeout(self) -> None:
        """Test getting P2 timeout."""
        manager = DiagnosticSessionManager()
        manager.activate_session(
            DiagnosticSessionType.ExtendedDiagnosticSession,
            p2_ms=1000,
            p2_star_ms=10000,
        )
        
        assert manager.get_p2_timeout_s() == 1.0
        assert manager.get_p2_timeout_s(use_extended=True) == 10.0

    def test_get_p2_timeout_without_session(self) -> None:
        """Test that getting timeout without session raises."""
        manager = DiagnosticSessionManager()
        
        with pytest.raises(UDSSessionNotActivatedError):
            manager.get_p2_timeout_s()

    def test_invalid_timeouts(self) -> None:
        """Test that invalid timeouts are rejected."""
        manager = DiagnosticSessionManager()
        
        with pytest.raises(UDSSessionError, match="Timeouts must be non-negative"):
            manager.activate_session(
                DiagnosticSessionType.DefaultSession,
                p2_ms=-1,
            )

    def test_p2_star_less_than_p2(self) -> None:
        """Test that P2* < P2 is rejected."""
        manager = DiagnosticSessionManager()
        
        with pytest.raises(UDSSessionError, match="P2\\* must be"):
            manager.activate_session(
                DiagnosticSessionType.DefaultSession,
                p2_ms=10000,
                p2_star_ms=1000,
            )

    def test_reset_session_timeout(self) -> None:
        """Test resetting session timeout."""
        manager = DiagnosticSessionManager()
        manager.activate_session(DiagnosticSessionType.DefaultSession)
        
        # Should not raise
        manager.reset_session_timeout()

    def test_reset_timeout_without_session(self) -> None:
        """Test that reset timeout without session raises."""
        manager = DiagnosticSessionManager()
        
        with pytest.raises(UDSSessionNotActivatedError):
            manager.reset_session_timeout()

    def test_thread_safety(self) -> None:
        """Test concurrent access to session manager."""
        import threading

        manager = DiagnosticSessionManager()
        errors = []

        def activate_deactivate() -> None:
            try:
                manager.activate_session(DiagnosticSessionType.DefaultSession)
                time.sleep(0.001)
                manager.deactivate_session()
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=activate_deactivate) for _ in range(5)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert not errors
