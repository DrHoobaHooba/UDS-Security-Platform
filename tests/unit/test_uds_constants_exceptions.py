"""Unit tests for UDS constants and exceptions."""

from __future__ import annotations

import pytest

from uds_security_platform.protocol.uds.constants import (
    DiagnosticSessionType,
    ECUResetType,
    NegativeResponseCode,
    RoutineControlType,
    UDSServiceId,
    AddressLengthFormatIdentifier,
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


class TestUDSServiceId:
    """Tests for UDSServiceId enum."""

    def test_service_ids_are_correct(self) -> None:
        """Test that service IDs have correct values."""
        assert UDSServiceId.DiagnosticSessionControl == 0x10
        assert UDSServiceId.ECUReset == 0x11
        assert UDSServiceId.SecurityAccess == 0x27
        assert UDSServiceId.CommunicationControl == 0x28
        assert UDSServiceId.ReadDataByIdentifier == 0x22
        assert UDSServiceId.WriteDataByIdentifier == 0x2E
        assert UDSServiceId.RoutineControl == 0x31
        assert UDSServiceId.TesterPresent == 0x3E
        assert UDSServiceId.RequestDownload == 0x34
        assert UDSServiceId.TransferData == 0x36
        assert UDSServiceId.RequestTransferExit == 0x37

    def test_service_id_range(self) -> None:
        """Test that all service IDs are in valid range."""
        for service_id in UDSServiceId:
            assert 0x10 <= service_id.value <= 0x3E


class TestDiagnosticSessionType:
    """Tests for DiagnosticSessionType enum."""

    def test_session_types_exist(self) -> None:
        """Test that all session types exist."""
        assert DiagnosticSessionType.DefaultSession == 0x01
        assert DiagnosticSessionType.ProgrammingSession == 0x10
        assert DiagnosticSessionType.ExtendedDiagnosticSession == 0x03
        assert DiagnosticSessionType.SafetySystemDiagnosticSession == 0x04


class TestECUResetType:
    """Tests for ECUResetType enum."""

    def test_reset_types_exist(self) -> None:
        """Test that all reset types exist."""
        assert ECUResetType.HardReset == 0x01
        assert ECUResetType.KeyOffOnReset == 0x02
        assert ECUResetType.SoftReset == 0x03
        assert ECUResetType.EnableRapidPowerShutDown == 0x04
        assert ECUResetType.DisableRapidPowerShutDown == 0x05


class TestNegativeResponseCode:
    """Tests for NegativeResponseCode enum."""

    def test_response_codes_defined(self) -> None:
        """Test that common response codes are defined."""
        # Just check that common codes exist
        assert NegativeResponseCode.GeneralReject == 0x10
        assert NegativeResponseCode.SecurityAccessDenied == 0x35
        assert NegativeResponseCode.InvalidKey == 0x35


class TestRoutineControlType:
    """Tests for RoutineControlType enum."""

    def test_routine_types_exist(self) -> None:
        """Test that routine types exist."""
        assert RoutineControlType.StartRoutine == 0x01
        assert RoutineControlType.StopRoutine == 0x02
        assert RoutineControlType.RequestRoutineResults == 0x03


class TestAddressLengthFormatIdentifier:
    """Tests for AddressLengthFormatIdentifier utility."""

    def test_parse_valid_identifier(self) -> None:
        """Test parsing valid LFID."""
        address_len, data_len = AddressLengthFormatIdentifier.parse(0x44)
        
        assert address_len == 4
        assert data_len == 4

    def test_parse_various_combinations(self) -> None:
        """Test parsing various LFID combinations."""
        test_cases = [
            (0x11, 1, 1),
            (0x22, 2, 2),
            (0x33, 3, 3),
            (0x44, 4, 4),
            (0x42, 4, 2),
            (0x24, 2, 4),
        ]
        
        for lfid, expected_addr, expected_data in test_cases:
            address_len, data_len = AddressLengthFormatIdentifier.parse(lfid)
            assert address_len == expected_addr
            assert data_len == expected_data

    def test_create_identifier(self) -> None:
        """Test creating LFID."""
        lfid = AddressLengthFormatIdentifier.create(address_len=4, data_len=4)
        
        assert lfid == 0x44

    def test_create_various_combinations(self) -> None:
        """Test creating various LFID combinations."""
        assert AddressLengthFormatIdentifier.create(1, 1) == 0x11
        assert AddressLengthFormatIdentifier.create(2, 2) == 0x22
        assert AddressLengthFormatIdentifier.create(4, 2) == 0x42
        assert AddressLengthFormatIdentifier.create(2, 4) == 0x24


class TestUDSExceptions:
    """Tests for UDS exception hierarchy."""

    def test_exception_hierarchy(self) -> None:
        """Test that exceptions inherit correctly."""
        assert issubclass(UDSNegativeResponseError, UDSError)
        assert issubclass(UDSRequestError, UDSError)
        assert issubclass(UDSResponseError, UDSError)
        assert issubclass(UDSServiceNotSupportedError, UDSError)
        assert issubclass(UDSSessionError, UDSError)
        assert issubclass(UDSSessionNotActivatedError, UDSSessionError)
        assert issubclass(UDSSessionTimeoutError, UDSSessionError)

    def test_negative_response_error(self) -> None:
        """Test UDSNegativeResponseError attributes."""
        error = UDSNegativeResponseError(
            service_id=0x22,
            response_code=0x35,
        )
        
        assert error.service_id == 0x22
        assert error.response_code == 0x35
        assert error.code_name == "SecurityAccessDenied"
        assert "0x35" in str(error) or "SecurityAccessDenied" in str(error)

    def test_negative_response_error_with_custom_message(self) -> None:
        """Test UDSNegativeResponseError with custom message."""
        error = UDSNegativeResponseError(
            service_id=0x22,
            response_code=0x35,
            message="Custom error message",
        )
        
        assert error.service_id == 0x22
        assert error.response_code == 0x35
        assert "Custom error message" in str(error)

    def test_request_error(self) -> None:
        """Test UDSRequestError."""
        error = UDSRequestError("Invalid request format")
        assert "Invalid request format" in str(error)

    def test_response_error(self) -> None:
        """Test UDSResponseError."""
        error = UDSResponseError("Invalid response")
        assert "Invalid response" in str(error)

    def test_session_not_activated_error(self) -> None:
        """Test UDSSessionNotActivatedError."""
        error = UDSSessionNotActivatedError("No active session")
        assert "No active session" in str(error)

    def test_session_timeout_error(self) -> None:
        """Test UDSSessionTimeoutError."""
        error = UDSSessionTimeoutError("Session expired")
        assert "Session expired" in str(error)

    def test_service_not_supported_error(self) -> None:
        """Test UDSServiceNotSupportedError."""
        error = UDSServiceNotSupportedError("Service 0x99 not supported")
        assert "0x99" in str(error) or "not supported" in str(error)
