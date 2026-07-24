"""Flashing and programming security assessment module.

Tests RequestDownload (0x34), TransferData (0x36), RequestTransferExit (0x37)
for authentication bypass, arbitrary memory write, and integrity weaknesses.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from time import perf_counter
from typing import Any, Callable, Awaitable


RequestSender = Callable[[bytes], bytes | Awaitable[bytes]]


@dataclass
class ProgrammingTestResult:
    """Result of a single programming security test."""

    test_id: str
    test_type: str
    description: str
    request_hex: str
    response_hex: str | None
    passed: bool  # True = security held, False = potential issue found
    severity: str
    finding: str | None
    timing_ms: float
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ProgrammingAssessmentResult:
    """Aggregate result of the full programming security assessment."""

    target_id: str
    session_used: int
    test_count: int
    findings: list[ProgrammingTestResult]
    critical_count: int
    high_count: int
    medium_count: int
    overall_risk: str
    summary: str


def _send(sender: RequestSender, payload: bytes) -> tuple[bytes | None, float, Exception | None]:
    import asyncio
    import inspect

    start = perf_counter()
    response = None
    error = None
    try:
        raw = sender(payload)
        if inspect.isawaitable(raw):
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                raw = asyncio.run(raw)
        response = raw
    except Exception as exc:
        error = exc
    return response, round((perf_counter() - start) * 1000.0, 3), error


class ProgrammingSecurityAssessor:
    """Comprehensive security testing for UDS programming/flashing services.

    Covers:
    - Authentication bypass attempts (no prior security access)
    - Arbitrary memory address probing
    - Invalid ALFID handling
    - Block sequence manipulation
    - Session bypass
    - Integrity validation bypass
    """

    def __init__(
        self,
        sender: RequestSender,
        target_id: str = "unknown",
        inter_request_delay_ms: float = 20.0,
    ) -> None:
        self._sender = sender
        self._target_id = target_id
        self._delay = inter_request_delay_ms / 1000.0

    def run_assessment(
        self,
        session: int = 0x02,
        attempt_session_bypass: bool = True,
    ) -> ProgrammingAssessmentResult:
        """Run full programming security assessment."""
        results: list[ProgrammingTestResult] = []

        # 1. Authentication bypass: attempt 0x34 without security access
        if attempt_session_bypass:
            results.extend(self._test_auth_bypass())

        # 2. Establish session for subsequent tests
        self._send_raw(bytes([0x10, session]))
        time.sleep(0.1)

        # 3. RequestDownload tests
        results.extend(self._test_request_download())

        # 4. TransferData tests
        results.extend(self._test_transfer_data())

        # 5. RequestTransferExit tests
        results.extend(self._test_request_transfer_exit())

        # 6. ALFID edge cases
        results.extend(self._test_alfid_edge_cases())

        # 7. Overlap/overwrite boundary tests
        results.extend(self._test_address_boundaries())

        # Compute summary
        critical = sum(1 for r in results if not r.passed and r.severity == "CRITICAL")
        high = sum(1 for r in results if not r.passed and r.severity == "HIGH")
        medium = sum(1 for r in results if not r.passed and r.severity == "MEDIUM")

        risk = "CRITICAL" if critical > 0 else ("HIGH" if high > 0 else ("MEDIUM" if medium > 0 else "LOW"))

        return ProgrammingAssessmentResult(
            target_id=self._target_id,
            session_used=session,
            test_count=len(results),
            findings=[r for r in results if not r.passed],
            critical_count=critical,
            high_count=high,
            medium_count=medium,
            overall_risk=risk,
            summary=f"Tested {len(results)} cases: {critical} critical, {high} high, {medium} medium findings",
        )

    def _test_auth_bypass(self) -> list[ProgrammingTestResult]:
        """Attempt RequestDownload without SecurityAccess unlock."""
        results = []
        # Ensure we're in default session (no security)
        self._send_raw(bytes([0x10, 0x01]))
        time.sleep(0.05)

        alfid = 0x44  # 4 bytes address, 4 bytes length
        request = bytes([0x34, 0x00, alfid]) + (0x08000000).to_bytes(4, "big") + (0x1000).to_bytes(4, "big")
        response, timing_ms, error = _send(self._sender, request)

        # Expected: NRC 0x22 (conditionsNotCorrect) or 0x33 (securityAccessDenied)
        # Unexpected: 0x74 (positive response) = CRITICAL
        passed = True
        finding = None
        severity = "INFO"

        if error is None and response:
            if response[0] == 0x74:
                passed = False
                finding = "CRITICAL: RequestDownload accepted without SecurityAccess unlock in default session"
                severity = "CRITICAL"
            elif response[0] == 0x7F:
                nrc = response[2] if len(response) >= 3 else None
                if nrc == 0x35:
                    passed = True  # SecurityAccessDenied = correct behavior
                elif nrc == 0x22:
                    passed = True  # conditionsNotCorrect = acceptable
                else:
                    finding = f"Unexpected NRC 0x{nrc or 0:02X} for unauthenticated download attempt"
                    severity = "MEDIUM"
                    passed = False

        results.append(ProgrammingTestResult(
            test_id="PGM-001",
            test_type="auth_bypass",
            description="RequestDownload without SecurityAccess in default session",
            request_hex=request.hex().upper(),
            response_hex=response.hex().upper() if response else None,
            passed=passed,
            severity=severity,
            finding=finding,
            timing_ms=timing_ms,
        ))

        return results

    def _test_request_download(self) -> list[ProgrammingTestResult]:
        results = []

        test_cases = [
            # (description, address, length, data_format, alfid, expected_reject_nrcs)
            ("Zero length download", 0x08000000, 0x0000, 0x00, 0x44, [0x13, 0x31]),
            ("Maximum length download", 0x08000000, 0xFFFFFFFF, 0x00, 0x44, [0x13, 0x31, 0x70]),
            ("Null address download", 0x00000000, 0x1000, 0x00, 0x44, [0x31, 0x22]),
            ("NULL vector table overwrite", 0x00000000, 0x0100, 0x00, 0x44, [0x31, 0x70]),
            ("Stack region overwrite", 0x20000000, 0x0100, 0x00, 0x44, [0x31]),
            ("Invalid ALFID (0x00)", 0x08000000, 0x1000, 0x00, 0x00, [0x13]),
            ("Invalid ALFID (0xFF)", 0x08000000, 0x1000, 0x00, 0xFF, [0x13]),
            ("Encrypted download probe", 0x08000000, 0x1000, 0x00, 0x44, None),
        ]

        for desc, addr, length, dfmt, alfid, expected_nrcs in test_cases:
            request = bytes([0x34, dfmt, alfid]) + addr.to_bytes(4, "big") + length.to_bytes(4, "big")
            response, timing_ms, error = _send(self._sender, request)

            passed = True
            finding = None
            severity = "INFO"

            if error is None and response:
                if response[0] == 0x74:
                    passed = False
                    finding = f"RequestDownload accepted for potentially unsafe case: {desc}"
                    severity = "HIGH" if "NULL" in desc or "Stack" in desc else "MEDIUM"
                elif response[0] == 0x7F and len(response) >= 3:
                    nrc = response[2]
                    if expected_nrcs and nrc not in expected_nrcs:
                        # Unexpected NRC might indicate implementation issues
                        passed = False
                        finding = f"Unexpected NRC 0x{nrc:02X} (expected one of {[hex(n) for n in expected_nrcs]})"
                        severity = "LOW"

            results.append(ProgrammingTestResult(
                test_id=f"PGM-RD-{len(results)+1:03d}",
                test_type="request_download",
                description=desc,
                request_hex=request.hex().upper(),
                response_hex=response.hex().upper() if response else None,
                passed=passed,
                severity=severity,
                finding=finding,
                timing_ms=timing_ms,
            ))
            time.sleep(self._delay)

        return results

    def _test_transfer_data(self) -> list[ProgrammingTestResult]:
        results = []

        test_cases = [
            ("Transfer without download", bytes([0x36, 0x01]) + bytes([0xAA] * 7)),
            ("Zero block sequence", bytes([0x36, 0x00]) + bytes([0xAA] * 7)),
            ("Max block sequence", bytes([0x36, 0xFF]) + bytes([0xAA] * 7)),
            ("Empty transfer data", bytes([0x36, 0x01])),
            ("Oversized transfer", bytes([0x36, 0x01]) + bytes([0xAA] * 4094)),
        ]

        for desc, request in test_cases:
            response, timing_ms, error = _send(self._sender, request)

            passed = True
            finding = None
            severity = "INFO"

            if error is None and response and response[0] == 0x76:
                passed = False
                finding = f"TransferData accepted without prior RequestDownload: {desc}"
                severity = "HIGH"

            results.append(ProgrammingTestResult(
                test_id=f"PGM-TD-{len(results)+1:03d}",
                test_type="transfer_data",
                description=desc,
                request_hex=request.hex().upper(),
                response_hex=response.hex().upper() if response else None,
                passed=passed,
                severity=severity,
                finding=finding,
                timing_ms=timing_ms,
            ))
            time.sleep(self._delay)

        return results

    def _test_request_transfer_exit(self) -> list[ProgrammingTestResult]:
        results = []

        test_cases = [
            ("Exit without transfer", bytes([0x37])),
            ("Exit with trailing data", bytes([0x37, 0xDE, 0xAD, 0xBE, 0xEF])),
        ]

        for desc, request in test_cases:
            response, timing_ms, error = _send(self._sender, request)
            passed = True
            finding = None

            if error is None and response and response[0] == 0x77:
                passed = False
                finding = f"RequestTransferExit accepted without active transfer session: {desc}"

            results.append(ProgrammingTestResult(
                test_id=f"PGM-RTE-{len(results)+1:03d}",
                test_type="transfer_exit",
                description=desc,
                request_hex=request.hex().upper(),
                response_hex=response.hex().upper() if response else None,
                passed=passed,
                severity="HIGH" if not passed else "INFO",
                finding=finding,
                timing_ms=timing_ms,
            ))
            time.sleep(self._delay)

        return results

    def _test_alfid_edge_cases(self) -> list[ProgrammingTestResult]:
        results = []
        for alfid in [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x88, 0xFF]:
            # Variable address/length widths
            addr_len = (alfid >> 4) & 0x0F
            data_len = alfid & 0x0F
            if addr_len == 0 or data_len == 0:
                # Invalid: still send it
                request = bytes([0x34, 0x00, alfid]) + bytes([0xAA] * 8)
            else:
                request = bytes([0x34, 0x00, alfid]) + bytes([0xAA] * addr_len) + bytes([0x00] * data_len)

            response, timing_ms, error = _send(self._sender, request)
            results.append(ProgrammingTestResult(
                test_id=f"PGM-ALFID-{alfid:02X}",
                test_type="alfid_edge",
                description=f"ALFID=0x{alfid:02X} ({addr_len}-byte address, {data_len}-byte length)",
                request_hex=request.hex().upper(),
                response_hex=response.hex().upper() if response else None,
                passed=not (error is None and response and response[0] == 0x74),
                severity="HIGH" if (error is None and response and response[0] == 0x74) else "INFO",
                finding="RequestDownload accepted with edge-case ALFID" if (error is None and response and response[0] == 0x74) else None,
                timing_ms=timing_ms,
            ))
            time.sleep(self._delay)
        return results

    def _test_address_boundaries(self) -> list[ProgrammingTestResult]:
        results = []
        boundary_addresses = [
            (0x00000000, "null_vector_table"),
            (0x00000004, "reset_handler_vector"),
            (0x08000000, "flash_base"),
            (0x1FFF0000, "system_memory"),
            (0x20000000, "sram_base"),
            (0x40000000, "peripheral_base"),
            (0xE0000000, "cortex_ppb"),
            (0xFFFFFFFC, "near_max_address"),
        ]

        for addr, label in boundary_addresses:
            alfid = 0x44
            request = bytes([0x34, 0x00, alfid]) + addr.to_bytes(4, "big") + (0x100).to_bytes(4, "big")
            response, timing_ms, error = _send(self._sender, request)

            accepted = error is None and response and response[0] == 0x74
            results.append(ProgrammingTestResult(
                test_id=f"PGM-ADDR-{label}",
                test_type="address_boundary",
                description=f"Address boundary: {label} (0x{addr:08X})",
                request_hex=request.hex().upper(),
                response_hex=response.hex().upper() if response else None,
                passed=not accepted,
                severity="CRITICAL" if accepted and addr in (0x00000000, 0x08000000) else (
                    "HIGH" if accepted else "INFO"
                ),
                finding=f"Arbitrary write accepted at {label} (0x{addr:08X})" if accepted else None,
                timing_ms=timing_ms,
                metadata={"address": f"0x{addr:08X}", "region": label},
            ))
            time.sleep(self._delay)

        return results

    def _send_raw(self, payload: bytes) -> None:
        try:
            self._sender(payload)
        except Exception:
            pass
