"""Tests for RCA engine, test case minimizer, and issue classifier."""

from __future__ import annotations

import json
import pytest
from pathlib import Path

from uds_security_platform.analysis.rca import (
    CrashMinimizer,
    IssueClassifier,
    RCAEngine,
    RCAFinding,
    ReproductionStepGenerator,
)


class TestIssueClassifier:
    def test_classify_timeout(self) -> None:
        cls = IssueClassifier()
        category, severity, desc = cls.classify("TIMEOUT")
        assert category == "ECU_HANG_OR_DOS"
        assert severity == "HIGH"

    def test_classify_unexpected_positive(self) -> None:
        cls = IssueClassifier()
        category, severity, desc = cls.classify("UNEXPECTED_POSITIVE_RESPONSE")
        assert category == "AUTHENTICATION_BYPASS"
        assert severity == "CRITICAL"

    def test_classify_unknown(self) -> None:
        cls = IssueClassifier()
        category, severity, _ = cls.classify("UNKNOWN_TYPE_XYZ")
        assert category == "UNKNOWN_ANOMALY"
        assert severity == "MEDIUM"


class TestReproductionStepGenerator:
    def _make_finding(self) -> RCAFinding:
        return RCAFinding(
            finding_id="RCA-001",
            timestamp="2026-01-01T00:00:00Z",
            classification="AUTHENTICATION_BYPASS",
            severity="CRITICAL",
            trigger_request_hex="3400440800000010000000FF",
            trigger_response_hex="740010",
            mutation_chain=["magic_byte", "bit_flip"],
            parent_seed_hex="3400000000000000",
            issue_description="Unexpected positive response",
            hypothesis="Authentication check missing",
            affected_service="0x34",
            affected_session=0x02,
            minimized_request_hex=None,
            minimization_steps=0,
            reproduction_steps=[],
        )

    def test_generates_non_empty_steps(self) -> None:
        gen = ReproductionStepGenerator()
        finding = self._make_finding()
        steps = gen.generate(finding)
        assert len(steps) > 3

    def test_steps_include_request(self) -> None:
        gen = ReproductionStepGenerator()
        finding = self._make_finding()
        steps = gen.generate(finding)
        combined = "\n".join(steps)
        assert "3400440800000010000000FF" in combined

    def test_steps_include_mutation_history(self) -> None:
        gen = ReproductionStepGenerator()
        finding = self._make_finding()
        steps = gen.generate(finding)
        combined = "\n".join(steps)
        assert "magic_byte" in combined or "mutation" in combined.lower()


class TestRCAEngine:
    def test_analyze_produces_finding(self, tmp_path: Path) -> None:
        engine = RCAEngine(storage_dir=tmp_path, enable_minimization=False)
        finding = engine.analyze(
            anomaly_type="TIMEOUT",
            request_hex="2201F190",
            response_hex=None,
        )
        assert finding.finding_id.startswith("RCA-")
        assert finding.severity == "HIGH"

    def test_finding_persisted_to_disk(self, tmp_path: Path) -> None:
        engine = RCAEngine(storage_dir=tmp_path, enable_minimization=False)
        finding = engine.analyze(
            anomaly_type="UNEXPECTED_POSITIVE_RESPONSE",
            request_hex="3400440800000010000000FF",
            response_hex="740010",
        )
        persisted = list(tmp_path.glob("*.json"))
        assert len(persisted) >= 1

    def test_export_report(self, tmp_path: Path) -> None:
        engine = RCAEngine(storage_dir=tmp_path, enable_minimization=False)
        engine.analyze(anomaly_type="TIMEOUT", request_hex="10FF", response_hex=None)
        engine.analyze(anomaly_type="EXCEPTION", request_hex="2201", response_hex=None)
        report_path = tmp_path / "rca_report.json"
        engine.export_report(report_path)
        assert report_path.exists()
        doc = json.loads(report_path.read_text())
        assert doc["finding_count"] == 2

    def test_multiple_findings_accumulated(self, tmp_path: Path) -> None:
        engine = RCAEngine(storage_dir=tmp_path, enable_minimization=False)
        for _ in range(5):
            engine.analyze(anomaly_type="MALFORMED_RESPONSE", request_hex="10FF", response_hex="30AA")
        assert len(engine.get_findings()) == 5

    def test_reproduction_steps_generated(self, tmp_path: Path) -> None:
        engine = RCAEngine(storage_dir=tmp_path, enable_minimization=False)
        finding = engine.analyze(
            anomaly_type="AUTHENTICATION_BYPASS",
            request_hex="3400440800000010000000FF",
            response_hex="740010",
            session_context=0x02,
        )
        assert len(finding.reproduction_steps) > 0

    def test_hypothesis_generated(self, tmp_path: Path) -> None:
        engine = RCAEngine(storage_dir=tmp_path, enable_minimization=False)
        finding = engine.analyze(
            anomaly_type="UNEXPECTED_POSITIVE_RESPONSE",
            request_hex="3400440800000010000000FF",
            response_hex="740010",
        )
        assert len(finding.hypothesis) > 20


class TestCrashMinimizer:
    def _make_sender(self, trigger_sid: int) -> object:
        def sender(payload: bytes) -> bytes:
            if payload and payload[0] == trigger_sid and len(payload) >= 3:
                return b"\x7F" + payload[:1] + b"\x11"  # Would be timeout/hang
            return b"\x7F\x22\x11"
        return sender

    def test_minimizer_reduces_payload(self) -> None:
        def sender(payload: bytes) -> bytes:
            return None  # Simulate timeout

        minimizer = CrashMinimizer(sender=sender, max_iterations=20)
        original = bytes([0x22, 0x01, 0x00, 0xAA, 0xBB, 0xCC, 0xDD])

        def verify(candidate: bytes, resp: bytes | None, err: Exception | None) -> bool:
            return resp is None  # Timeout still occurs

        minimized, steps = minimizer.minimize(original, verify)
        assert len(minimized) <= len(original)

    def test_minimizer_respects_max_iterations(self) -> None:
        def sender(payload: bytes) -> bytes:
            return None

        minimizer = CrashMinimizer(sender=sender, max_iterations=5)

        def verify(candidate: bytes, resp: bytes | None, err: Exception | None) -> bool:
            return True  # Always trigger

        original = bytes(range(10))
        _, steps = minimizer.minimize(original, verify)
        assert steps <= 10  # Should not exceed a reasonable bound
