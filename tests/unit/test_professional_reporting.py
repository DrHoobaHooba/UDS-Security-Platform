"""Tests for CVSS scoring, risk framework, and professional reporting."""

from __future__ import annotations

import json
import pytest
from pathlib import Path

from uds_security_platform.reporting.risk import (
    CVSSv31Score,
    RiskLevel,
    SecurityFinding,
    CVSS_PROFILES,
)
from uds_security_platform.reporting.professional import ProfessionalReportGenerator


class TestRiskLevel:
    def test_highest_critical_wins(self) -> None:
        assert RiskLevel.highest(["LOW", "CRITICAL", "HIGH"]) == "CRITICAL"

    def test_highest_from_empty(self) -> None:
        assert RiskLevel.highest([]) == "INFO"

    def test_from_cvss_critical(self) -> None:
        assert RiskLevel.from_cvss(9.5) == "CRITICAL"

    def test_from_cvss_high(self) -> None:
        assert RiskLevel.from_cvss(7.5) == "HIGH"

    def test_from_cvss_medium(self) -> None:
        assert RiskLevel.from_cvss(5.0) == "MEDIUM"

    def test_from_cvss_low(self) -> None:
        assert RiskLevel.from_cvss(2.0) == "LOW"

    def test_from_cvss_info(self) -> None:
        assert RiskLevel.from_cvss(0.0) == "INFO"


class TestCVSSv31Score:
    def test_zero_impact_gives_zero_score(self) -> None:
        cvss = CVSSv31Score(confidentiality="N", integrity="N", availability="N")
        assert cvss.base_score() == 0.0

    def test_full_impact_high_score(self) -> None:
        cvss = CVSSv31Score(
            attack_vector="N", attack_complexity="L", privileges_required="N",
            user_interaction="N", scope="C",
            confidentiality="H", integrity="H", availability="H",
        )
        score = cvss.base_score()
        assert score >= 9.0  # Critical

    def test_score_between_0_and_10(self) -> None:
        for profile in CVSS_PROFILES.values():
            score = profile.base_score()
            assert 0.0 <= score <= 10.0

    def test_vector_string_format(self) -> None:
        cvss = CVSSv31Score()
        vs = cvss.vector_string()
        assert vs.startswith("CVSS:3.1/")
        assert "AV:" in vs
        assert "AC:" in vs
        assert "PR:" in vs

    def test_to_dict_structure(self) -> None:
        cvss = CVSSv31Score()
        d = cvss.to_dict()
        assert "base_score" in d
        assert "risk_level" in d
        assert "vector_string" in d

    def test_authentication_bypass_profile_is_critical(self) -> None:
        profile = CVSS_PROFILES["authentication_bypass_flashing"]
        assert profile.base_score() >= 9.0

    def test_ecu_hang_dos_profile_is_medium_or_above(self) -> None:
        profile = CVSS_PROFILES["ecu_hang_dos"]
        score = profile.base_score()
        # Adjacent network DoS: typically medium to high range
        assert score >= 5.0

    def test_known_score_adjacency_network_attack(self) -> None:
        # AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H should be ~7.5
        cvss = CVSSv31Score(
            attack_vector="N", attack_complexity="L", privileges_required="N",
            user_interaction="N", scope="U",
            confidentiality="N", integrity="N", availability="H",
        )
        score = cvss.base_score()
        assert 7.0 <= score <= 8.0


class TestSecurityFinding:
    def _make_finding(self) -> SecurityFinding:
        return SecurityFinding(
            finding_id="TST-001",
            title="Authentication Bypass in RequestDownload",
            category="authentication_bypass",
            description="The ECU accepted RequestDownload without SecurityAccess unlock.",
            severity="CRITICAL",
            cvss=CVSS_PROFILES["authentication_bypass_flashing"],
            affected_service="0x34",
            affected_session="0x02",
            evidence_requests=["3400440800000010000000FF"],
            evidence_responses=["740010"],
            reproduction_steps=["1. Send 10 02", "2. Send 34 00 44 08000000 000000FF"],
            recommendations=["Implement SecurityAccess check before RequestDownload"],
        )

    def test_to_dict_includes_cvss(self) -> None:
        finding = self._make_finding()
        d = finding.to_dict()
        assert d["cvss"] is not None
        assert "base_score" in d["cvss"]

    def test_to_dict_includes_all_fields(self) -> None:
        finding = self._make_finding()
        d = finding.to_dict()
        assert d["finding_id"] == "TST-001"
        assert d["severity"] == "CRITICAL"
        assert d["affected_service"] == "0x34"
        assert len(d["evidence_requests"]) == 1


class TestProfessionalReportGenerator:
    def _make_findings(self) -> list[SecurityFinding]:
        return [
            SecurityFinding(
                finding_id="F-001",
                title="Critical Finding",
                category="auth_bypass",
                description="Critical issue",
                severity="CRITICAL",
                cvss=CVSS_PROFILES["authentication_bypass_flashing"],
                recommendations=["Fix auth check"],
            ),
            SecurityFinding(
                finding_id="F-002",
                title="Medium Finding",
                category="protocol_violation",
                description="Protocol issue",
                severity="MEDIUM",
                recommendations=["Review protocol handling"],
            ),
        ]

    def test_generates_json_report(self, tmp_path: Path) -> None:
        gen = ProfessionalReportGenerator(output_dir=tmp_path)
        findings = self._make_findings()
        paths = gen.generate("Test Assessment", "ECU-001", findings, formats=["json"])
        assert "json" in paths
        json_path = Path(paths["json"])
        assert json_path.exists()
        doc = json.loads(json_path.read_text())
        assert doc["overall_risk"] == "CRITICAL"
        assert len(doc["findings"]) == 2

    def test_generates_html_report(self, tmp_path: Path) -> None:
        gen = ProfessionalReportGenerator(output_dir=tmp_path)
        findings = self._make_findings()
        paths = gen.generate("Test Assessment", "ECU-001", findings, formats=["html"])
        assert "html" in paths
        html_path = Path(paths["html"])
        assert html_path.exists()
        html = html_path.read_text()
        assert "CRITICAL" in html
        assert "Executive Summary" in html

    def test_generates_markdown_report(self, tmp_path: Path) -> None:
        gen = ProfessionalReportGenerator(output_dir=tmp_path)
        findings = self._make_findings()
        paths = gen.generate("Test Report", "ECU-001", findings, formats=["markdown"])
        assert "markdown" in paths
        md_path = Path(paths["markdown"])
        assert md_path.exists()
        content = md_path.read_text()
        assert "# Test Report" in content
        assert "CRITICAL" in content

    def test_empty_findings_report(self, tmp_path: Path) -> None:
        gen = ProfessionalReportGenerator(output_dir=tmp_path)
        paths = gen.generate("Empty Assessment", "ECU-002", [], formats=["json"])
        doc = json.loads(Path(paths["json"]).read_text())
        assert doc["overall_risk"] == "INFO"

    def test_coverage_data_included(self, tmp_path: Path) -> None:
        gen = ProfessionalReportGenerator(output_dir=tmp_path)
        coverage = {"overall_score": 55.5, "service_coverage_ratio": 0.6, "services_tested": {}}
        paths = gen.generate("Coverage Test", "ECU-003", [], coverage_data=coverage, formats=["json"])
        doc = json.loads(Path(paths["json"]).read_text())
        assert doc["coverage"]["overall_score"] == 55.5
