"""CVSS v3.1 scoring and professional risk framework for security findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class RiskLevel:
    """Standardized risk levels with numeric ordering."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    _ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}

    @classmethod
    def highest(cls, levels: list[str]) -> str:
        if not levels:
            return cls.INFO
        return max(levels, key=lambda l: cls._ORDER.get(l, 0))

    @classmethod
    def from_cvss(cls, score: float) -> str:
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.INFO


@dataclass
class CVSSv31Score:
    """CVSS v3.1 base score calculation.

    Reference: https://www.first.org/cvss/v3.1/specification-document
    """

    # Attack Vector: N=Network, A=Adjacent, L=Local, P=Physical
    attack_vector: str = "A"
    # Attack Complexity: L=Low, H=High
    attack_complexity: str = "L"
    # Privileges Required: N=None, L=Low, H=High
    privileges_required: str = "L"
    # User Interaction: N=None, R=Required
    user_interaction: str = "N"
    # Scope: U=Unchanged, C=Changed
    scope: str = "U"
    # Confidentiality: N=None, L=Low, H=High
    confidentiality: str = "L"
    # Integrity: N=None, L=Low, H=High
    integrity: str = "H"
    # Availability: N=None, L=Low, H=High
    availability: str = "L"

    _AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    _AC = {"L": 0.77, "H": 0.44}
    _PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
    _PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
    _UI = {"N": 0.85, "R": 0.62}
    _CIA = {"N": 0.0, "L": 0.22, "H": 0.56}

    def base_score(self) -> float:
        """Calculate CVSS v3.1 base score."""
        av = self._AV.get(self.attack_vector, 0.62)
        ac = self._AC.get(self.attack_complexity, 0.77)
        pr_map = self._PR_C if self.scope == "C" else self._PR_U
        pr = pr_map.get(self.privileges_required, 0.62)
        ui = self._UI.get(self.user_interaction, 0.85)
        s = self.scope

        c = self._CIA.get(self.confidentiality, 0.22)
        i = self._CIA.get(self.integrity, 0.56)
        a = self._CIA.get(self.availability, 0.22)

        iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a)
        if s == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

        exploitability = 8.22 * av * ac * pr * ui

        if impact <= 0:
            return 0.0

        if s == "U":
            raw = min(impact + exploitability, 10)
        else:
            raw = min(1.08 * (impact + exploitability), 10)

        # Round up to nearest 0.1
        return round(raw * 10) / 10

    def vector_string(self) -> str:
        return (
            f"CVSS:3.1/AV:{self.attack_vector}/AC:{self.attack_complexity}"
            f"/PR:{self.privileges_required}/UI:{self.user_interaction}"
            f"/S:{self.scope}/C:{self.confidentiality}/I:{self.integrity}/A:{self.availability}"
        )

    def to_dict(self) -> dict[str, Any]:
        score = self.base_score()
        return {
            "base_score": score,
            "risk_level": RiskLevel.from_cvss(score),
            "vector_string": self.vector_string(),
            "metrics": {
                "attack_vector": self.attack_vector,
                "attack_complexity": self.attack_complexity,
                "privileges_required": self.privileges_required,
                "user_interaction": self.user_interaction,
                "scope": self.scope,
                "confidentiality": self.confidentiality,
                "integrity": self.integrity,
                "availability": self.availability,
            },
        }


# Pre-built CVSS profiles for common automotive findings
CVSS_PROFILES = {
    "authentication_bypass_flashing": CVSSv31Score(
        attack_vector="A", attack_complexity="L", privileges_required="N",
        user_interaction="N", scope="C", confidentiality="H", integrity="H", availability="H",
    ),
    "weak_seed_static": CVSSv31Score(
        attack_vector="A", attack_complexity="L", privileges_required="N",
        user_interaction="N", scope="U", confidentiality="L", integrity="H", availability="L",
    ),
    "weak_seed_lcg": CVSSv31Score(
        attack_vector="A", attack_complexity="L", privileges_required="N",
        user_interaction="N", scope="U", confidentiality="L", integrity="H", availability="L",
    ),
    "ecu_hang_dos": CVSSv31Score(
        attack_vector="A", attack_complexity="L", privileges_required="N",
        user_interaction="N", scope="U", confidentiality="N", integrity="N", availability="H",
    ),
    "unexpected_service_acceptance": CVSSv31Score(
        attack_vector="A", attack_complexity="L", privileges_required="N",
        user_interaction="N", scope="U", confidentiality="L", integrity="H", availability="L",
    ),
    "protocol_violation_info_leak": CVSSv31Score(
        attack_vector="A", attack_complexity="L", privileges_required="N",
        user_interaction="N", scope="U", confidentiality="L", integrity="N", availability="N",
    ),
}


@dataclass
class SecurityFinding:
    """Professional security finding with full CVSS scoring and evidence."""

    finding_id: str
    title: str
    category: str
    description: str
    severity: str
    cvss: CVSSv31Score | None = None
    affected_service: str | None = None
    affected_session: str | None = None
    evidence_requests: list[str] = field(default_factory=list)
    evidence_responses: list[str] = field(default_factory=list)
    reproduction_steps: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    status: str = "open"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "category": self.category,
            "description": self.description,
            "severity": self.severity,
            "cvss": self.cvss.to_dict() if self.cvss else None,
            "affected_service": self.affected_service,
            "affected_session": self.affected_session,
            "evidence_requests": self.evidence_requests,
            "evidence_responses": self.evidence_responses,
            "reproduction_steps": self.reproduction_steps,
            "recommendations": self.recommendations,
            "references": self.references,
            "status": self.status,
        }
