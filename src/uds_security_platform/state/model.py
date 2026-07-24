"""ECU state graph model for state-aware security testing.

Models the UDS session/security state machine as a directed graph,
enabling systematic state transition testing and hidden state discovery.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class SessionType(IntEnum):
    """Standard UDS diagnostic session types."""
    Default = 0x01
    Programming = 0x02
    Extended = 0x03
    Safety = 0x04
    # OEM-specific range (0x40–0x5E)
    OEM_40 = 0x40
    OEM_60 = 0x60


@dataclass(frozen=True)
class SessionNode:
    """A node in the ECU session state graph."""

    session_id: int
    label: str
    requires_security: bool = False
    required_security_level: int | None = None
    is_oem_specific: bool = False

    def __hash__(self) -> int:
        return hash(self.session_id)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, SessionNode):
            return self.session_id == other.session_id
        return NotImplemented


@dataclass
class TransitionEdge:
    """A directed edge representing a valid session transition."""

    from_session: int
    to_session: int
    service_id: int  # Always 0x10 for DiagnosticSessionControl
    subfunction: int  # Target session type
    requires_security_level: int | None = None
    confirmed: bool = False  # Set True after verified by probing
    response_code: int | None = None
    timing_ms: float | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class SecurityNode:
    """A security access level node."""

    level: int
    seed_subfunction: int
    key_subfunction: int
    label: str
    required_session: int | None = None
    seed_entropy_score: float | None = None
    timing_ms_mean: float | None = None
    timing_ms_stddev: float | None = None


@dataclass
class ECUStateGraph:
    """Complete ECU state graph: sessions, security levels, and transitions.

    Serves as the central model for state-aware fuzzing and
    attack surface analysis.
    """

    sessions: dict[int, SessionNode] = field(default_factory=dict)
    security_levels: dict[int, SecurityNode] = field(default_factory=dict)
    transitions: list[TransitionEdge] = field(default_factory=list)
    service_availability: dict[int, dict[int, list[int]]] = field(default_factory=dict)
    # service_availability[session_id][service_id] = list of supported subfunctions

    def add_session(self, node: SessionNode) -> None:
        self.sessions[node.session_id] = node

    def add_security_level(self, node: SecurityNode) -> None:
        self.security_levels[node.level] = node

    def add_transition(self, edge: TransitionEdge) -> None:
        self.transitions.append(edge)

    def record_service_availability(
        self,
        session_id: int,
        service_id: int,
        subfunctions: list[int] | None = None,
    ) -> None:
        """Record that a service is available in a given session."""
        if session_id not in self.service_availability:
            self.service_availability[session_id] = {}
        self.service_availability[session_id][service_id] = subfunctions or []

    def reachable_sessions(self, from_session: int) -> list[int]:
        """Return all sessions directly reachable from a given session."""
        return [
            t.to_session
            for t in self.transitions
            if t.from_session == from_session and t.confirmed
        ]

    def services_in_session(self, session_id: int) -> list[int]:
        """Return all services confirmed available in a session."""
        return list(self.service_availability.get(session_id, {}).keys())

    def attack_surface(self) -> dict[str, Any]:
        """Summarize the attack surface discovered from state graph."""
        privileged_services: list[dict[str, Any]] = []
        for session_id, services in self.service_availability.items():
            for sid in services:
                if sid in (0x27, 0x34, 0x36, 0x37, 0x2E, 0x3D):
                    privileged_services.append({
                        "session": f"0x{session_id:02X}",
                        "service": f"0x{sid:02X}",
                        "security_required": self.sessions.get(session_id, SessionNode(session_id, "")).requires_security,
                    })

        return {
            "session_count": len(self.sessions),
            "security_level_count": len(self.security_levels),
            "transition_count": len([t for t in self.transitions if t.confirmed]),
            "privileged_services": privileged_services,
            "high_risk_sessions": [
                f"0x{sid:02X}"
                for sid, node in self.sessions.items()
                if sid in (0x02, 0x03, 0x04) or node.is_oem_specific
            ],
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "sessions": {
                f"0x{sid:02X}": {
                    "label": node.label,
                    "requires_security": node.requires_security,
                    "required_security_level": node.required_security_level,
                    "is_oem_specific": node.is_oem_specific,
                }
                for sid, node in self.sessions.items()
            },
            "security_levels": {
                f"0x{lvl:02X}": {
                    "seed_subfunction": f"0x{node.seed_subfunction:02X}",
                    "key_subfunction": f"0x{node.key_subfunction:02X}",
                    "required_session": (
                        f"0x{node.required_session:02X}" if node.required_session else None
                    ),
                    "entropy_score": node.seed_entropy_score,
                }
                for lvl, node in self.security_levels.items()
            },
            "transitions": [
                {
                    "from": f"0x{t.from_session:02X}",
                    "to": f"0x{t.to_session:02X}",
                    "confirmed": t.confirmed,
                    "timing_ms": t.timing_ms,
                }
                for t in self.transitions
            ],
            "attack_surface": self.attack_surface(),
        }
