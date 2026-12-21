"""Coverage tracking for UDS protocol fuzzing campaigns."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ProtocolCoverage:
    """Tracks coverage of the UDS protocol test space.

    Records which services, subfunctions, sessions, DIDs, and routine
    IDs have been exercised during a campaign.
    """

    # {service_id: set of subfunctions seen for that service}
    services_tested: dict[int, set[int]] = field(default_factory=dict)
    sessions_tested: set[int] = field(default_factory=set)
    dids_tested: set[int] = field(default_factory=set)
    routines_tested: set[int] = field(default_factory=set)
    security_levels_tested: set[int] = field(default_factory=set)

    # Response coverage by service
    positive_responses: dict[int, int] = field(default_factory=dict)
    negative_responses: dict[int, dict[int, int]] = field(default_factory=dict)

    # Interesting payloads (caused non-standard behavior)
    interesting_payloads: list[bytes] = field(default_factory=list)

    def record_request(
        self,
        service_id: int,
        subfunction: int | None = None,
        session: int | None = None,
        did: int | None = None,
        routine: int | None = None,
        security_level: int | None = None,
    ) -> None:
        """Record a tested request."""
        if service_id not in self.services_tested:
            self.services_tested[service_id] = set()
        if subfunction is not None:
            self.services_tested[service_id].add(subfunction)

        if session is not None:
            self.sessions_tested.add(session)
        if did is not None:
            self.dids_tested.add(did)
        if routine is not None:
            self.routines_tested.add(routine)
        if security_level is not None:
            self.security_levels_tested.add(security_level)

    def record_response(self, service_id: int, nrc: int | None, positive: bool) -> None:
        """Record a response outcome for a service."""
        if positive:
            self.positive_responses[service_id] = (
                self.positive_responses.get(service_id, 0) + 1
            )
        elif nrc is not None:
            if service_id not in self.negative_responses:
                self.negative_responses[service_id] = {}
            self.negative_responses[service_id][nrc] = (
                self.negative_responses[service_id].get(nrc, 0) + 1
            )

    def record_interesting(self, payload: bytes) -> None:
        """Record a payload that caused unusual behavior."""
        if payload not in self.interesting_payloads:
            self.interesting_payloads.append(payload)

    def service_coverage_ratio(self, known_services: list[int] | None = None) -> float:
        """Fraction of known services that have been tested."""
        if not known_services:
            # Standard UDS service space
            known_services = list(range(0x10, 0x3F)) + [0x83, 0x84, 0x85, 0x86, 0x87]
        tested = len([s for s in known_services if s in self.services_tested])
        return round(tested / max(1, len(known_services)), 4)

    def subfunction_coverage_ratio(self, service_id: int, total_subfunctions: int = 256) -> float:
        """Fraction of subfunction space tested for a service."""
        tested = len(self.services_tested.get(service_id, set()))
        return round(tested / total_subfunctions, 4)

    def overall_score(self) -> float:
        """Composite 0–100 coverage score."""
        svc = self.service_coverage_ratio() * 40.0
        did = min(len(self.dids_tested) / 100.0, 1.0) * 20.0
        routine = min(len(self.routines_tested) / 20.0, 1.0) * 20.0
        session = min(len(self.sessions_tested) / 4.0, 1.0) * 10.0
        sec = min(len(self.security_levels_tested) / 5.0, 1.0) * 10.0
        return round(svc + did + routine + session + sec, 2)

    def to_dict(self) -> dict[str, Any]:
        """Serialize coverage data to a dictionary."""
        return {
            "services_tested": {
                f"0x{sid:02X}": sorted(list(subfns))
                for sid, subfns in self.services_tested.items()
            },
            "sessions_tested": sorted(list(self.sessions_tested)),
            "dids_tested": sorted(list(self.dids_tested)),
            "routines_tested": sorted(list(self.routines_tested)),
            "security_levels_tested": sorted(list(self.security_levels_tested)),
            "service_coverage_ratio": self.service_coverage_ratio(),
            "overall_score": self.overall_score(),
            "interesting_payload_count": len(self.interesting_payloads),
            "interesting_payloads": [payload.hex().upper() for payload in self.interesting_payloads],
            "positive_response_counts": {
                f"0x{sid:02X}": count
                for sid, count in self.positive_responses.items()
            },
            "negative_response_counts": {
                f"0x{sid:02X}": {
                    f"0x{nrc:02X}": count for nrc, count in nrc_map.items()
                }
                for sid, nrc_map in self.negative_responses.items()
            },
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProtocolCoverage:
        """Restore every recorded dimension, including legacy snapshots."""
        return cls(
            services_tested={
                int(sid, 16): set(values)
                for sid, values in data.get("services_tested", {}).items()
            },
            sessions_tested=set(data.get("sessions_tested", [])),
            dids_tested=set(data.get("dids_tested", [])),
            routines_tested=set(data.get("routines_tested", [])),
            security_levels_tested=set(data.get("security_levels_tested", [])),
            positive_responses={
                int(sid, 16): count
                for sid, count in data.get("positive_response_counts", {}).items()
            },
            negative_responses={
                int(sid, 16): {int(nrc, 16): count for nrc, count in counts.items()}
                for sid, counts in data.get("negative_response_counts", {}).items()
            },
            interesting_payloads=[
                bytes.fromhex(value) for value in data.get("interesting_payloads", [])
            ],
        )
