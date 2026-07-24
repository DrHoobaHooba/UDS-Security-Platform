"""Tests for ECU state graph model and session discovery."""

from __future__ import annotations

import pytest

from uds_security_platform.state.model import (
    ECUStateGraph,
    SecurityNode,
    SessionNode,
    SessionType,
    TransitionEdge,
)
from uds_security_platform.state.discovery import (
    DiscoveryConfig,
    SessionDiscovery,
    SecurityLevelDiscovery,
    ServiceAvailabilityMapper,
)


# ──────────────────────────────────────────────────────────── State Model


class TestSessionNode:
    def test_default_session_properties(self) -> None:
        node = SessionNode(session_id=0x01, label="DefaultSession")
        assert node.session_id == 0x01
        assert not node.requires_security
        assert not node.is_oem_specific

    def test_equality_by_session_id(self) -> None:
        a = SessionNode(session_id=0x01, label="A")
        b = SessionNode(session_id=0x01, label="B")
        assert a == b

    def test_inequality_different_id(self) -> None:
        a = SessionNode(session_id=0x01, label="A")
        b = SessionNode(session_id=0x02, label="B")
        assert a != b

    def test_hashable_for_set_membership(self) -> None:
        a = SessionNode(session_id=0x01, label="A")
        b = SessionNode(session_id=0x01, label="B")
        assert {a, b} == {a}


class TestECUStateGraph:
    def _build_graph(self) -> ECUStateGraph:
        graph = ECUStateGraph()
        graph.add_session(SessionNode(0x01, "DefaultSession"))
        graph.add_session(SessionNode(0x02, "ProgrammingSession"))
        graph.add_session(SessionNode(0x03, "ExtendedSession"))
        graph.add_security_level(SecurityNode(
            level=1, seed_subfunction=0x01, key_subfunction=0x02,
            label="Level1", required_session=0x03,
        ))
        graph.add_transition(TransitionEdge(
            from_session=0x01, to_session=0x03,
            service_id=0x10, subfunction=0x03, confirmed=True,
        ))
        return graph

    def test_add_and_retrieve_sessions(self) -> None:
        graph = self._build_graph()
        assert 0x01 in graph.sessions
        assert 0x03 in graph.sessions

    def test_reachable_sessions(self) -> None:
        graph = self._build_graph()
        reachable = graph.reachable_sessions(0x01)
        assert 0x03 in reachable

    def test_unconfirmed_transitions_not_reachable(self) -> None:
        graph = ECUStateGraph()
        graph.add_transition(TransitionEdge(
            from_session=0x01, to_session=0x02,
            service_id=0x10, subfunction=0x02, confirmed=False,
        ))
        reachable = graph.reachable_sessions(0x01)
        assert 0x02 not in reachable

    def test_service_availability(self) -> None:
        graph = self._build_graph()
        graph.record_service_availability(0x03, 0x27, [0x01, 0x03])
        services = graph.services_in_session(0x03)
        assert 0x27 in services

    def test_attack_surface_identifies_privileged_services(self) -> None:
        graph = self._build_graph()
        graph.record_service_availability(0x02, 0x34, [])  # RequestDownload in prog session
        surface = graph.attack_surface()
        assert any(s["service"] == "0x34" for s in surface["privileged_services"])

    def test_to_dict_complete(self) -> None:
        graph = self._build_graph()
        d = graph.to_dict()
        assert "sessions" in d
        assert "security_levels" in d
        assert "transitions" in d
        assert "attack_surface" in d


# ──────────────────────────────────────────────────────────── Session Discovery (mock ECU)


class MockECU:
    """Minimal mock ECU for testing session discovery."""

    SUPPORTED_SESSIONS = {0x01, 0x03}
    SUPPORTED_SECURITY_LEVELS = {1}

    def __call__(self, payload: bytes) -> bytes:
        if not payload:
            return b"\x7F\x00\x11"

        service = payload[0]

        if service == 0x10:  # DiagnosticSessionControl
            session = payload[1] if len(payload) > 1 else 0x00
            if session in self.SUPPORTED_SESSIONS:
                return bytes([0x50, session, 0x00, 0x19, 0x01, 0xF4])
            return bytes([0x7F, 0x10, 0x12])

        if service == 0x27:  # SecurityAccess
            sub = payload[1] if len(payload) > 1 else 0x00
            if sub == 0x01:  # Seed request for level 1
                return bytes([0x67, 0x01, 0xAA, 0xBB, 0xCC, 0xDD])
            return bytes([0x7F, 0x27, 0x12])

        if service == 0x3E:  # TesterPresent
            return bytes([0x7E, 0x00])

        # Default: service not supported
        return bytes([0x7F, service, 0x11])


class TestSessionDiscoveryWithMockECU:
    def test_discovers_supported_sessions(self) -> None:
        ecu = MockECU()
        discovery = SessionDiscovery(sender=ecu)
        found = discovery.discover_sessions()
        assert 0x01 in found
        assert 0x03 in found

    def test_does_not_include_unsupported_sessions(self) -> None:
        ecu = MockECU()
        discovery = SessionDiscovery(sender=ecu, config=DiscoveryConfig(session_range=(0x01, 0x05)))
        found = discovery.discover_sessions()
        # Session 0x02 and 0x04 not in SUPPORTED_SESSIONS
        assert 0x02 not in found
        assert 0x04 not in found

    def test_discover_transitions(self) -> None:
        ecu = MockECU()
        config = DiscoveryConfig(session_range=(0x01, 0x03), inter_request_delay_ms=0.0)
        discovery = SessionDiscovery(sender=ecu, config=config)
        transitions = discovery.discover_transitions([0x01, 0x03])
        confirmed = [t for t in transitions if t.confirmed]
        assert len(confirmed) >= 1


class TestSecurityLevelDiscoveryWithMockECU:
    def test_discovers_security_level_1(self) -> None:
        ecu = MockECU()
        config = DiscoveryConfig(security_level_range=(1, 3), inter_request_delay_ms=0.0)
        discovery = SecurityLevelDiscovery(sender=ecu, config=config)
        levels = discovery.discover_security_levels(session_context=0x03)
        assert any(n.level == 1 for n in levels)
