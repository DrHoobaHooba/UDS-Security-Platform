"""Offline validation for session, dispatch/health, replay and native plugin plans."""

from __future__ import annotations

import asyncio
import json
import threading
from pathlib import Path

import pytest

from uds_security_platform.client import (
    ECUClient,
    ECUClientConfig,
    IsoTpTransportAdapter,
)
from uds_security_platform.client.health import HealthMonitor
from uds_security_platform.client.session_manager import SessionError, SessionManager
from uds_security_platform.config.models import AppConfig
from uds_security_platform.fuzzing import CampaignConfig, CampaignManager, FuzzResult
from uds_security_platform.fuzzing.replay import (
    SequenceMinimizer,
    replay_campaign,
    replay_cases,
)
from uds_security_platform.integration.assessment import (
    AssessmentRunner,
    validate_assessment,
)
from uds_security_platform.integration.simulation import SimulatedEcuTransport
from uds_security_platform.plugins import (
    DIDEnumerationAttackPlugin,
    DIDEnumerationConfig,
    ECUFingerprintingAttackPlugin,
    ECUFingerprintingConfig,
    PluginContext,
    PluginRegistry,
    RoutineControlAttackPlugin,
    RoutineControlTestConfig,
    SecurityAccessAttackPlugin,
    SecurityAccessFrameworkConfig,
    ServiceDiscoveryAttackPlugin,
    ServiceDiscoveryConfig,
)
from uds_security_platform.protocol.uds.transaction import session_timing
from uds_security_platform.transport.base import TransportFrame
from uds_security_platform.transport.can.adapter import PythonCanTransport
from uds_security_platform.transport.dispatcher import ReceiveDispatcher
from uds_security_platform.transport.exceptions import ReceiveError
from uds_security_platform.transport.models import (
    CanConnectionConfig,
    IsoTpChannelConfig,
)


class SessionPeer(SimulatedEcuTransport):
    def __init__(self) -> None:
        super().__init__(IsoTpChannelConfig(0x700, 0x708))
        self.requests: list[bytes] = []
        self.reader_threads: set[int] = set()

    def send(self, frame: TransportFrame) -> None:
        if frame.payload[0] >> 4 == 0:
            request = frame.payload[1:1 + frame.payload[0]]
            self.requests.append(request)
            if request[:1] == b"\x10" and len(request) == 2:
                self._enqueue(b"\x06\x50" + request[1:] + b"\x00\x32\x01\xf4")
                return
        super().send(frame)

    def receive(self, timeout_s: float) -> TransportFrame | None:
        self.reader_threads.add(threading.get_ident())
        return super().receive(timeout_s)


def test_p2_star_units_and_session_echo_are_strict() -> None:
    assert session_timing(b"\x10\x03", b"\x50\x03\x00\x32\x01\xf4") == (50, 5000)
    for response in (b"", b"\x50\x01\x00\x32\x01\xf4", b"\x50\x03\x00\x00\x01\xf4"):
        with pytest.raises(Exception, match="response|positive"):
            session_timing(b"\x10\x03", response)


@pytest.mark.asyncio
async def test_real_client_negotiates_timing_and_closes_session() -> None:
    peer = SessionPeer()
    transport = IsoTpTransportAdapter(peer, peer.channel)
    client = ECUClient(transport=transport)
    await client.connect()
    info = await client.open_session(3)
    assert (info.p2_ms, info.p2_star_ms) == (50, 5000)
    assert transport.negotiated_timing == (0.05, 5.0)
    await client.disconnect()
    assert peer.requests == [b"\x10\x03", b"\x10\x01"]
    assert not peer.connected


@pytest.mark.asyncio
async def test_tester_present_failure_is_observable_and_not_retried() -> None:
    seen: list[bytes] = []
    sent = asyncio.Event()

    async def send(payload: bytes) -> bytes:
        seen.append(payload)
        if payload[0] == 0x10:
            return b"\x50" + payload[1:] + b"\x00\x32\x01\xf4"
        sent.set()
        raise ReceiveError("offline transport failed")

    manager = SessionManager(send, tester_present_interval_ms=10)
    await manager.open_session()
    await asyncio.wait_for(sent.wait(), 1)
    await asyncio.sleep(0)
    assert not manager.is_session_active()
    assert "ReceiveError" in manager.info.tester_present_error
    assert seen.count(b"\x3e\x80") == 1
    await manager.close_session()


@pytest.mark.asyncio
async def test_invalid_close_is_reported_instead_of_succeeding() -> None:
    async def send(payload: bytes) -> bytes:
        return b"\x50\x03\x00\x32\x01\xf4"

    manager = SessionManager(send)
    await manager.open_session()
    with pytest.raises(SessionError, match="target session unknown"):
        await manager.close_session()
    assert not manager.is_session_active()


@pytest.mark.asyncio
async def test_default_session_does_not_start_tester_present() -> None:
    async def send(payload: bytes) -> bytes:
        return b"\x50" + payload[1:] + b"\x00\x32\x01\xf4"

    manager = SessionManager(send)
    await manager.open_session(1)
    assert manager._tester_present_task is None
    await manager.close_session()


@pytest.mark.asyncio
async def test_dispatch_is_single_reader_and_health_shares_transactions(tmp_path: Path) -> None:
    peer = SessionPeer()
    adapter = IsoTpTransportAdapter(peer, peer.channel, receive_dispatch=True)
    client = ECUClient(transport=adapter)
    await client.connect()
    monitor = HealthMonitor(
        client, did=0xF190, approved_dids=[0xF190], mode="simulation",
        max_checks=2, interval_s=0.01,
    )
    try:
        await monitor.start()
        response = await client.exchange(b"\x22\xf1\x90", 0.5)
        await monitor.wait()
        assert response.startswith(b"\x62\xf1\x90")
        snapshot = monitor.snapshot()
        assert snapshot["state"] == "responsive"
        assert snapshot["checks"] == 2
        assert len(peer.reader_threads) == 1
        assert snapshot["receive"]["diagnostic_frames"] >= 3
        monitor.save(tmp_path / "health.json")
        assert json.loads((tmp_path / "health.json").read_text())["mode"] == "simulation"
    finally:
        await monitor.stop()
        await client.disconnect()
    assert not adapter.dispatcher.snapshot()["running"]


@pytest.mark.asyncio
async def test_health_rejections_are_not_crash_claims() -> None:
    peer = SessionPeer()
    client = ECUClient(transport=IsoTpTransportAdapter(peer, peer.channel, receive_dispatch=True))
    await client.connect()
    monitor = HealthMonitor(
        client, did=0x1234, approved_dids=[0x1234], mode="simulation",
        max_checks=2, failure_threshold=2, interval_s=0.01,
    )
    try:
        await monitor.start()
        await monitor.wait()
        snapshot = monitor.snapshot()
        assert snapshot["state"] == "probe_rejected"
        assert snapshot["consecutive_failures"] == 0
        assert all(item["outcome"] == "rejected" for item in snapshot["observations"])
        assert "crash" not in snapshot["state"]
    finally:
        await monitor.stop()
        await client.disconnect()


def test_health_requires_approved_probe_and_explicit_hardware_authorization() -> None:
    peer = SessionPeer()
    client = ECUClient(transport=IsoTpTransportAdapter(peer, peer.channel, receive_dispatch=True))
    with pytest.raises(ValueError, match="approved"):
        HealthMonitor(client, did=0xF190, approved_dids=[], mode="simulation")
    with pytest.raises(ValueError, match="authorize_active"):
        HealthMonitor(client, did=0xF190, approved_dids=[0xF190], mode="hardware")


def test_dispatch_overflow_is_fatal_not_silent() -> None:
    class Flood(SessionPeer):
        def receive(self, timeout_s: float) -> TransportFrame:
            return TransportFrame(self.channel.rx_id, b"\x01\x62")

    peer = Flood()
    dispatcher = ReceiveDispatcher(peer, peer.channel, capacity=1)
    dispatcher.connect()
    try:
        dispatcher._thread.join(1)
        with pytest.raises(ReceiveError, match="overflow"):
            dispatcher.receive(0)
        assert dispatcher.snapshot()["queue_overflows"] == 1
    finally:
        dispatcher.disconnect()
    assert not peer.connected


def test_dispatch_thread_start_failure_disconnects_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_start(thread: threading.Thread) -> None:
        raise RuntimeError("thread unavailable")

    peer = SessionPeer()
    dispatcher = ReceiveDispatcher(peer, peer.channel)
    monkeypatch.setattr("uds_security_platform.transport.dispatcher.Thread.start", fail_start)
    with pytest.raises(RuntimeError, match="thread unavailable"):
        dispatcher.connect()
    assert not peer.connected
    assert not dispatcher.snapshot()["running"]
    assert dispatcher._thread is None
    dispatcher.disconnect()


def test_dispatch_receive_failure_is_exposed() -> None:
    class Broken(SessionPeer):
        def receive(self, timeout_s: float) -> TransportFrame:
            raise ReceiveError("offline receive broke")

    peer = Broken()
    dispatcher = ReceiveDispatcher(peer, peer.channel)
    dispatcher.connect()
    try:
        dispatcher._thread.join(1)
        assert "offline receive broke" in dispatcher.snapshot()["failure"]
        with pytest.raises(ReceiveError, match="offline receive broke"):
            dispatcher.send(TransportFrame(0x700, b"\x01\x22"))
    finally:
        dispatcher.disconnect()


def source_campaign(tmp_path: Path):
    manager = CampaignManager(tmp_path)
    campaign = manager.create_campaign(CampaignConfig(name="source"))
    campaign.results = [
        FuzzResult(
            case_id=str(index), request_hex=payload, response_hex=None,
            timing_ms=1, classification="timeout", nrc=None, status="timeout",
            metadata={"step_index": index},
        )
        for index, payload in enumerate(["222001", "222002", "222003"])
    ]
    return campaign


@pytest.mark.asyncio
async def test_ordered_replay_preserves_source_and_never_resumes_state(tmp_path: Path) -> None:
    source = source_campaign(tmp_path / "source")
    seen: list[bytes] = []

    async def exchange(payload: bytes, timeout_s: float) -> bytes:
        seen.append(payload)
        return b"\x62" + payload[1:] + b"\x00"

    result = await replay_campaign(
        source, CampaignManager(tmp_path / "replay"), exchange,
        mode="simulation", case_ids=["2", "0"],
    )
    assert seen == [b"\x22\x20\x01", b"\x22\x20\x03"]
    assert result.status.value == "completed"
    assert result.config.extra["source_campaign_id"] == source.campaign_id
    assert result.results[1].metadata["source_case_id"] == "2"
    assert len(source.results) == 3
    with pytest.raises(ValueError, match="unknown"):
        replay_cases(source, case_ids=["missing"])


@pytest.mark.asyncio
async def test_replay_hardware_requires_exact_payload_approval_before_send(tmp_path: Path) -> None:
    source = source_campaign(tmp_path / "source")
    seen = []

    async def exchange(payload: bytes, timeout_s: float) -> bytes:
        seen.append(payload)
        return b"\x62"

    with pytest.raises(ValueError, match="byte-for-byte"):
        await replay_campaign(
            source, CampaignManager(tmp_path / "replay"), exchange,
            mode="hardware", authorize_active=True, approved_requests=[b"\x22\x20\x01"],
        )
    assert seen == []


@pytest.mark.asyncio
@pytest.mark.parametrize("limits", [
    {"max_cases": 0}, {"max_cases": True}, {"max_cases": 10001},
    {"timeout_s": 0}, {"timeout_s": float("nan")}, {"max_duration_s": 0},
])
async def test_replay_invalid_limits_create_no_campaign_or_sends(tmp_path: Path, limits: dict) -> None:
    source = source_campaign(tmp_path / "source")
    seen = []

    async def exchange(payload: bytes, timeout_s: float) -> bytes:
        seen.append(payload)
        return b"\x62"

    output = tmp_path / "replay"
    with pytest.raises(ValueError):
        await replay_campaign(
            source, CampaignManager(output), exchange, mode="simulation", **limits,
        )
    assert not seen
    assert not list(output.rglob("*.json"))


@pytest.mark.asyncio
async def test_sequence_minimization_reduces_and_confirms(tmp_path: Path) -> None:
    seen = []
    trigger = b"\x22\x20\x02"

    async def oracle(payloads: tuple[bytes, ...]) -> bool:
        seen.append(payloads)
        return trigger in payloads

    result = await SequenceMinimizer(oracle).minimize(
        [b"\x22\x20\x01", trigger, b"\x22\x20\x03"],
        output=tmp_path / "minimized.json", mode="simulation",
    )
    assert result.status == "reduced" and result.confirmed
    assert result.minimized_hex == ["222002"]
    assert len(seen) == result.attempts <= 64
    assert seen[0] == seen[1]
    assert seen[-1] == seen[-2] == (trigger,)
    assert json.loads((tmp_path / "minimized.json").read_text())["confirmed"]


@pytest.mark.asyncio
async def test_nonreproducible_minimization_is_not_claimed_success(tmp_path: Path) -> None:
    calls = []

    async def unstable(payloads: tuple[bytes, ...]) -> bool:
        calls.append(payloads)
        return len(calls) == 1

    result = await SequenceMinimizer(unstable).minimize(
        [b"\x22"], output=tmp_path / "unstable.json", mode="simulation",
    )
    assert result.status == "not_reproducible" and not result.confirmed
    assert result.attempts == 2


@pytest.mark.asyncio
async def test_minimizer_cancellation_persists_partial_trials(tmp_path: Path) -> None:
    entered = asyncio.Event()

    async def oracle(payloads: tuple[bytes, ...]) -> bool:
        entered.set()
        await asyncio.Event().wait()
        return False

    task = asyncio.create_task(SequenceMinimizer(oracle).minimize(
        [b"\x22"], output=tmp_path / "cancelled.json", mode="simulation",
    ))
    await asyncio.wait_for(entered.wait(), 1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert json.loads((tmp_path / "cancelled.json").read_text())["status"] == "cancelled"


@pytest.mark.asyncio
async def test_minimization_timeout_is_bounded_and_persisted(tmp_path: Path) -> None:
    async def oracle(payloads: tuple[bytes, ...]) -> bool:
        await asyncio.sleep(1)
        return True

    result = await SequenceMinimizer(oracle, max_duration_s=0.01).minimize(
        [b"\x22"], output=tmp_path / "timeout.json", mode="simulation",
    )
    assert result.status == "budget_exhausted"
    assert result.attempts == 1 and not result.confirmed


@pytest.mark.asyncio
async def test_byte_level_minimization_requires_and_uses_trial_restoration(tmp_path: Path) -> None:
    restored = []

    async def restore() -> bool:
        restored.append(True)
        return True

    async def oracle(payloads: tuple[bytes, ...]) -> bool:
        return any(b"\x22" in payload for payload in payloads)

    result = await SequenceMinimizer(oracle, restore=restore).minimize(
        [b"\xAA\x22\xBB"], output=tmp_path / "byte-minimized.json",
        mode="simulation", granularity="bytes",
    )
    assert result.status == "reduced" and result.confirmed
    assert result.minimized_hex == ["22"]
    assert len(restored) == result.attempts
    saved = json.loads((tmp_path / "byte-minimized.json").read_text())
    assert saved["granularity"] == "bytes"


@pytest.mark.asyncio
async def test_byte_level_minimization_refuses_hardware_and_hardware_requires_restore(
    tmp_path: Path,
) -> None:
    calls = []

    async def oracle(payloads: tuple[bytes, ...]) -> bool:
        calls.append(payloads)
        return True

    minimizer = SequenceMinimizer(oracle)
    with pytest.raises(ValueError, match="simulation-only"):
        await minimizer.minimize(
            [b"\x22"], output=tmp_path / "blocked.json", mode="hardware",
            authorize_active=True, approved_requests=[b"\x22"], granularity="bytes",
        )
    with pytest.raises(ValueError, match="restore callback"):
        await minimizer.minimize(
            [b"\x22"], output=tmp_path / "blocked.json", mode="hardware",
            authorize_active=True, approved_requests=[b"\x22"],
        )
    assert calls == [] and not (tmp_path / "blocked.json").exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["service", "did", "routine", "fingerprint", "security"])
async def test_remaining_plugins_execute_native_plans_on_callers_loop(tmp_path: Path, kind: str) -> None:
    loop = asyncio.get_running_loop()
    requests = []
    instances = {
        "service": ServiceDiscoveryAttackPlugin(ServiceDiscoveryConfig(service_ids=[0x22], include_subfunction_scan=False)),
        "did": DIDEnumerationAttackPlugin(DIDEnumerationConfig(use_common_dids=False, explicit_dids=[0xF190])),
        "routine": RoutineControlAttackPlugin(RoutineControlTestConfig(
            use_common_routine_ids=False, explicit_routine_ids=[0x1234], sub_functions=[3],
        )),
        "fingerprint": ECUFingerprintingAttackPlugin(ECUFingerprintingConfig(
            session_types=[], service_ids=[], software_dids={0xF190: "identity"}, hardware_dids={},
        )),
        "security": SecurityAccessAttackPlugin(SecurityAccessFrameworkConfig(
            levels=[1], seed_samples_per_level=1,
        )),
    }

    async def sender(payload: bytes) -> bytes:
        assert asyncio.get_running_loop() is loop
        requests.append(payload)
        return bytes([payload[0] + 0x40]) + payload[1:] + b"\x41"

    plugin = instances[kind]
    registry = PluginRegistry()
    registry.register(plugin)
    result = await registry.execute_attack_async(plugin.metadata.plugin_id, PluginContext({
        "request_sender": sender, "mode": "simulation", "output_dir": str(tmp_path),
        "security_scope": "seed_capture",
    }))
    assert result.success, result.error
    assert len(requests) == 1
    report = result.output.data["report"]
    assert report["plugin_id"] == plugin.metadata.plugin_id
    assert report["campaign"]["status"] == "completed"
    canonical = json.loads(Path(result.output.data["artifacts"]["campaign"]).read_text())
    assert canonical["config"]["extra"]["plugin_id"] == plugin.metadata.plugin_id
    if kind == "did":
        assert result.output.data["decoded"] == {"0xF190": "A"}


@pytest.mark.asyncio
async def test_security_async_requires_explicit_scope_and_never_auto_unlocks(tmp_path: Path) -> None:
    seen = []
    plugin = SecurityAccessAttackPlugin()
    with pytest.raises(ValueError, match="security_scope"):
        await plugin.execute_async(PluginContext({"request_sender": lambda request: seen.append(request)}))
    assert seen == []


@pytest.mark.asyncio
async def test_native_service_scan_preserves_full_subfunction_byte_range(tmp_path: Path) -> None:
    seen = []

    async def sender(payload: bytes) -> bytes:
        seen.append(payload)
        return b"\x7f\x3e\x12"

    plugin = ServiceDiscoveryAttackPlugin(ServiceDiscoveryConfig(
        service_ids=[0x3E], subfunction_range=(0x80, 0x81),
    ))
    result = await plugin.execute_async(PluginContext({
        "request_sender": sender, "mode": "simulation", "output_dir": str(tmp_path),
    }))
    assert result.success
    assert seen == [b"\x3e", b"\x3e\x80", b"\x3e\x81"]


@pytest.mark.asyncio
async def test_native_routine_rejects_boolean_subfunction_before_send(tmp_path: Path) -> None:
    seen = []
    plugin = RoutineControlAttackPlugin(RoutineControlTestConfig(sub_functions=[True]))
    with pytest.raises(ValueError, match="subfunctions"):
        await plugin.execute_async(PluginContext({
            "request_sender": lambda payload: seen.append(payload),
            "mode": "simulation", "output_dir": str(tmp_path),
        }))
    assert not seen


@pytest.mark.asyncio
async def test_plugin_hardware_preflight_rejects_all_unapproved_plans(tmp_path: Path) -> None:
    peer = SessionPeer()
    client = ECUClient(transport=IsoTpTransportAdapter(peer, peer.channel))
    await client.connect()
    try:
        plugin = RoutineControlAttackPlugin()
        with pytest.raises(ValueError, match="authorize_active"):
            await plugin.execute_async(PluginContext({
                "ecu_client": client, "mode": "hardware", "output_dir": str(tmp_path),
            }))
        assert peer.requests == []
    finally:
        await client.disconnect()


@pytest.mark.asyncio
async def test_real_suppressed_tester_present_finishes_without_error() -> None:
    peer = SessionPeer()
    client = ECUClient(
        transport=IsoTpTransportAdapter(peer, peer.channel),
        config=ECUClientConfig(tester_present_interval_ms=10),
    )
    await client.connect()
    try:
        info = await client.open_session()
        for _ in range(50):
            if info.last_tester_present_at is not None:
                break
            await asyncio.sleep(0.01)
        assert info.last_tester_present_at is not None
        assert info.tester_present_error is None
        assert info.is_active
        assert b"\x3e\x80" in peer.requests
    finally:
        await client.disconnect()


@pytest.mark.asyncio
async def test_health_failure_threshold_is_distinct_from_bus_activity() -> None:
    class Silent(SessionPeer):
        def send(self, frame: TransportFrame) -> None:
            self.requests.append(frame.payload[1:1 + frame.payload[0]])

    peer = Silent()
    client = ECUClient(transport=IsoTpTransportAdapter(
        peer, peer.channel, receive_dispatch=True, p2_s=0.01,
    ))
    await client.connect()
    monitor = HealthMonitor(
        client, did=0xF190, approved_dids=[0xF190], mode="simulation",
        max_checks=2, interval_s=0.01, failure_threshold=2, timeout_s=0.1,
    )
    try:
        await monitor.start()
        await monitor.wait()
        assert monitor.state == "communication_failure"
        assert monitor.checks == monitor.consecutive_failures == 2
        assert peer.requests == [b"\x22\xf1\x90"] * 2
        assert all(item["outcome"] == "timeout" for item in monitor.history)
    finally:
        await monitor.stop()
        await client.disconnect()


@pytest.mark.asyncio
async def test_can_send_is_not_blocked_by_continuous_receive() -> None:
    entered, release, sent = threading.Event(), threading.Event(), threading.Event()

    class Bus:
        def recv(self, timeout: float):
            entered.set()
            release.wait(1)

        def send(self, message, timeout: float) -> None:
            sent.set()

        def shutdown(self) -> None:
            pass

    transport = PythonCanTransport(
        CanConnectionConfig("pcan", "PCAN_USBBUS1", 250000),
        bus_factory=lambda **kwargs: Bus(),
    )
    transport.connect()
    receive = asyncio.create_task(asyncio.to_thread(transport.receive, 0.1))
    assert await asyncio.to_thread(entered.wait, 1)
    send = asyncio.create_task(asyncio.to_thread(
        transport.send, TransportFrame(0x700, b"\x01\x22"),
    ))
    try:
        assert await asyncio.to_thread(sent.wait, 0.5)
    finally:
        release.set()
        await asyncio.gather(receive, send)
        transport.disconnect()


def test_dispatch_enabled_assessment_preserves_trace_and_case_count(tmp_path: Path) -> None:
    config = AppConfig()
    config.reporting.output_dir = str(tmp_path)
    config.assessment.max_cases = 3
    summary = AssessmentRunner(config, receive_dispatch=True).run("simulation")
    assert summary["status"] == "completed"
    assert summary["receive_dispatch"]
    assert summary["receive_telemetry"]["diagnostic_frames"] > 0
    assert not summary["receive_telemetry"]["running"]
    assert len(summary["results"]) == 3
    assert validate_assessment(Path(summary["artifacts"]["json"]).parent)["valid"]


@pytest.mark.asyncio
async def test_minimizer_rejects_hardware_without_authorization(tmp_path: Path) -> None:
    seen = []

    async def oracle(payloads: tuple[bytes, ...]) -> bool:
        seen.append(payloads)
        return True

    with pytest.raises(ValueError, match="authorize_active"):
        await SequenceMinimizer(oracle).minimize(
            [b"\x22"], output=tmp_path / "never-created.json", mode="hardware",
        )
    assert not seen and not (tmp_path / "never-created.json").exists()


@pytest.mark.asyncio
async def test_seed_capture_stops_on_lockout_without_session_reset(tmp_path: Path) -> None:
    seen = []

    async def sender(payload: bytes) -> bytes:
        seen.append(payload)
        return b"\x7f\x27\x36"

    plugin = SecurityAccessAttackPlugin(SecurityAccessFrameworkConfig(seed_samples_per_level=3))
    result = await plugin.execute_async(PluginContext({
        "request_sender": sender, "mode": "simulation", "security_scope": "seed_capture",
        "output_dir": str(tmp_path),
    }))
    assert not result.success
    assert seen == [b"\x27\x01"]
    assert result.data["report"]["campaign"]["status"] == "inconclusive"


@pytest.mark.asyncio
async def test_async_did_decoder_output_is_persistent(tmp_path: Path) -> None:
    plugin = DIDEnumerationAttackPlugin(DIDEnumerationConfig(use_common_dids=False, explicit_dids=[0xF190]))

    async def sender(payload: bytes) -> bytes:
        return b"\x62\xf1\x90OFFLINE"

    result = await plugin.execute_async(PluginContext({
        "request_sender": sender, "output_dir": str(tmp_path), "mode": "simulation",
    }))
    saved = json.loads(Path(result.data["artifacts"]["decoded"]).read_text())
    assert saved["decoded"] == {"0xF190": "OFFLINE"}
    assert saved["campaign_id"] == result.data["report"]["campaign"]["campaign_id"]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["service", "did", "routine", "fingerprint", "security"])
async def test_remaining_native_plugins_use_real_client_transactions(tmp_path: Path, kind: str) -> None:
    peer = SessionPeer()
    client = ECUClient(transport=IsoTpTransportAdapter(peer, peer.channel, receive_dispatch=True))
    plugins = {
        "service": ServiceDiscoveryAttackPlugin(ServiceDiscoveryConfig(service_ids=[0x22], include_subfunction_scan=False)),
        "did": DIDEnumerationAttackPlugin(DIDEnumerationConfig(use_common_dids=False, explicit_dids=[0xF190])),
        "routine": RoutineControlAttackPlugin(RoutineControlTestConfig(
            use_common_routine_ids=False, explicit_routine_ids=[0x1234], sub_functions=[3],
        )),
        "fingerprint": ECUFingerprintingAttackPlugin(ECUFingerprintingConfig(
            session_types=[], service_ids=[], software_dids={0xF190: "identity"}, hardware_dids={},
        )),
        "security": SecurityAccessAttackPlugin(SecurityAccessFrameworkConfig(seed_samples_per_level=1)),
    }
    await client.connect()
    try:
        result = await plugins[kind].execute_async(PluginContext({
            "ecu_client": client, "mode": "simulation", "output_dir": str(tmp_path),
            "security_scope": "seed_capture",
        }))
        assert result.success
        assert result.data["report"]["sender_kind"] == "transaction_client"
        assert len(peer.requests) == 1
        assert client.is_connected()
    finally:
        await client.disconnect()


@pytest.mark.asyncio
async def test_minimizer_never_exceeds_attempt_budget(tmp_path: Path) -> None:
    seen = []

    async def oracle(payloads: tuple[bytes, ...]) -> bool:
        seen.append(payloads)
        return True

    result = await SequenceMinimizer(oracle, max_attempts=4).minimize(
        [b"\x22", b"\x3e\x00"], output=tmp_path / "bounded.json", mode="simulation",
    )
    assert result.confirmed
    assert result.status == "unchanged"
    assert len(seen) == result.attempts == 4


@pytest.mark.asyncio
async def test_health_stop_drains_inflight_probe_before_bus_close() -> None:
    entered, release = threading.Event(), threading.Event()

    class Blocking(SessionPeer):
        def receive(self, timeout_s: float) -> TransportFrame | None:
            entered.set()
            release.wait(1)
            return super().receive(timeout_s)

    peer = Blocking()
    client = ECUClient(transport=IsoTpTransportAdapter(peer, peer.channel, receive_dispatch=True))
    await client.connect()
    monitor = HealthMonitor(client, did=0xF190, approved_dids=[0xF190], mode="simulation")
    try:
        await monitor.start()
        assert await asyncio.to_thread(entered.wait, 1)
        stop = asyncio.create_task(monitor.stop())
        await asyncio.sleep(0.01)
        # Stop may cancel before a send starts; it must never close caller-owned CAN.
        assert peer.connected
        release.set()
        await stop
        assert peer.connected
    finally:
        release.set()
        await monitor.stop()
        await client.disconnect()


def test_cli_dispatch_flag_runs_without_extra_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    from uds_security_platform.cli.main import main
    from uds_security_platform.config.loader import ConfigLoader

    config = AppConfig()
    config.assessment.max_cases = 1
    config.reporting.output_dir = str(tmp_path / "reports")
    path = tmp_path / "input.yaml"
    ConfigLoader().dump_app_config(config, path)
    monkeypatch.setattr("sys.argv", [
        "uds-sec", "assess", "--mode", "simulation", "--receive-dispatch",
        "--config", str(path),
    ])
    assert main() == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["receive_dispatch"]
    assert len(summary["results"]) == 1
