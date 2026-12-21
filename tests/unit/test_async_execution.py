"""Offline execution through the actual async client/transaction composition."""

from __future__ import annotations

import asyncio
import json
import threading
from pathlib import Path

import pytest

from uds_security_platform.client import ECUClient, IsoTpTransportAdapter
from uds_security_platform.client.request_scheduler import RequestPriority
from uds_security_platform.config.models import AppConfig
from uds_security_platform.core import ConfigurationError
from uds_security_platform.fuzzing.campaign import (
    CampaignConfig,
    CampaignManager,
    CampaignStatus,
    FuzzResult,
)
from uds_security_platform.integration.assessment import (
    AssessmentRunner,
    validate_assessment,
)
from uds_security_platform.integration.simulation import SimulatedEcuTransport
from uds_security_platform.protocol.uds.exceptions import UDSNegativeResponseError
from uds_security_platform.transport.base import TransportFrame
from uds_security_platform.transport.exceptions import IsoTpTimeoutError
from uds_security_platform.transport.models import IsoTpChannelConfig

CHANNEL = IsoTpChannelConfig(0x700, 0x708, timeout_s=0.2)
READ = b"\x22\xf1\x90"


class RecordingPeer(SimulatedEcuTransport):
    def __init__(self) -> None:
        super().__init__(CHANNEL)
        self.requests: list[bytes] = []
        self.pending = False
        self.silent = False
        self.disconnected = False

    def send(self, frame: TransportFrame) -> None:
        if frame.payload[0] >> 4 == 0:
            request = frame.payload[1:1 + frame.payload[0]]
            self.requests.append(request)
            if self.pending:
                self._enqueue(b"\x03\x7f" + request[:1] + b"\x78")
            if self.silent:
                return
        super().send(frame)

    def disconnect(self) -> None:
        self.disconnected = True
        super().disconnect()


def adapter(peer: RecordingPeer) -> IsoTpTransportAdapter:
    return IsoTpTransportAdapter(peer, CHANNEL, p2_s=0.01, p2_star_s=0.02)


@pytest.mark.asyncio
async def test_client_pending_negative_and_suppression_send_once() -> None:
    peer = RecordingPeer()
    peer.pending = True
    client = ECUClient(transport=adapter(peer))
    await client.connect()
    try:
        assert await client.exchange(READ) == b"\x62\xf1\x90SIMULATED-ECU-001"
        assert peer.requests == [READ]
        peer.pending = False
        assert await client.exchange(b"\x22\x12\x34") == b"\x7f\x22\x31"
        with pytest.raises(UDSNegativeResponseError):
            await client.send_request_sync(b"\x22\x12\x34", max_retries=5)
        assert await client.exchange(b"\x3e\x80") is None
        assert await client.send_request_sync(b"\x3e\x80") == b""
        assert peer.requests == [READ, b"\x22\x12\x34", b"\x22\x12\x34", b"\x3e\x80", b"\x3e\x80"]
    finally:
        await client.disconnect()
    assert peer.disconnected


@pytest.mark.asyncio
async def test_timeout_and_pending_silence_never_retry() -> None:
    peer = RecordingPeer()
    peer.pending = True
    peer.silent = True
    client = ECUClient(transport=adapter(peer))
    await client.connect()
    try:
        with pytest.raises(IsoTpTimeoutError):
            await client.exchange(READ, 0.1)
        with pytest.raises(IsoTpTimeoutError):
            await client.send_request_sync(b"\x11\x01", max_retries=10)
        assert peer.requests == [READ, b"\x11\x01"]
    finally:
        await client.disconnect()


class BlockingPeer(RecordingPeer):
    def __init__(self) -> None:
        super().__init__()
        self.entered = threading.Event()
        self.release = threading.Event()

    def receive(self, timeout_s: float) -> TransportFrame | None:
        self.entered.set()
        if not self.release.wait(1):
            raise RuntimeError("test did not release blocking I/O")
        return super().receive(timeout_s)


@pytest.mark.asyncio
async def test_cancellation_drains_io_before_disconnect() -> None:
    peer = BlockingPeer()
    client = ECUClient(transport=adapter(peer))
    await client.connect()
    request = asyncio.create_task(client.exchange(READ))
    assert await asyncio.to_thread(peer.entered.wait, 1)
    request.cancel()
    await asyncio.sleep(0)
    request.cancel()  # Repeated cancellation must not release the bus lock early.
    disconnect = asyncio.create_task(client.disconnect())
    try:
        await asyncio.sleep(0.01)
        assert not request.done()
        assert not disconnect.done()
        assert not peer.disconnected
    finally:
        peer.release.set()
    with pytest.raises(asyncio.CancelledError):
        await request
    await disconnect
    assert peer.disconnected
    assert peer.requests == [READ]


@pytest.mark.asyncio
async def test_waiting_cancellation_never_sends_and_loop_remains_responsive() -> None:
    peer = BlockingPeer()
    client = ECUClient(transport=adapter(peer))
    await client.connect()
    first = asyncio.create_task(client.exchange(READ))
    assert await asyncio.to_thread(peer.entered.wait, 1)
    second = asyncio.create_task(client.exchange(b"\x22\x12\x34"))
    await asyncio.sleep(0)
    second.cancel()
    with pytest.raises(asyncio.CancelledError):
        await second
    assert peer.requests == [READ]
    peer.release.set()
    assert await first
    await client.disconnect()


@pytest.mark.asyncio
async def test_scheduler_uses_one_attempt_and_notifies_unsent_work_on_stop() -> None:
    peer = BlockingPeer()
    client = ECUClient(transport=adapter(peer))
    await client.connect()
    errors: list[Exception] = []
    await client.send_request(
        READ, timeout_s=0.02, max_retries=9, error_callback=errors.append,
    )
    assert await asyncio.to_thread(peer.entered.wait, 1)
    await client.send_request(
        b"\x11\x01", priority=RequestPriority.CRITICAL,
        error_callback=errors.append,
    )
    disconnect = asyncio.create_task(client.disconnect())
    await asyncio.sleep(0.01)
    assert not disconnect.done()
    peer.release.set()
    await disconnect
    assert peer.requests == [READ]
    assert len(errors) == 2
    assert client.scheduler.get_stats().failed_requests == 2


def config_at(tmp_path: Path) -> AppConfig:
    config = AppConfig()
    config.reporting.output_dir = str(tmp_path)
    config.assessment.max_cases = 3
    return config


@pytest.mark.asyncio
async def test_async_assessment_persists_campaign_and_exact_results(tmp_path: Path) -> None:
    summary = await AssessmentRunner(config_at(tmp_path)).run_async("simulation")
    assert summary["status"] == summary["campaign_status"] == "completed"
    saved = json.loads(Path(summary["campaign_artifact"]).read_text(encoding="utf-8"))
    assert saved["results"] == summary["results"]
    assert saved["config"]["extra"]["mode"] == "simulation"
    assert saved["coverage"]["dids_tested"] == [0xF190]
    assert saved["coverage"]["services_tested"]["0x22"] == []
    assert saved["coverage"]["positive_response_counts"]["0x22"] == 1
    assert saved["coverage"]["negative_response_counts"]["0x22"]["0x13"] == 2
    assert saved["started_at"] and saved["finished_at"]
    assert validate_assessment(Path(summary["artifacts"]["json"]).parent)["valid"]


@pytest.mark.asyncio
async def test_cancelled_and_baseline_blocked_campaigns_are_not_complete(tmp_path: Path) -> None:
    runner = AssessmentRunner(config_at(tmp_path))
    runner.cancel()
    cancelled = await runner.run_async("simulation")
    assert cancelled["campaign_status"] == "cancelled"
    config = config_at(tmp_path)
    config.assessment.dids = [0x1234]
    blocked = await AssessmentRunner(config).run_async("simulation")
    assert blocked["campaign_status"] == "inconclusive"
    assert blocked["results"] == []


def test_campaign_coverage_roundtrip_preserves_every_dimension(tmp_path: Path) -> None:
    manager = CampaignManager(tmp_path)
    campaign = manager.create_campaign(CampaignConfig(name="coverage-roundtrip"))
    manager.start(campaign)
    for index, (request, response, nrc, status) in enumerate([
        ("222001", "62200100", None, "supported"),
        ("31011234", "71011234", None, "supported"),
        ("2701", "7F2733", 0x33, "rejected"),
        ("220001", None, None, "timeout"),
    ]):
        manager.record_result(campaign, FuzzResult(
            case_id=str(index), request_hex=request, response_hex=response,
            nrc=nrc, status=status, classification=status, timing_ms=1,
            session_context=3,
        ))
    manager.finish(campaign, CampaignStatus.INCONCLUSIVE)
    restored = manager.get_campaign(campaign.campaign_id)
    assert restored is not None
    assert restored.coverage.to_dict() == campaign.coverage.to_dict()
    assert restored.coverage.dids_tested == {0x2001, 0x0001}
    assert restored.coverage.routines_tested == {0x1234}
    assert restored.coverage.security_levels_tested == {1}
    assert restored.coverage.sessions_tested == {3}
    assert restored.coverage.services_tested[0x22] == set()
    assert restored.coverage.positive_responses[0x22] == 1
    assert restored.coverage.negative_responses[0x27] == {0x33: 1}


@pytest.mark.asyncio
async def test_task_cancellation_persists_partial_evidence_after_draining(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    entered, release = threading.Event(), threading.Event()
    receive = SimulatedEcuTransport.receive

    def blocked_receive(self: SimulatedEcuTransport, timeout_s: float) -> TransportFrame | None:
        entered.set()
        if not release.wait(1):
            raise RuntimeError("test did not release assessment I/O")
        return receive(self, timeout_s)

    monkeypatch.setattr(SimulatedEcuTransport, "receive", blocked_receive)
    task = asyncio.create_task(AssessmentRunner(config_at(tmp_path)).run_async("simulation"))
    assert await asyncio.to_thread(entered.wait, 1)
    task.cancel()
    await asyncio.sleep(0.01)
    assert not task.done()
    release.set()
    summary = await task
    assert summary["status"] == "aborted"
    assert summary["campaign_status"] == "cancelled"
    assert summary["results"] == []
    assert {"name": "cleanup", "status": "passed"} in summary["stages"]
    assert validate_assessment(Path(summary["artifacts"]["json"]).parent)["valid"]


def test_offline_validator_detects_campaign_tampering(tmp_path: Path) -> None:
    summary = AssessmentRunner(config_at(tmp_path)).run("simulation")
    campaign = Path(summary["campaign_artifact"])
    campaign.write_text("{}", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="campaign hash mismatch"):
        validate_assessment(Path(summary["artifacts"]["json"]).parent)


def test_persistence_failure_does_not_discard_assessment_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_finish(*args: object, **kwargs: object) -> None:
        raise OSError("test storage unavailable")

    monkeypatch.setattr(CampaignManager, "finish", fail_finish)
    summary = AssessmentRunner(config_at(tmp_path)).run("simulation")
    assert summary["status"] == "failed"
    assert summary["campaign_persistence_error"] == "test storage unavailable"
    assert len(summary["results"]) == 3
    assert Path(summary["artifacts"]["json"]).exists()
    assert Path(summary["artifacts"]["trace"]).exists()


@pytest.mark.asyncio
async def test_failed_connection_closes_partially_open_transport() -> None:
    class FailedConnect(RecordingPeer):
        def connect(self) -> None:
            super().connect()
            raise OSError("simulated connection failure")

    peer = FailedConnect()
    transport = adapter(peer)
    with pytest.raises(OSError, match="connection failure"):
        await transport.connect()
    assert peer.disconnected
    assert not transport.is_connected


@pytest.mark.asyncio
async def test_sync_entrypoint_rejects_running_loop_without_starting_run(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="run_async"):
        AssessmentRunner(config_at(tmp_path)).run("simulation")
    assert list(tmp_path.iterdir()) == []


def test_campaign_replacement_retries_only_transient_windows_locks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = CampaignManager(tmp_path)
    campaign = manager.create_campaign(CampaignConfig(name="windows-lock"))
    replace = Path.replace
    attempts: list[Path] = []
    delays: list[float] = []

    def locked_replace(self: Path, target: Path) -> Path:
        attempts.append(self)
        if len(attempts) < 3:
            error = PermissionError("test sharing violation")
            error.winerror = 32
            raise error
        return replace(self, target)

    monkeypatch.setattr(Path, "replace", locked_replace)
    monkeypatch.setattr("uds_security_platform.fuzzing.campaign.time.sleep", delays.append)
    manager.persist(campaign)
    assert len(attempts) == 3
    assert delays == [0.01, 0.02]
    restored = manager.get_campaign(campaign.campaign_id)
    assert restored is not None
    assert restored.status == CampaignStatus.PENDING


def test_permanent_campaign_replacement_failure_is_bounded_and_preserves_old_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = CampaignManager(tmp_path)
    campaign = manager.create_campaign(CampaignConfig(name="permanent-lock"))
    attempts: list[Path] = []
    delays: list[float] = []

    def locked_replace(self: Path, target: Path) -> Path:
        attempts.append(self)
        error = PermissionError("test permanent access denial")
        error.winerror = 5
        raise error

    monkeypatch.setattr(Path, "replace", locked_replace)
    monkeypatch.setattr("uds_security_platform.fuzzing.campaign.time.sleep", delays.append)
    with pytest.raises(PermissionError, match="permanent access denial"):
        manager.persist(campaign)
    assert len(attempts) == 5
    assert delays == [0.01, 0.02, 0.04, 0.08]
    restored = manager.get_campaign(campaign.campaign_id)
    assert restored is not None
    assert restored.config.name == "permanent-lock"
