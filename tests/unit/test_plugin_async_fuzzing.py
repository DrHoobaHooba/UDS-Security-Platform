"""Offline plugin migration tests using the real async transaction composition."""

from __future__ import annotations

import asyncio
import json
import threading
from pathlib import Path

import pytest

from uds_security_platform.client import ECUClient, IsoTpTransportAdapter
from uds_security_platform.fuzzing import (
    AsyncCampaignRunner,
    CampaignConfig,
    CampaignManager,
    CampaignStatus,
    FuzzCase,
    FuzzResult,
)
from uds_security_platform.integration.simulation import SimulatedEcuTransport
from uds_security_platform.plugins.base import PluginContext
from uds_security_platform.plugins.interfaces import AttackPlugin
from uds_security_platform.plugins.registry import PluginRegistry
from uds_security_platform.plugins.service_discovery import ServiceDiscoveryAttackPlugin
from uds_security_platform.plugins.uds_fuzzing import (
    UDSFuzzingAttackPlugin,
    UDSFuzzingConfig,
)
from uds_security_platform.transport.base import TransportFrame
from uds_security_platform.transport.exceptions import ReceiveError
from uds_security_platform.transport.models import IsoTpChannelConfig


class RecordingPeer(SimulatedEcuTransport):
    def __init__(self) -> None:
        super().__init__(IsoTpChannelConfig(0x700, 0x708))
        self.requests: list[bytes] = []
        self.pending = False

    def send(self, frame: TransportFrame) -> None:
        if frame.payload[0] >> 4 == 0:
            request = frame.payload[1:1 + frame.payload[0]]
            self.requests.append(request)
            if self.pending:
                self._enqueue(b"\x03\x7f" + request[:1] + b"\x78")
        super().send(frame)


def plugin_at(tmp_path: Path, **kwargs: object) -> UDSFuzzingAttackPlugin:
    config = UDSFuzzingConfig(output_dir=str(tmp_path))
    for key, value in kwargs.items():
        setattr(config, key, value)
    return UDSFuzzingAttackPlugin(config)


def load_campaign(tmp_path: Path) -> dict:
    paths = list((tmp_path / "campaigns").glob("*.json"))
    assert len(paths) == 1
    return json.loads(paths[0].read_text(encoding="utf-8"))


@pytest.mark.asyncio
@pytest.mark.parametrize("mode,options,count", [
    ("service", {"service_ids": [0x22, 0x3E], "include_out_of_range_services": False}, 2),
    ("subfunction", {"service_id": 0x3E, "subfunction_start": 0, "subfunction_end": 0}, 1),
    ("payload", {"service_id": 0x22, "payload_iterations": 4, "mutation_seed": 5}, 4),
    ("sequence", {"sequence_payloads": [[b"\x22\xf1\x90", b"\x3e\x80"]], "mutate_sequences": False}, 2),
])
async def test_all_plugin_modes_use_client_and_canonical_records(
    tmp_path: Path, mode: str, options: dict, count: int,
) -> None:
    peer = RecordingPeer()
    client = ECUClient(transport=IsoTpTransportAdapter(peer, peer.channel, p2_s=0.01))
    await client.connect()
    try:
        result = await plugin_at(tmp_path, fuzzer_type=mode, **options).execute_async(
            PluginContext({"ecu_client": client, "mode": "simulation"}),
        )
        assert result.success
        assert client.is_connected() and peer.connected
        saved = load_campaign(tmp_path)
        assert saved["status"] == "completed"
        assert len(saved["results"]) == len(peer.requests) == count
        assert [bytes.fromhex(item["request_hex"]) for item in saved["results"]] == peer.requests
        assert saved["config"]["extra"]["mode"] == "simulation"
        assert result.data["artifacts"]["campaign"].endswith(saved["campaign_id"] + ".json")
        assert all(not item["is_crash"] for item in result.data["report"]["campaign"]["results"])
        if mode == "sequence":
            assert saved["results"][-1]["status"] == "suppressed"
            assert saved["results"][-1]["metadata"]["step_index"] == 1
            assert saved["coverage"]["dids_tested"] == [0xF190]
            assert saved["coverage"]["services_tested"]["0x22"] == []
    finally:
        await client.disconnect()


@pytest.mark.asyncio
async def test_async_sender_stays_on_callers_loop_and_sequence_order(tmp_path: Path) -> None:
    loop = asyncio.get_running_loop()
    lock = asyncio.Lock()
    seen: list[bytes] = []

    async def send(payload: bytes) -> bytes:
        assert asyncio.get_running_loop() is loop
        async with lock:
            await asyncio.sleep(0)
            seen.append(payload)
            return bytes([payload[0] + 0x40]) + payload[1:] + b"\x00"

    plugin = plugin_at(tmp_path, fuzzer_type="sequence",
                       sequence_payloads=[[b"\x22\x00\x01", b"\x22\x00\x02"]], mutate_sequences=False)
    result = await plugin.execute_async(PluginContext({"request_sender": send}))
    assert result.success
    assert seen == [b"\x22\x00\x01", b"\x22\x00\x02"]
    assert result.data["report"]["mode"] == "external_unverified"
    assert result.warnings


@pytest.mark.asyncio
async def test_sync_sender_is_offloaded_by_async_entrypoint(tmp_path: Path) -> None:
    main_thread = threading.get_ident()

    def send(payload: bytes) -> bytes:
        assert threading.get_ident() != main_thread
        return b"\x7f" + payload[:1] + b"\x11"

    plugin = plugin_at(tmp_path, service_ids=[0x22], include_out_of_range_services=False)
    result = await plugin.execute_async(PluginContext({
        "request_sender": send,
        "mode": "simulation",
    }))
    assert not hasattr(plugin, "execute")
    assert result.success
    for artifact in result.data["artifacts"].values():
        assert Path(artifact).exists()
    assert result.data["report"]["summary"]["unsupported"] == 1


@pytest.mark.asyncio
async def test_pending_response_is_consumed_without_resend(tmp_path: Path) -> None:
    peer = RecordingPeer()
    peer.pending = True
    client = ECUClient(transport=IsoTpTransportAdapter(peer, peer.channel))
    await client.connect()
    try:
        result = await plugin_at(
            tmp_path, fuzzer_type="sequence",
            sequence_payloads=[[b"\x22\xf1\x90"]], mutate_sequences=False,
        ).execute_async(PluginContext({"ecu_client": client, "mode": "simulation"}))
        assert result.success
        assert peer.requests == [b"\x22\xf1\x90"]
        assert load_campaign(tmp_path)["results"][0]["classification"] == "positive"
    finally:
        await client.disconnect()


@pytest.mark.asyncio
@pytest.mark.parametrize("response,status", [
    (None, "no_response"), (b"", "no_response"), (b"\x7f\x22\x78", "pending"),
    (b"\x7f\x10\x11", "protocol_error"), (b"\x63\x00", "protocol_error"),
])
async def test_uncertain_observations_stop_inconclusively_not_as_crashes(
    tmp_path: Path, response: bytes | None, status: str,
) -> None:
    requests: list[bytes] = []

    async def send(payload: bytes) -> bytes | None:
        requests.append(payload)
        return response

    result = await plugin_at(tmp_path, service_ids=[0x22, 0x22],
                             include_out_of_range_services=False).execute_async(
        PluginContext({"request_sender": send}),
    )
    assert not result.success
    saved = load_campaign(tmp_path)
    assert saved["status"] == "inconclusive"
    assert saved["results"][0]["status"] == status
    assert saved["results"][0]["anomalies"] == []
    assert requests == [b"\x22"]
    assert result.data["report"]["summary"]["crashes"] == 0


@pytest.mark.asyncio
async def test_timeout_sends_once_and_persists_result(tmp_path: Path) -> None:
    requests: list[bytes] = []

    async def send(payload: bytes) -> bytes:
        requests.append(payload)
        await asyncio.sleep(1)
        return b"\x62"

    result = await plugin_at(tmp_path, service_ids=[0x22], timeout_per_case_ms=10,
                             include_out_of_range_services=False).execute_async(
        PluginContext({"request_sender": send}),
    )
    assert not result.success
    assert requests == [b"\x22"]
    assert load_campaign(tmp_path)["results"][0]["status"] == "timeout"


@pytest.mark.asyncio
async def test_cancelled_execution_retains_partial_reports_and_propagates(tmp_path: Path) -> None:
    entered = asyncio.Event()
    requests: list[bytes] = []

    async def send(payload: bytes) -> bytes:
        requests.append(payload)
        if len(requests) == 2:
            entered.set()
            await asyncio.Event().wait()
        return b"\x62"

    plugin = plugin_at(tmp_path, service_ids=[0x22, 0x22, 0x22],
                       include_out_of_range_services=False)
    task = asyncio.create_task(plugin.execute_async(PluginContext({"request_sender": send})))
    await asyncio.wait_for(entered.wait(), 1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    saved = load_campaign(tmp_path)
    assert saved["status"] == "cancelled"
    assert len(saved["results"]) == 1
    assert requests == [b"\x22", b"\x22"]
    report = json.loads((tmp_path / "uds_fuzzing_report.json").read_text(encoding="utf-8"))
    assert report["campaign"]["status"] == "cancelled"
    assert report["summary"]["total_cases"] == 1


def test_fuzzing_plugin_has_no_sync_entrypoint() -> None:
    assert not hasattr(UDSFuzzingAttackPlugin(), "execute")


@pytest.mark.asyncio
@pytest.mark.parametrize("values,message", [
    ({}, "authorize_active"),
    ({"authorize_active": True}, "allowed_service_ids"),
    ({"authorize_active": True, "allowed_service_ids": [0x22]}, "exceed allowed_service_ids"),
])
async def test_hardware_preflight_rejects_before_any_send(
    tmp_path: Path, values: dict, message: str,
) -> None:
    # A simulated connection exercises the preflight; no CAN driver is opened.
    peer = RecordingPeer()
    client = ECUClient(transport=IsoTpTransportAdapter(peer, peer.channel))
    await client.connect()
    try:
        with pytest.raises(ValueError, match=message):
            await plugin_at(tmp_path, service_ids=[0x22, 0x11],
                            include_out_of_range_services=False).execute_async(
                PluginContext({"ecu_client": client, "mode": "hardware", **values}),
            )
        assert peer.requests == []
    finally:
        await client.disconnect()


@pytest.mark.asyncio
async def test_runner_caps_cases_and_restores_corpus_coverage(tmp_path: Path) -> None:
    manager = CampaignManager(tmp_path)
    campaign = manager.create_campaign(CampaignConfig(name="bounded", max_cases=2))
    seen: list[bytes] = []

    async def exchange(payload: bytes, timeout_s: float) -> bytes:
        seen.append(payload)
        return b"\x62" + payload[1:] + b"\x00"

    await AsyncCampaignRunner(exchange).run(campaign, manager, [
        FuzzCase(b"\x22\x00\x01"), FuzzCase(b"\x22\x00\x02"), FuzzCase(b"\x22\x00\x03"),
    ])
    assert len(seen) == 2
    restored = manager.get_campaign(campaign.campaign_id)
    assert restored is not None
    assert restored.coverage.dids_tested == {1, 2}
    assert restored.corpus == seen


@pytest.mark.asyncio
async def test_runner_resume_requires_same_plan_and_explicit_restore(tmp_path: Path) -> None:
    manager = CampaignManager(tmp_path)
    campaign = manager.create_campaign(CampaignConfig(name="resumable", max_cases=3))
    cases = [
        FuzzCase(b"\x22\x00\x01", case_id="case-1"),
        FuzzCase(b"\x22\x00\x02", case_id="case-2"),
        FuzzCase(b"\x22\x00\x03", case_id="case-3"),
    ]
    runner = AsyncCampaignRunner(
        lambda payload, timeout: asyncio.sleep(0, result=b"\x62" + payload[1:] + b"\x00")
    )
    campaign.plan_sha256 = runner._plan_digest(cases)
    manager.start(campaign)
    manager.mark_case_in_flight(campaign, cases[0].case_id)
    manager.record_result(campaign, FuzzResult(
        case_id=cases[0].case_id, request_hex=cases[0].payload.hex().upper(),
        response_hex="62000100", timing_ms=1, classification="positive", nrc=None,
        status="supported",
    ))
    manager.persist(campaign)
    snapshot_path = tmp_path / f"{campaign.campaign_id}.json"
    assert json.loads(snapshot_path.read_text())["results"] == []
    event_path = tmp_path / f"{campaign.campaign_id}.events.jsonl"
    logged = [json.loads(line) for line in event_path.read_text().splitlines()]
    assert logged[0]["sequence"] == 1
    assert logged[0]["result"]["case_id"] == cases[0].case_id
    manager.pause(campaign)
    restored_campaign = CampaignManager(tmp_path).get_campaign(campaign.campaign_id)
    assert restored_campaign is not None
    restored_campaign.status = CampaignStatus.CANCELLED
    manager.persist(restored_campaign)

    calls = []

    async def restore() -> bool:
        calls.append("restore")
        return True

    sent = []

    async def exchange(payload: bytes, timeout_s: float) -> bytes:
        sent.append(payload)
        return b"\x62" + payload[1:] + b"\x00"

    await AsyncCampaignRunner(exchange).resume(
        restored_campaign, manager, cases, mode="simulation", restore=restore,
    )
    assert calls == ["restore"]
    assert sent == [cases[1].payload, cases[2].payload]
    assert restored_campaign.status == CampaignStatus.COMPLETED


def test_campaign_journal_recovers_result_appended_before_snapshot(tmp_path: Path) -> None:
    manager = CampaignManager(tmp_path)
    campaign = manager.create_campaign(CampaignConfig(name="journal-recovery"))
    manager.start(campaign)
    manager.mark_case_in_flight(campaign, "case-1")
    result = FuzzResult(
        case_id="case-1", request_hex="220001", response_hex="620001",
        timing_ms=1, classification="positive", nrc=None, status="supported",
    )
    manager.record_result(campaign, result)

    # Simulate a process exit after the durable append but before snapshot replacement.
    manager._storage.append_result_events(campaign)
    recovered = CampaignManager(tmp_path).get_campaign(campaign.campaign_id)

    assert recovered is not None
    assert recovered.results == [result]
    assert recovered.in_flight_case_id is None
    assert recovered.coverage.dids_tested == {1}


def test_campaign_journal_rejects_truncated_event(tmp_path: Path) -> None:
    manager = CampaignManager(tmp_path)
    campaign = manager.create_campaign(CampaignConfig(name="truncated-journal"))
    manager.record_result(campaign, FuzzResult(
        case_id="case-1", request_hex="220001", response_hex=None,
        timing_ms=1, classification="timeout", nrc=None, status="timeout",
    ))
    manager.persist(campaign)
    (tmp_path / f"{campaign.campaign_id}.events.jsonl").write_text(
        '{"sequence":1,"event":"case_result"',
        encoding="utf-8",
    )

    with pytest.raises(json.JSONDecodeError):
        CampaignManager(tmp_path).get_campaign(campaign.campaign_id)


def test_campaign_journal_rejects_missing_persisted_stream(tmp_path: Path) -> None:
    manager = CampaignManager(tmp_path)
    campaign = manager.create_campaign(CampaignConfig(name="missing-journal"))
    manager.record_result(campaign, FuzzResult(
        case_id="case-1", request_hex="220001", response_hex=None,
        timing_ms=1, classification="timeout", nrc=None, status="timeout",
    ))
    manager.persist(campaign)
    (tmp_path / f"{campaign.campaign_id}.events.jsonl").unlink()

    with pytest.raises(ValueError, match="journal is missing"):
        CampaignManager(tmp_path).get_campaign(campaign.campaign_id)


def test_campaign_journal_rejects_snapshot_result_mismatch(tmp_path: Path) -> None:
    manager = CampaignManager(tmp_path)
    campaign = manager.create_campaign(CampaignConfig(name="snapshot-mismatch"))
    manager.record_result(campaign, FuzzResult(
        case_id="case-1", request_hex="220001", response_hex="620001",
        timing_ms=1, classification="positive", nrc=None, status="supported",
    ))
    manager.persist(campaign)
    snapshot_path = tmp_path / f"{campaign.campaign_id}.json"
    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    journal_path = tmp_path / f"{campaign.campaign_id}.events.jsonl"
    event = json.loads(journal_path.read_text(encoding="utf-8"))
    event["result"]["case_id"] = "different-case"
    snapshot["results"] = [event["result"]]
    snapshot_path.write_text(json.dumps(snapshot), encoding="utf-8")

    with pytest.raises(ValueError, match="snapshot and event journal differ"):
        CampaignManager(tmp_path).get_campaign(campaign.campaign_id)


def test_campaign_journal_rejects_sequence_gap(tmp_path: Path) -> None:
    manager = CampaignManager(tmp_path)
    campaign = manager.create_campaign(CampaignConfig(name="sequence-gap"))
    manager.record_result(campaign, FuzzResult(
        case_id="case-1", request_hex="220001", response_hex=None,
        timing_ms=1, classification="timeout", nrc=None, status="timeout",
    ))
    manager.persist(campaign)
    journal_path = tmp_path / f"{campaign.campaign_id}.events.jsonl"
    event = json.loads(journal_path.read_text(encoding="utf-8"))
    event["sequence"] = 2
    journal_path.write_text(json.dumps(event) + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="sequence is invalid"):
        CampaignManager(tmp_path).get_campaign(campaign.campaign_id)


@pytest.mark.asyncio
async def test_runner_refuses_resume_with_unresolved_in_flight_request(tmp_path: Path) -> None:
    manager = CampaignManager(tmp_path)
    campaign = manager.create_campaign(CampaignConfig(name="ambiguous", max_cases=1))
    campaign.status = CampaignStatus.CANCELLED
    case = FuzzCase(b"\x22\xf1\x90", case_id="uncertain")
    runner = AsyncCampaignRunner(lambda payload, timeout: asyncio.sleep(0, result=b"\x62"))
    campaign.plan_sha256 = runner._plan_digest([case])
    campaign.in_flight_case_id = case.case_id
    manager.persist(campaign)
    restored = []

    async def restore() -> bool:
        restored.append(True)
        return True

    with pytest.raises(ValueError, match="unresolved in-flight"):
        await runner.resume(
            campaign, manager, [case], mode="simulation", restore=restore,
        )
    assert restored == []


@pytest.mark.asyncio
async def test_sender_failure_is_persisted_without_crash_claim(tmp_path: Path) -> None:
    async def broken(payload: bytes) -> bytes:
        raise RuntimeError("offline sender failure")

    result = await plugin_at(tmp_path, service_ids=[0x22],
                             include_out_of_range_services=False).execute_async(
        PluginContext({"request_sender": broken}),
    )
    assert not result.success
    saved = load_campaign(tmp_path)
    assert saved["status"] == "failed"
    assert "offline sender failure" in saved["error_message"]
    assert result.data["report"]["summary"]["crashes"] == 0


@pytest.mark.asyncio
async def test_transport_failure_is_distinct_from_sender_failure(tmp_path: Path) -> None:
    async def broken(payload: bytes) -> bytes:
        raise ReceiveError("offline bus receive failure")

    result = await plugin_at(tmp_path, service_ids=[0x22],
                             include_out_of_range_services=False).execute_async(
        PluginContext({"request_sender": broken}),
    )
    saved = load_campaign(tmp_path)
    assert not result.success
    assert saved["status"] == "inconclusive"
    assert saved["results"][0]["status"] == "transport_error"
    assert "ReceiveError" in saved["results"][0]["metadata"]["error"]


@pytest.mark.asyncio
async def test_sync_sender_cancellation_drains_before_finalizing(tmp_path: Path) -> None:
    entered, release = threading.Event(), threading.Event()

    def blocked(payload: bytes) -> bytes:
        entered.set()
        if not release.wait(1):
            raise RuntimeError("test failed to release blocked sender")
        return b"\x62"

    plugin = plugin_at(tmp_path, service_ids=[0x22], include_out_of_range_services=False)
    task = asyncio.create_task(plugin.execute_async(PluginContext({"request_sender": blocked})))
    assert await asyncio.to_thread(entered.wait, 1)
    task.cancel()
    try:
        await asyncio.sleep(0.01)
        assert not task.done()
        assert load_campaign(tmp_path)["status"] == "running"
    finally:
        release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert load_campaign(tmp_path)["status"] == "cancelled"


@pytest.mark.asyncio
async def test_invalid_sender_return_is_an_explicit_failure(tmp_path: Path) -> None:
    result = await plugin_at(tmp_path, service_ids=[0x22],
                             include_out_of_range_services=False).execute_async(
        PluginContext({"request_sender": lambda payload: 42}),
    )
    assert not result.success
    saved = load_campaign(tmp_path)
    assert saved["status"] == "failed"
    assert "return bytes or None" in saved["error_message"]


@pytest.mark.asyncio
async def test_budget_exhaustion_is_persisted_inconclusive(tmp_path: Path) -> None:
    async def send(payload: bytes) -> bytes:
        await asyncio.sleep(1)
        return b"\x62"

    result = await plugin_at(tmp_path, service_ids=[0x22, 0x22], max_duration_s=0.01,
                             include_out_of_range_services=False).execute_async(
        PluginContext({"request_sender": send}),
    )
    assert not result.success
    saved = load_campaign(tmp_path)
    assert saved["status"] == "inconclusive"
    assert len(saved["results"]) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("changes", [
    {"max_cases": 0}, {"max_cases": True}, {"timeout_per_case_ms": float("nan")},
    {"max_duration_s": 0}, {"payload_iterations": 10001, "fuzzer_type": "payload"},
    {"subfunction_start": 3, "subfunction_end": 1}, {"service_ids": [256]},
])
async def test_invalid_configuration_never_sends(tmp_path: Path, changes: dict) -> None:
    seen: list[bytes] = []
    with pytest.raises(ValueError):
        await plugin_at(tmp_path, **changes).execute_async(
            PluginContext({"request_sender": lambda payload: seen.append(payload)}),
        )
    assert seen == []
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_registry_routes_client_backed_execution_without_a_loop_bridge(tmp_path: Path) -> None:
    peer = RecordingPeer()
    client = ECUClient(transport=IsoTpTransportAdapter(peer, peer.channel))
    await client.connect()
    registry = PluginRegistry()
    plugin = plugin_at(tmp_path, fuzzer_type="sequence",
                       sequence_payloads=[[b"\x22\xf1\x90"]], mutate_sequences=False)
    registry.register(plugin)
    try:
        result = await registry.execute_attack_async(
            plugin.metadata.plugin_id, PluginContext({"ecu_client": client, "mode": "simulation"}),
        )
        assert result.success and result.output.success
        assert peer.requests == [b"\x22\xf1\x90"]
        assert client.is_connected()
    finally:
        await client.disconnect()


@pytest.mark.asyncio
async def test_async_registry_rejects_unsupported_and_missing_plugins() -> None:
    registry = PluginRegistry()
    missing = await registry.execute_attack_async("missing", PluginContext())
    assert not missing.success

    class SyncOnly(ServiceDiscoveryAttackPlugin):
        execute_async = AttackPlugin.execute_async

    with pytest.raises(TypeError, match="execute_async"):
        SyncOnly()


@pytest.mark.asyncio
async def test_registry_cancellation_propagates_after_plugin_persistence(tmp_path: Path) -> None:
    entered = asyncio.Event()

    async def blocked(payload: bytes) -> bytes:
        entered.set()
        await asyncio.Event().wait()
        return b"\x62"

    registry = PluginRegistry()
    plugin = plugin_at(tmp_path, service_ids=[0x22], include_out_of_range_services=False)
    registry.register(plugin)
    task = asyncio.create_task(registry.execute_attack_async(
        plugin.metadata.plugin_id, PluginContext({"request_sender": blocked}),
    ))
    await asyncio.wait_for(entered.wait(), 1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert load_campaign(tmp_path)["status"] == "cancelled"


@pytest.mark.asyncio
async def test_locally_invalid_sid_is_recorded_without_forcing_a_send(tmp_path: Path) -> None:
    peer = RecordingPeer()
    client = ECUClient(transport=IsoTpTransportAdapter(peer, peer.channel))
    await client.connect()
    try:
        result = await plugin_at(tmp_path, service_ids=[0xFF, 0x22],
                                 include_out_of_range_services=False).execute_async(
            PluginContext({"ecu_client": client, "mode": "simulation"}),
        )
        assert not result.success
        assert peer.requests == [b"\x22"]
        saved = load_campaign(tmp_path)
        assert saved["status"] == "inconclusive"
        assert [item["status"] for item in saved["results"]] == ["input_error", "conditional"]
        assert "0xFF" not in saved["coverage"]["services_tested"]
    finally:
        await client.disconnect()


@pytest.mark.asyncio
async def test_lockout_nrc_never_triggers_recovery_or_resend(tmp_path: Path) -> None:
    requests: list[bytes] = []

    async def lockout(payload: bytes) -> bytes:
        requests.append(payload)
        return b"\x7f\x27\x36"

    result = await plugin_at(
        tmp_path, fuzzer_type="sequence",
        sequence_payloads=[[b"\x27\x01"]], mutate_sequences=False,
    ).execute_async(PluginContext({"request_sender": lockout}))
    assert not result.success  # Lockout/delay responses block further sends.
    assert requests == [b"\x27\x01"]
    saved = load_campaign(tmp_path)
    assert saved["results"][0]["nrc"] == 0x36
    assert saved["results"][0]["status"] == "rejected"
    assert saved["status"] == "inconclusive"


@pytest.mark.asyncio
async def test_empty_plan_is_inconclusive_not_a_success(tmp_path: Path) -> None:
    result = await plugin_at(
        tmp_path, fuzzer_type="sequence", sequence_payloads=[], mutate_sequences=False,
    ).execute_async(PluginContext({"request_sender": lambda payload: b"\x62"}))
    assert not result.success
    assert load_campaign(tmp_path)["status"] == "inconclusive"
    assert result.data["report"]["summary"]["total_cases"] == 0


@pytest.mark.asyncio
async def test_oversized_saved_corpus_is_rejected_before_send(tmp_path: Path) -> None:
    (tmp_path / "uds_fuzzing_corpus.json").write_text(
        json.dumps({"seeds": [(b"\x22" * 4096).hex()]}), encoding="utf-8",
    )
    requests: list[bytes] = []
    with pytest.raises(ValueError, match="stored corpus"):
        await plugin_at(tmp_path).execute_async(PluginContext({
            "request_sender": lambda payload: requests.append(payload),
        }))
    assert requests == []
