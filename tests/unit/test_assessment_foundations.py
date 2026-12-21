"""Offline behavioral checks for the assessment vertical slice."""

from __future__ import annotations

import json
from collections import deque
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from uds_security_platform.client.ecu_client import ECUClient, ECUClientError
from uds_security_platform.config.loader import ConfigLoader
from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import ConfigurationError, ProtocolError
from uds_security_platform.integration.assessment import (
    AssessmentRunner,
    validate_assessment,
)
from uds_security_platform.integration.simulation import simulation_did_values
from uds_security_platform.protocol.uds.transaction import UdsTransaction
from uds_security_platform.transport.base import TransportFrame, TransportInterface
from uds_security_platform.transport.can.adapter import PythonCanTransport
from uds_security_platform.transport.exceptions import (
    FrameFormatError,
    IsoTpFlowControlError,
    IsoTpTimeoutError,
    ReceiveError,
    TransmitError,
    TransportConfigurationError,
)
from uds_security_platform.transport.isotp.transport import IsoTpTransport
from uds_security_platform.transport.models import (
    CanConnectionConfig,
    IsoTpChannelConfig,
)


class Peer(TransportInterface):
    def __init__(self, frames: list[TransportFrame] | None = None) -> None:
        self.frames = deque(frames or [])
        self.sent: list[TransportFrame] = []
        self.disconnected = False

    def connect(self) -> None:
        pass

    def disconnect(self) -> None:
        self.disconnected = True

    def send(self, frame: TransportFrame) -> None:
        self.sent.append(frame)

    def receive(self, timeout_s: float) -> TransportFrame | None:
        return self.frames.popleft() if self.frames else None


def frame(payload: bytes, extended: bool = False) -> TransportFrame:
    return TransportFrame(0x708, payload, extended)


def single(payload: bytes) -> TransportFrame:
    return frame(bytes([len(payload)]) + payload)


def test_wait_then_cts_sends_exact_payload() -> None:
    peer = Peer([frame(b"\x31\x00\x00"), frame(b"\x30\x00\x00")])
    IsoTpTransport(peer).send_payload(
        IsoTpChannelConfig(0x700, 0x708), bytes(range(20))
    )
    assert len(peer.sent) == 3
    assert peer.sent[1].payload == bytes([0x21, 6, 7, 8, 9, 10, 11, 12])


def test_wait_limit_is_bounded() -> None:
    peer = Peer([frame(b"\x31\x00\x00")] * 4)
    with pytest.raises(IsoTpFlowControlError, match="WAIT limit"):
        IsoTpTransport(peer).send_payload(
            IsoTpChannelConfig(0x700, 0x708), bytes(range(20))
        )
    assert len(peer.sent) == 1


def test_subsequent_fc_changes_block_size() -> None:
    peer = Peer([frame(b"\x30\x01\x00"), frame(b"\x30\x00\x00")])
    IsoTpTransport(peer).send_payload(
        IsoTpChannelConfig(0x700, 0x708), bytes(range(40))
    )
    assert len(peer.sent) == 6
    assert not peer.frames


def test_subsequent_fc_changes_stmin(monkeypatch: pytest.MonkeyPatch) -> None:
    sleep = Mock()
    monkeypatch.setattr(
        "uds_security_platform.transport.isotp.transport.time.sleep", sleep
    )
    peer = Peer([frame(b"\x30\x01\x00"), frame(b"\x30\x00\x05")])
    IsoTpTransport(peer).send_payload(
        IsoTpChannelConfig(0x700, 0x708), bytes(range(30))
    )
    assert sleep.call_args_list
    assert all(call.args == (0.005,) for call in sleep.call_args_list)


def test_receive_emits_fc_for_each_block() -> None:
    peer = Peer(
        [
            frame(b"\x10\x14\x00\x01\x02\x03\x04\x05"),
            frame(b"\x21\x06\x07\x08\x09\x0a\x0b\x0c"),
            frame(b"\x22\x0d\x0e\x0f\x10\x11\x12\x13"),
        ]
    )
    result = IsoTpTransport(peer).receive_payload(
        IsoTpChannelConfig(0x700, 0x708, block_size=1), 1
    )
    assert result == bytes(range(20))
    assert [item.payload[:3] for item in peer.sent] == [b"\x30\x01\x00"] * 2


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"\x07\x01",
        b"\x00",
        b"\x10",
        b"\x10\x02\x00\x00\x00\x00\x00\x00",
        b"\x10\x14\x01",
        b"\x08" + b"\x00" * 8,
    ],
)
def test_truncated_or_invalid_frame_is_not_accepted(payload: bytes) -> None:
    with pytest.raises(FrameFormatError):
        IsoTpTransport(Peer([frame(payload)])).receive_payload(
            IsoTpChannelConfig(0x700, 0x708), 1
        )


def test_receive_payload_limit_checked_before_fc() -> None:
    peer = Peer([frame(b"\x10\x14\x00\x01\x02\x03\x04\x05")])
    with pytest.raises(FrameFormatError, match="maximum"):
        IsoTpTransport(peer).receive_payload(
            IsoTpChannelConfig(0x700, 0x708, max_payload_size=10), 1
        )
    assert not peer.sent


def test_same_numeric_id_different_format_is_preserved() -> None:
    peer = Peer([frame(b"\x01\xaa", True), frame(b"\x01\xbb")])
    transport = IsoTpTransport(peer)
    channel = IsoTpChannelConfig(0x700, 0x708)
    assert transport.receive_payload(channel, 1) == b"\xbb"
    assert (
        transport.receive_payload(replace(channel, is_extended_id=True), 0) == b"\xaa"
    )


def test_unrelated_buffer_is_bounded() -> None:
    peer = Peer([TransportFrame(0x100, b"\x01\xaa")] * 3)
    with pytest.raises(FrameFormatError, match="capacity"):
        IsoTpTransport(peer, max_pending_frames=2).receive_payload(
            IsoTpChannelConfig(0x700, 0x708), 1
        )


def test_reserved_stmin_is_explicit_error() -> None:
    peer = Peer([frame(b"\x30\x00\x80")])
    with pytest.raises(IsoTpFlowControlError, match="STmin"):
        IsoTpTransport(peer).send_payload(
            IsoTpChannelConfig(0x700, 0x708), bytes(range(20))
        )


def test_error_and_remote_frames_do_not_enter_protocol() -> None:
    peer = Peer(
        [
            replace(frame(b""), is_error_frame=True),
            replace(frame(b""), is_remote_frame=True),
            single(b"\x62\xf1\x90"),
        ]
    )
    assert (
        IsoTpTransport(peer).receive_payload(IsoTpChannelConfig(0x700, 0x708), 1)
        == b"\x62\xf1\x90"
    )


@pytest.mark.parametrize("response", [b"\x62\xf1\x90\xaa", b"\x7f\x22\x31"])
def test_pending_response_never_retransmits(response: bytes) -> None:
    peer = Peer([single(b"\x7f\x22\x78"), single(response)])
    transaction = UdsTransaction(IsoTpTransport(peer), IsoTpChannelConfig(0x700, 0x708))
    assert transaction.exchange(b"\x22\xf1\x90", 1) == response
    assert len(peer.sent) == 1


@pytest.mark.parametrize(
    "response",
    [b"\x63\xf1\x90", b"\x62\xf1\x91", b"\x62\xf1\x90", b"\x7f\x10\x13", b"\x7f\x22"],
)
def test_response_correlation_rejects_mismatches(response: bytes) -> None:
    transaction = UdsTransaction(
        IsoTpTransport(Peer([single(response)])), IsoTpChannelConfig(0x700, 0x708)
    )
    with pytest.raises(ProtocolError):
        transaction.exchange(b"\x22\xf1\x90", 1)


def test_scaling_data_response_must_echo_requested_did() -> None:
    transaction = UdsTransaction(
        IsoTpTransport(Peer([single(b"\x64\xf1\x91\x00")])),
        IsoTpChannelConfig(0x700, 0x708),
    )
    with pytest.raises(ProtocolError, match="does not match requested DID"):
        transaction.exchange(b"\x24\xf1\x90", 1)


def test_suppressed_silence_is_not_timeout() -> None:
    peer = Peer()
    transaction = UdsTransaction(IsoTpTransport(peer), IsoTpChannelConfig(0x700, 0x708))
    assert transaction.exchange(b"\x3e\x80", 1) is None
    assert len(peer.sent) == 1


def test_pending_silence_is_timeout_even_if_suppressed() -> None:
    peer = Peer([single(b"\x7f\x3e\x78")])
    transaction = UdsTransaction(IsoTpTransport(peer), IsoTpChannelConfig(0x700, 0x708))
    with pytest.raises(IsoTpTimeoutError):
        transaction.exchange(b"\x3e\x80", 1)
    assert len(peer.sent) == 1


def test_suppressed_silence_requires_full_p2_observation() -> None:
    transaction = UdsTransaction(
        IsoTpTransport(Peer()), IsoTpChannelConfig(0x700, 0x708)
    )
    with pytest.raises(IsoTpTimeoutError):
        transaction.exchange(b"\x3e\x80", 0.001)


def test_pending_limit_is_bounded() -> None:
    peer = Peer([single(b"\x7f\x22\x78")] * 33)
    transaction = UdsTransaction(IsoTpTransport(peer), IsoTpChannelConfig(0x700, 0x708))
    with pytest.raises(IsoTpTimeoutError, match="pending-response limit"):
        transaction.exchange(b"\x22\xf1\x90", 1)
    assert len(peer.sent) == 1


def config_at(tmp_path: Path) -> AppConfig:
    config = AppConfig()
    config.reporting.output_dir = str(tmp_path)
    config.assessment.max_cases = 6
    return config


def test_simulation_assessment_persists_labeled_wire_evidence(tmp_path: Path) -> None:
    factory = Mock(side_effect=AssertionError("hardware must not be opened"))
    summary = AssessmentRunner(config_at(tmp_path), factory).run("simulation")
    assert summary["status"] == "completed"
    assert summary["target_health"] == "responsive"
    assert factory.call_count == 0
    artifacts = summary["artifacts"]
    stored = json.loads(Path(artifacts["json"]).read_text(encoding="utf-8"))
    assert stored["simulation"] is True
    assert len(stored["results"]) == 6
    events = [
        json.loads(line) for line in Path(artifacts["trace"]).read_text().splitlines()
    ]
    assert all(
        event["mode"] == "simulation" and event["simulation"] for event in events
    )
    assert any(
        event["event"] == "rx" and event["frame"]["payload"].startswith("10")
        for event in events
    )
    assert len([event for event in events if event["event"] == "case_result"]) == 6
    assert "SIMULATION" in Path(artifacts["html"]).read_text()
    checked = validate_assessment(Path(artifacts["json"]).parent)
    assert checked["valid"] is True
    assert checked["cases"] == 6


def test_extended_iso_tp_addressing_runs_end_to_end_in_simulation(tmp_path: Path) -> None:
    config = config_at(tmp_path)
    config.assessment.tx_address = 0xF1
    config.assessment.rx_address = 0xF9
    config.assessment.valid_only = True
    config.assessment.max_cases = 1
    summary = AssessmentRunner(config, receive_dispatch=True).run("simulation")
    assert summary["status"] == "completed"
    events = [
        json.loads(line)
        for line in Path(summary["artifacts"]["trace"]).read_text().splitlines()
    ]
    tx_payloads = [
        bytes.fromhex(event["frame"]["payload"])
        for event in events if event["event"] == "tx"
    ]
    assert any(payload.startswith(b"\xF1\x03\x22\xF1\x90") for payload in tx_payloads)
    assert any(
        event["event"] == "rx"
        and bytes.fromhex(event["frame"]["payload"]).startswith(b"\xF9")
        for event in events
    )


def test_mixed_iso_tp_addressing_runs_end_to_end_in_simulation(tmp_path: Path) -> None:
    config = config_at(tmp_path)
    config.assessment.tx_id = 0x18DA00F1
    config.assessment.rx_id = 0x18DAF100
    config.assessment.is_extended_id = True
    config.assessment.tx_address = 0xF1
    config.assessment.rx_address = 0xF9
    config.assessment.addressing_mode = "mixed"
    config.assessment.valid_only = True
    config.assessment.max_cases = 1
    summary = AssessmentRunner(config, receive_dispatch=True).run("simulation")
    assert summary["status"] == "completed"
    events = [
        json.loads(line)
        for line in Path(summary["artifacts"]["trace"]).read_text().splitlines()
    ]
    assert any(
        event["event"] == "tx"
        and event["frame"]["is_extended_id"] is True
        and bytes.fromhex(event["frame"]["payload"]).startswith(
            b"\xF1\x03\x22\xF1\x90"
        )
        for event in events
    )
    assert any(
        event["event"] == "rx"
        and event["frame"]["is_extended_id"] is True
        and bytes.fromhex(event["frame"]["payload"]).startswith(b"\xF9")
        for event in events
    )


def test_hardware_authorization_and_target_required_before_open(tmp_path: Path) -> None:
    factory = Mock()
    runner = AssessmentRunner(config_at(tmp_path), factory)
    with pytest.raises(ConfigurationError, match="authorize"):
        runner.run("hardware")
    with pytest.raises(ConfigurationError, match="explicit"):
        runner.run("hardware", active_authorized=True)
    factory.assert_not_called()
    assert not list(tmp_path.iterdir())


def test_access_profile_restricts_assessment_service_and_dids(tmp_path: Path) -> None:
    config = config_at(tmp_path)
    config.access_profile.allowed_service_ids = [0x10]
    with pytest.raises(ConfigurationError, match="does not allow"):
        AssessmentRunner(config)._channel("simulation", False, False)

    config.access_profile.allowed_service_ids = [0x22]
    config.access_profile.allowed_dids = [0xF191]
    with pytest.raises(ConfigurationError, match="outside access profile"):
        AssessmentRunner(config)._channel("simulation", False, False)


def test_read_dtc_requires_profile_allowlist_before_connection(tmp_path: Path) -> None:
    config = config_at(tmp_path)
    config.assessment.read_dtc_information = True
    factory = Mock()
    with pytest.raises(ConfigurationError, match="does not allow ReadDTCInformation"):
        AssessmentRunner(config, factory)._channel("simulation", False, False)
    factory.assert_not_called()


def test_read_scaling_requires_profile_allowlist_before_connection(
    tmp_path: Path,
) -> None:
    config = config_at(tmp_path)
    config.assessment.read_scaling_data_by_identifier = True
    factory = Mock()
    with pytest.raises(
        ConfigurationError,
        match="does not allow ReadScalingDataByIdentifier",
    ):
        AssessmentRunner(config, factory)._channel("simulation", False, False)
    factory.assert_not_called()


def test_read_scaling_respects_profile_did_allowlist(tmp_path: Path) -> None:
    config = config_at(tmp_path)
    config.assessment.read_scaling_data_by_identifier = True
    config.access_profile.allowed_service_ids = [0x22, 0x24]
    config.access_profile.allowed_dids = [0xF191]
    with pytest.raises(ConfigurationError, match="outside access profile"):
        AssessmentRunner(config)._channel("simulation", False, False)


def test_read_only_assessment_can_include_bounded_scaling_data_reads(
    tmp_path: Path,
) -> None:
    config = config_at(tmp_path)
    config.assessment.read_scaling_data_by_identifier = True
    config.assessment.valid_only = True
    config.assessment.max_cases = 2
    config.access_profile.allowed_service_ids = [0x22, 0x24]
    summary = AssessmentRunner(config).run("simulation")
    assert summary["status"] == "completed"
    results = summary["results"]
    assert [item["request_hex"] for item in results] == ["22F190", "24F190"]
    assert results[1]["response_hex"] == "64F19000"
    assert "0x24" in summary["coverage"]["services_tested"]


@pytest.mark.parametrize("extended", [False, True])
def test_memory_read_preview_and_simulation_support_addressing_modes(
    tmp_path: Path, extended: bool,
) -> None:
    config = config_at(tmp_path)
    config.assessment.max_cases = 1
    config.assessment.read_memory_by_address = True
    config.assessment.memory_reads = [{"address": 0x10000000, "size": 3}]
    config.access_profile.allowed_service_ids = [0x22, 0x23]
    config.access_profile.allowed_memory_ranges = [{"start": 0x10000000, "end": 0x10000002}]
    config.access_profile.max_memory_read_bytes = 3
    config.simulation.memory_regions = [{"address": 0x10000000, "data": "AABBCC"}]
    if extended:
        config.assessment.tx_address = 0xAA
        config.assessment.rx_address = 0xBB
        config.assessment.addressing_mode = "extended"
    runner = AssessmentRunner(config)
    assert runner.preview("simulation")["cases"][0]["request_hex"] == "23141000000003"
    summary = runner.run("simulation")
    assert summary["status"] == "completed"
    assert summary["results"][0]["response_hex"] == "63AABBCC"
    assert "0x23" in summary["coverage"]["services_tested"]


@pytest.mark.parametrize(
    ("reads", "ranges", "limit"),
    [
        ([{"address": 0x1000, "size": 2}], [], 2),
        ([{"address": 0x1000, "size": 2}], [{"start": 0x1000, "end": 0x1000}], 2),
        ([{"address": 0x1000, "size": 2}], [{"start": 0x1000, "end": 0x1001}], 1),
        ([{"address": 0xFFFFFFFF, "size": 2}], [{"start": 0, "end": 0xFFFFFFFF}], 2),
        ([{"address": 0x1000, "size": 0}], [{"start": 0, "end": 0xFFFF}], 2),
        ([{"address": True, "size": 1}], [{"start": 0, "end": 0xFFFF}], 2),
        (
            [{"address": 0x1000, "size": 1}, {"address": 0x2000, "size": 1}],
            [{"start": 0x1000, "end": 0x1000}], 1,
        ),
    ],
)
def test_memory_read_preflight_rejects_unapproved_spans(
    tmp_path: Path, reads: list[dict], ranges: list[dict], limit: int,
) -> None:
    config = config_at(tmp_path)
    config.assessment.read_memory_by_address = True
    config.assessment.memory_reads = reads
    config.assessment.max_cases = 1
    config.access_profile.allowed_service_ids = [0x22, 0x23]
    config.access_profile.allowed_memory_ranges = ranges
    config.access_profile.max_memory_read_bytes = limit
    factory = Mock()
    with pytest.raises(ConfigurationError):
        AssessmentRunner(config, factory).preview("hardware", active_authorized=True)
    factory.assert_not_called()
    assert not list(tmp_path.iterdir())


def test_memory_read_requires_service_permission(tmp_path: Path) -> None:
    config = config_at(tmp_path)
    config.assessment.read_memory_by_address = True
    config.assessment.memory_reads = [{"address": 0x1000, "size": 1}]
    with pytest.raises(ConfigurationError, match="does not allow ReadMemoryByAddress"):
        AssessmentRunner(config).preview("simulation")


def test_memory_read_rejects_short_positive_response() -> None:
    peer = Peer([single(bytes.fromhex("63AA"))])
    transaction = UdsTransaction(IsoTpTransport(peer), IsoTpChannelConfig(0x700, 0x708))
    with pytest.raises(ProtocolError, match="response length"):
        transaction.exchange(bytes.fromhex("2312100002"), 1)


def test_memory_read_loads_yaml_and_rejects_unmapped_synthetic_memory(tmp_path: Path) -> None:
    config_path = tmp_path / "memory.yaml"
    config_path.write_text(
        "assessment:\n  read_memory_by_address: true\n  max_cases: 1\n"
        "  memory_reads: [{address: 0x1000, size: 2}]\n"
        "access_profile:\n  allowed_service_ids: [0x22, 0x23]\n"
        "  max_memory_read_bytes: 2\n"
        "  allowed_memory_ranges: [{start: 0x1000, end: 0x1001}]\n",
        encoding="utf-8",
    )
    config = ConfigLoader().load_app_config(config_path)
    config.reporting.output_dir = str(tmp_path / "reports")
    summary = AssessmentRunner(config).run("simulation")
    assert summary["results"][0]["response_hex"] == "7F2331"


def test_memory_reads_respect_case_budget(tmp_path: Path) -> None:
    config = config_at(tmp_path)
    config.assessment.max_cases = 1
    config.assessment.read_memory_by_address = True
    config.assessment.memory_reads = [
        {"address": 0x1000, "size": 1}, {"address": 0x1001, "size": 1},
    ]
    config.access_profile.allowed_service_ids = [0x22, 0x23]
    config.access_profile.allowed_memory_ranges = [{"start": 0x1000, "end": 0x1001}]
    config.access_profile.max_memory_read_bytes = 1
    preview = AssessmentRunner(config).preview("simulation")
    assert preview["cases"][0]["request_hex"] == "2312100001"
    assert preview["omitted_optional_requests"] == ["2312100101"]


def test_preview_matches_executed_cases_without_opening_transport(tmp_path: Path) -> None:
    config = config_at(tmp_path)
    config.assessment.valid_only = True
    config.assessment.max_cases = 5
    config.assessment.read_dtc_information = True
    config.assessment.read_scaling_data_by_identifier = True
    config.access_profile.allowed_service_ids = [0x22, 0x19, 0x24]
    factory = Mock(side_effect=AssertionError("preview must not open hardware"))
    runner = AssessmentRunner(config, factory)
    preview = runner.preview("simulation")
    assert not list(tmp_path.iterdir())
    factory.assert_not_called()
    result = runner.run("simulation")
    assert [case["request_hex"] for case in preview["cases"]] == [
        item["request_hex"] for item in result["results"]
    ]
    assert preview["baseline_request_hex"] == "22F190"
    assert preview["post_health_request_hex"] == "22F190"
    assert preview["omitted_optional_requests"] == []


def test_preview_enforces_hardware_authorization_before_open(tmp_path: Path) -> None:
    config = config_at(tmp_path)
    config.assessment.tx_id, config.assessment.rx_id = 0x700, 0x708
    factory = Mock()
    with pytest.raises(ConfigurationError, match="authorize"):
        AssessmentRunner(config, factory).preview("hardware")
    factory.assert_not_called()
    assert not list(tmp_path.iterdir())


def test_preview_shows_budget_omissions_and_valid_only_policy(tmp_path: Path) -> None:
    config = config_at(tmp_path)
    config.assessment.max_cases = 2
    config.assessment.read_dtc_information = True
    config.assessment.read_scaling_data_by_identifier = True
    config.access_profile.allowed_service_ids = [0x22, 0x19, 0x24]
    preview = AssessmentRunner(config).preview("simulation")
    assert [item["request_hex"] for item in preview["cases"]] == ["1901FF", "1902FF"]
    assert preview["omitted_optional_requests"] == ["1907FFFF", "190A", "24F190"]

    config.assessment.read_dtc_information = False
    config.assessment.read_scaling_data_by_identifier = False
    config.access_profile.allow_malformed_reads = False
    preview = AssessmentRunner(config).preview("simulation")
    assert [item["request_hex"] for item in preview["cases"]] == ["22F190", "22F190"]


def test_read_only_assessment_can_include_bounded_dtc_information_reads(
    tmp_path: Path,
) -> None:
    config = config_at(tmp_path)
    config.assessment.read_dtc_information = True
    config.assessment.valid_only = True
    config.assessment.max_cases = 5
    config.access_profile.allowed_service_ids = [0x22, 0x19]
    summary = AssessmentRunner(config).run("simulation")
    assert summary["status"] == "completed"
    results = summary["results"]
    assert [item["request_hex"] for item in results] == [
        "22F190", "1901FF", "1902FF", "1907FFFF", "190A",
    ]
    assert [item["response_hex"] for item in results[1:]] == [
        "5901FF010000", "5902FF", "5907FF010000", "590AFF",
    ]
    assert "0x19" in summary["coverage"]["services_tested"]


def test_assessment_uses_synthetic_dtc_profile(tmp_path: Path) -> None:
    config_path = tmp_path / "synthetic.yaml"
    config_path.write_text(
        'simulation:\n  dtcs:\n'
        '    - {code: "010203", status: 1, severity: 32}\n'
        '    - {code: "112233", status: 8, severity: 64}\n'
        'assessment:\n  valid_only: true\n  max_cases: 4\n'
        '  read_dtc_information: true\n'
        'access_profile:\n  allowed_service_ids: [34, 25]\n',
        encoding="utf-8",
    )
    config = ConfigLoader().load_app_config(config_path)
    config.reporting.output_dir = str(tmp_path / "reports")
    summary = AssessmentRunner(config).run("simulation")
    assert summary["simulation"] is True
    assert [item["response_hex"] for item in summary["results"]] == [
        "5901FF010002",
        "5902FF0102030111223308",
        "5907FF010002",
        "590AFF0102030111223308",
    ]
    assert validate_assessment(Path(summary["artifacts"]["json"]).parent)


@pytest.mark.parametrize(
    "records",
    [
        None,
        [{"code": "010203", "status": 1}],
        [{"code": "01020", "status": 1, "severity": 32}],
        [{"code": "010203", "status": True, "severity": 32}],
        [{"code": "010203", "status": 1, "severity": 256}],
        [
            {"code": "ABCDEF", "status": 1, "severity": 32},
            {"code": "abcdef", "status": 2, "severity": 64},
        ],
        [{"code": "010203", "status": 1, "severity": 32}] * 257,
    ],
)
def test_invalid_synthetic_dtc_profile_is_rejected(
    tmp_path: Path, records: object,
) -> None:
    config_path = tmp_path / "dtcs.yaml"
    config_path.write_text(
        "simulation:\n  dtcs: " + json.dumps(records) + "\n", encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="simulation"):
        ConfigLoader().load_app_config(config_path)


def test_case_plan_reports_optional_requests_omitted_by_budget(tmp_path: Path) -> None:
    config = config_at(tmp_path)
    config.assessment.read_dtc_information = True
    config.assessment.read_scaling_data_by_identifier = True
    config.assessment.max_cases = 2
    config.access_profile.allowed_service_ids = [0x22, 0x19, 0x24]
    summary = AssessmentRunner(config).run("simulation")
    assert [item["request_hex"] for item in summary["results"]] == ["1901FF", "1902FF"]
    assert summary["case_plan"] == {
        "case_budget": 2,
        "scheduled_optional_requests": ["1901FF", "1902FF"],
        "omitted_optional_requests": ["1907FFFF", "190A", "24F190"],
        "recorded_cases": 2,
    }
    report = Path(summary["artifacts"]["json"])
    assert json.loads(report.read_text(encoding="utf-8"))["case_plan"] == summary["case_plan"]


def test_case_plan_distinguishes_scheduled_from_executed_when_baseline_fails(
    tmp_path: Path,
) -> None:
    config = config_at(tmp_path)
    config.assessment.dids = [0xF191]
    config.assessment.read_scaling_data_by_identifier = True
    config.access_profile.allowed_service_ids = [0x22, 0x24]
    summary = AssessmentRunner(config).run("simulation")
    assert summary["status"] == "inconclusive"
    assert summary["case_plan"]["scheduled_optional_requests"] == ["24F191"]
    assert summary["case_plan"]["recorded_cases"] == 0
    assert summary["results"] == []


def test_scaling_plan_deduplicates_dids(tmp_path: Path) -> None:
    config = config_at(tmp_path)
    config.assessment.dids = [0xF190, 0xF190]
    config.assessment.read_scaling_data_by_identifier = True
    config.assessment.valid_only = True
    config.assessment.max_cases = 2
    config.access_profile.allowed_service_ids = [0x22, 0x24]
    summary = AssessmentRunner(config).run("simulation")
    assert [item["request_hex"] for item in summary["results"]] == ["22F190", "24F190"]


def test_access_profile_can_disable_malformed_reads(tmp_path: Path) -> None:
    config = config_at(tmp_path)
    config.assessment.max_cases = 3
    config.access_profile.allow_malformed_reads = False
    summary = AssessmentRunner(config).run("simulation")
    assert summary["status"] == "completed"
    events = [
        json.loads(line)
        for line in Path(summary["artifacts"]["trace"]).read_text().splitlines()
    ]
    results = [event["result"] for event in events if event["event"] == "case_result"]
    assert [item["request_hex"] for item in results] == ["22F190"] * 3


@pytest.mark.parametrize(
    ("profile_limit", "assessment_limit", "field"),
    [(2, 3, "max_cases"), (20, 30, "max_duration_s")],
)
def test_access_profile_bounds_assessment_scope(
    tmp_path: Path, profile_limit: int, assessment_limit: int, field: str,
) -> None:
    config = config_at(tmp_path)
    setattr(config.access_profile, field, profile_limit)
    setattr(config.assessment, field, assessment_limit)
    with pytest.raises(ConfigurationError, match=f"{field} exceeds access profile"):
        AssessmentRunner(config)._channel("simulation", False, False)


def test_passive_observation_sends_nothing(tmp_path: Path) -> None:
    peer = Peer([single(b"\x62\xf1\x90")])
    factory = Mock(return_value=peer)
    summary = AssessmentRunner(config_at(tmp_path), factory).run(
        "hardware", passive=True, observe_s=0.001
    )
    assert summary["status"] == "completed"
    assert summary["target_health"] == "not_assessed"
    assert not peer.sent
    assert peer.disconnected
    assert factory.call_args.args[0].passive is True


def test_backend_failure_persists_failed_report(tmp_path: Path) -> None:
    config = config_at(tmp_path)
    config.assessment.tx_id, config.assessment.rx_id = 0x700, 0x708
    summary = AssessmentRunner(
        config, Mock(side_effect=TransportConfigurationError("adapter unavailable"))
    ).run("hardware", active_authorized=True)
    assert summary["status"] == "failed"
    assert "adapter unavailable" in summary["error"]
    assert Path(summary["artifacts"]["json"]).exists()
    assert not summary["simulation"]


def test_receive_failure_is_not_an_ecu_crash(tmp_path: Path) -> None:
    class BrokenPeer(Peer):
        def receive(self, timeout_s: float) -> TransportFrame | None:
            raise ReceiveError("adapter disconnected")

    config = config_at(tmp_path)
    config.assessment.tx_id, config.assessment.rx_id = 0x700, 0x708
    peer = BrokenPeer()
    summary = AssessmentRunner(config, Mock(return_value=peer)).run(
        "hardware", active_authorized=True
    )
    assert summary["status"] == "failed"
    assert "ReceiveError" in summary["error"]
    assert "crash" not in summary["error"].lower()
    assert peer.disconnected


def test_missing_baseline_blocks_cases(tmp_path: Path) -> None:
    config = config_at(tmp_path)
    config.assessment.dids = [0x1234]
    summary = AssessmentRunner(config).run("simulation")
    assert summary["status"] == "inconclusive"
    assert summary["results"] == []
    assert {"name": "cases", "status": "blocked"} in summary["stages"]


def test_synthetic_did_profile_runs_and_report_validates(tmp_path: Path) -> None:
    config_path = tmp_path / "profile.yaml"
    config_path.write_text(
        'simulation:\n  did_values:\n    "0002": "A1B2"\n    "0010": "010203"\n'
        'assessment:\n  dids: [2, 16]\n  valid_only: true\n  max_cases: 2\n',
        encoding="utf-8",
    )
    config = ConfigLoader().load_app_config(config_path)
    config.reporting.output_dir = str(tmp_path / "reports")
    saved = tmp_path / "saved.yaml"
    ConfigLoader().dump_app_config(config, saved)
    assert ConfigLoader().load_app_config(saved).simulation.did_values == {
        "0002": "A1B2", "0010": "010203",
    }

    summary = AssessmentRunner(config).run("simulation")
    assert summary["simulation"] is True
    assert [item["response_hex"] for item in summary["results"]] == [
        "620002A1B2", "620010010203",
    ]
    assert validate_assessment(Path(summary["artifacts"]["json"]).parent)


@pytest.mark.parametrize(
    "values",
    [
        [],
        {"F19": "01"},
        {"F190": ""},
        {"F190": "0"},
        {"F190": "00 11"},
        {"F190": "GG"},
        {"f190": "01", "F190": "02"},
        {"F190": "00" * 4093},
        {f"{did:04X}": "00" for did in range(257)},
    ],
)
def test_invalid_synthetic_did_profile_is_rejected(
    tmp_path: Path, values: object,
) -> None:
    config_path = tmp_path / "profile.yaml"
    config_path.write_text(
        "simulation:\n  did_values: " + json.dumps(values) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="simulation"):
        ConfigLoader().load_app_config(config_path)


def test_empty_synthetic_profile_blocks_unknown_baseline(tmp_path: Path) -> None:
    config = config_at(tmp_path)
    config.simulation.did_values = {}
    summary = AssessmentRunner(config).run("simulation")
    assert summary["target_health"] == "baseline_not_established"
    assert summary["results"] == []


def test_explicit_synthetic_values_cannot_override_description() -> None:
    config = AppConfig()
    config.simulation.did_values = {"F190": "01"}
    with pytest.raises(ConfigurationError, match="cannot be combined"):
        simulation_did_values(config, Mock())


def test_synthetic_did_profile_is_not_used_for_hardware(tmp_path: Path) -> None:
    config = config_at(tmp_path)
    config.assessment.tx_id, config.assessment.rx_id = 0x700, 0x708
    config.assessment.valid_only = True
    config.assessment.max_cases = 1
    config.simulation.did_values = {"F190": "AA"}
    peer = Peer([single(b"\x62\xf1\x90\xbb")] * 3)
    factory = Mock(return_value=peer)
    summary = AssessmentRunner(config, factory).run("hardware", active_authorized=True)
    assert summary["status"] == "completed"
    assert summary["results"][0]["response_hex"] == "62F190BB"
    factory.assert_called_once()


def test_pre_cancelled_run_is_aborted_and_persisted(tmp_path: Path) -> None:
    runner = AssessmentRunner(config_at(tmp_path))
    runner.cancel()
    summary = runner.run("simulation")
    assert summary["status"] == "aborted"
    assert Path(summary["artifacts"]["json"]).exists()


def test_explicit_transport_required_for_legacy_client() -> None:
    with pytest.raises(ECUClientError, match="Explicit transport"):
        ECUClient()


def test_passive_adapter_refuses_transmit() -> None:
    backend = Mock()
    transport = PythonCanTransport(
        CanConnectionConfig("pcan", "PCAN_USBBUS1", 250000, passive=True),
        bus_factory=Mock(return_value=backend),
    )
    transport.connect()
    with pytest.raises(TransmitError, match="passive"):
        transport.send(TransportFrame(0x700, b"\x01\x22"))
    backend.send.assert_not_called()
    transport.disconnect()


@pytest.mark.parametrize("value", [True, "six", 0, 257])
def test_invalid_case_budget_is_rejected(tmp_path: Path, value: object) -> None:
    path = tmp_path / "config.yaml"
    path.write_text(
        f"assessment:\n  max_cases: {json.dumps(value)}\n", encoding="utf-8"
    )
    with pytest.raises(ConfigurationError, match="max_cases"):
        ConfigLoader().load_app_config(path)


@pytest.mark.parametrize(
    ("yaml_text", "message"),
    [
        ("access_profile: []\n", "must be a mapping"),
        ("access_profile:\n  allowed_service_ids: [256]\n", "service IDs"),
        ("access_profile:\n  allowed_dids: [true]\n", "16-bit integers"),
        ("assessment:\n  tx_address: 1\n", "configured together"),
        ("assessment:\n  addressing_mode: extended\n", "requires paired address bytes"),
        ("assessment:\n  addressing_mode: mixed\n  tx_address: 1\n  rx_address: 2\n", "29-bit"),
        ("assessment:\n  read_dtc_information: yesplease\n", "read_dtc_information"),
        (
            "assessment:\n  read_scaling_data_by_identifier: yesplease\n",
            "read_scaling_data_by_identifier",
        ),
        ("access_profile:\n  max_cases: 0\n", "max_cases"),
        ("access_profile:\n  max_duration_s: true\n", "max_duration_s"),
    ],
)
def test_access_profile_and_iso_tp_addresses_are_validated(
    tmp_path: Path, yaml_text: str, message: str,
) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(yaml_text, encoding="utf-8")
    with pytest.raises(ConfigurationError, match=message):
        ConfigLoader().load_app_config(path)


def test_config_loader_accepts_explicit_mixed_addressing(tmp_path: Path) -> None:
    path = tmp_path / "mixed.yaml"
    path.write_text(
        "assessment:\n"
        "  addressing_mode: mixed\n"
        "  is_extended_id: true\n"
        "  tx_address: 241\n"
        "  rx_address: 249\n",
        encoding="utf-8",
    )
    config = ConfigLoader().load_app_config(path)
    assert config.assessment.addressing_mode == "mixed"


def test_iso_tp_timer_config_round_trips_and_reaches_assessment_channel(
    tmp_path: Path,
) -> None:
    config = config_at(tmp_path)
    config.protocol.n_bs_timeout_ms = 250
    config.protocol.n_cr_timeout_ms = 75
    path = tmp_path / "timing.yaml"
    ConfigLoader().dump_app_config(config, path)
    loaded = ConfigLoader().load_app_config(path)

    channel = AssessmentRunner(loaded)._channel("simulation", False, False)
    assert channel.n_bs_timeout_s == pytest.approx(0.25)
    assert channel.n_cr_timeout_s == pytest.approx(0.075)


def test_iso_tp_timers_remain_unset_by_default(tmp_path: Path) -> None:
    channel = AssessmentRunner(config_at(tmp_path))._channel("simulation", False, False)
    assert channel.n_bs_timeout_s is None
    assert channel.n_cr_timeout_s is None


def test_iso_tp_timer_config_runs_assessment_in_simulation(tmp_path: Path) -> None:
    config = config_at(tmp_path)
    config.protocol.n_bs_timeout_ms = 250
    config.protocol.n_cr_timeout_ms = 75
    assert AssessmentRunner(config).run("simulation")["status"] == "completed"


@pytest.mark.parametrize("field", ["n_bs_timeout_ms", "n_cr_timeout_ms"])
@pytest.mark.parametrize("value", [True, 0, -1, "50", 1.5])
def test_invalid_iso_tp_timer_is_rejected_before_hardware_connection(
    tmp_path: Path, field: str, value: object,
) -> None:
    config = config_at(tmp_path)
    config.assessment.tx_id = 0x7E0
    config.assessment.rx_id = 0x7E8
    setattr(config.protocol, field, value)
    factory = Mock()
    with pytest.raises(ConfigurationError, match=field):
        # Preflight runs before the coroutine's first await or any connection.
        AssessmentRunner(config, factory).run_async(
            "hardware", active_authorized=True,
        ).send(None)
    factory.assert_not_called()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("field", ["n_bs_timeout_ms", "n_cr_timeout_ms"])
def test_invalid_iso_tp_timer_yaml_is_rejected(tmp_path: Path, field: str) -> None:
    path = tmp_path / "invalid-timing.yaml"
    path.write_text(f"protocol:\n  {field}: true\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=field):
        ConfigLoader().load_app_config(path)


def test_tampered_capture_fails_offline_validation(tmp_path: Path) -> None:
    summary = AssessmentRunner(config_at(tmp_path)).run("simulation")
    output = Path(summary["artifacts"]["json"]).parent
    with (output / "events.jsonl").open("a", encoding="utf-8") as handle:
        handle.write("{}\n")
    with pytest.raises(ConfigurationError):
        validate_assessment(output)


def test_cli_runs_simulation_and_validates_without_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from uds_security_platform.cli.main import main

    config = config_at(tmp_path / "reports")
    config_path = tmp_path / "config.yaml"
    ConfigLoader().dump_app_config(config, config_path)
    monkeypatch.setattr(
        "sys.argv",
        ["uds-sec", "assess", "--mode", "simulation", "--config", str(config_path)],
    )
    assert main() == 0
    result = json.loads(capsys.readouterr().out)
    output = Path(result["artifacts"]["json"]).parent
    monkeypatch.setattr(
        "sys.argv",
        [
            "uds-sec",
            "validate-artifacts",
            "--artifact-dir",
            str(output),
            "--config",
            str(tmp_path / "missing.yaml"),
        ],
    )
    assert main() == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True


def test_cli_does_not_generate_missing_assessment_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from uds_security_platform.cli.main import main

    path = tmp_path / "absent.yaml"
    monkeypatch.setattr(
        "sys.argv", ["uds-sec", "assess", "--mode", "simulation", "--config", str(path)]
    )
    assert main() == 1
    assert "not found" in capsys.readouterr().err
    assert not path.exists()


def test_cli_previews_assessment_without_writing_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    from uds_security_platform.cli.main import main

    config = config_at(tmp_path / "reports")
    config_path = tmp_path / "config.yaml"
    ConfigLoader().dump_app_config(config, config_path)
    monkeypatch.setattr(
        "sys.argv",
        ["uds-sec", "assess", "--mode", "simulation", "--preview", "--config", str(config_path)],
    )
    assert main() == 0
    result = json.loads(capsys.readouterr().out)
    assert result["baseline_request_hex"] == "22F190"
    assert len(result["cases"]) == config.assessment.max_cases
    assert not (tmp_path / "reports").exists()


def test_cli_requires_explicit_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    from uds_security_platform.cli.main import main

    monkeypatch.setattr("sys.argv", ["uds-sec", "assess"])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2


def test_transaction_pending_obeys_overall_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = [0.0]
    monkeypatch.setattr("time.monotonic", lambda: clock[0])

    class SlowPeer(Peer):
        def receive(self, timeout_s: float) -> TransportFrame | None:
            clock[0] += min(timeout_s, 0.02)
            return single(b"\x7f\x22\x78")

    peer = SlowPeer()
    transaction = UdsTransaction(IsoTpTransport(peer), IsoTpChannelConfig(0x700, 0x708))
    with pytest.raises(IsoTpTimeoutError, match="deadline"):
        transaction.exchange(b"\x22\xf1\x90", 0.1)
    assert clock[0] <= 0.1
    assert len(peer.sent) == 1


def test_p2_only_bounds_first_frame_not_entire_reassembly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = [0.0]
    monkeypatch.setattr("time.monotonic", lambda: clock[0])

    class SlowConsecutivePeer(Peer):
        def receive(self, timeout_s: float) -> TransportFrame | None:
            delay = 0.01 if self.frames[0].payload[0] == 0x10 else 0.1
            assert timeout_s >= delay
            clock[0] += delay
            return super().receive(timeout_s)

    peer = SlowConsecutivePeer(
        [
            frame(b"\x10\x0a\x62\xf1\x90\x01\x02\x03"),
            frame(b"\x21\x04\x05\x06\x07\x00\x00\x00"),
        ]
    )
    transaction = UdsTransaction(
        IsoTpTransport(peer), IsoTpChannelConfig(0x700, 0x708), p2_s=0.05
    )
    assert (
        transaction.exchange(b"\x22\xf1\x90", 1)
        == b"\x62\xf1\x90\x01\x02\x03\x04\x05\x06\x07"
    )
    assert clock[0] > 0.05


def test_duration_budget_prevents_additional_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from uds_security_platform.integration.simulation import SimulatedEcuTransport

    clock = [0.0]
    monkeypatch.setattr("time.monotonic", lambda: clock[0])
    original_send = SimulatedEcuTransport.send

    def send(self: SimulatedEcuTransport, item: TransportFrame) -> None:
        original_send(self, item)
        clock[0] += 0.3

    monkeypatch.setattr(SimulatedEcuTransport, "send", send)
    config = config_at(tmp_path)
    config.assessment.max_duration_s = 1
    config.protocol.request_timeout_ms = 1000
    summary = AssessmentRunner(config).run("simulation")
    assert summary["status"] in {"inconclusive", "failed"}
    assert len(summary["results"]) < config.assessment.max_cases


def test_cleanup_failure_is_visible_and_persisted(tmp_path: Path) -> None:
    class CleanupFailure(Peer):
        def disconnect(self) -> None:
            raise RuntimeError("cleanup failed")

    summary = AssessmentRunner(
        config_at(tmp_path), Mock(return_value=CleanupFailure())
    ).run("hardware", passive=True, observe_s=0.001)
    assert summary["status"] == "failed"
    assert summary["cleanup_error"] == "cleanup failed"
    assert Path(summary["artifacts"]["json"]).exists()
