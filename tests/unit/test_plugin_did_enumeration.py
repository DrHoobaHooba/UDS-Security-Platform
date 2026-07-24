"""Unit tests for DID enumeration attack plugin."""

from __future__ import annotations

import json
import threading
import time

import pytest

from uds_security_platform.plugins.base import PluginContext
from uds_security_platform.plugins.did_enumeration import (
    DIDEnumerationAttackPlugin,
    DIDEnumerationConfig,
)


def _did_sender(request: bytes) -> bytes:
    """Deterministic mock sender for DID scan requests."""
    did = int.from_bytes(request[1:3], byteorder="big")

    if did == 0xF190:
        # Positive 0x22 response with DID echo and ASCII payload.
        return b"\x62\xF1\x90VIN1234567890"

    if did == 0xF186:
        # Positive with 2-byte payload suitable for uint16 decoding.
        return b"\x62\xF1\x86\x00\x03"

    if did == 0x0001:
        # Conditional: conditions not correct.
        return b"\x7F\x22\x22"

    return b"\x7F\x22\x31"  # RequestOutOfRange -> unsupported DID


def test_did_enumeration_generates_reports_and_classification(tmp_path) -> None:
    """DID enumeration should classify responses and produce report artifacts."""
    config = DIDEnumerationConfig(
        use_common_dids=False,
        explicit_dids=[0xF190, 0xF186, 0x0001, 0x1234],
        output_dir=str(tmp_path),
        report_basename="did_scan",
        state_filename="did_state.json",
    )
    plugin = DIDEnumerationAttackPlugin(config=config)

    result = plugin.execute(
        PluginContext(
            values={
                "request_sender": _did_sender,
                "output_dir": str(tmp_path),
            }
        )
    )

    assert result.success
    artifacts = result.data["artifacts"]

    json_path = tmp_path / "did_scan.json"
    html_path = tmp_path / "did_scan.html"
    state_path = tmp_path / "did_state.json"

    assert artifacts["json"] == str(json_path)
    assert artifacts["html"] == str(html_path)
    assert artifacts["state"] == str(state_path)
    assert json_path.exists()
    assert html_path.exists()
    assert state_path.exists()

    report = json.loads(json_path.read_text(encoding="utf-8"))
    summary = report["scan"]["summary"]

    assert summary["total_scanned"] == 4
    assert summary["supported"] == 2
    assert summary["conditional"] == 1
    assert summary["unsupported"] == 1
    assert summary["timing"]["samples"] == 4

    by_did = {item["did"]: item for item in report["scan"]["results"]}
    assert by_did[0xF190]["status"] == "supported"
    assert by_did[0xF190]["decoded"]["value"].startswith("VIN")
    assert by_did[0xF186]["decoded"]["value"] == 3
    assert by_did[0x0001]["status"] == "conditional"
    assert by_did[0x1234]["status"] == "unsupported"

    report_doc = result.data["report_document"]
    assert report_doc["summary"]["completed_stages"] == 4
    assert report_doc["summary"]["findings"] == 1


def test_did_enumeration_resume_skips_already_persisted_dids(tmp_path) -> None:
    """Resume support should avoid rescanning DIDs present in state file."""
    state_path = tmp_path / "resume_state.json"
    state_payload = {
        "plugin_id": "did_enumeration.attack",
        "updated_at": "2026-07-22T00:00:00+00:00",
        "completed_dids": [0xF190],
        "results": [
            {
                "did": 0xF190,
                "did_hex": "0xF190",
                "status": "supported",
                "supported": True,
                "classification": "positive",
                "negative_response_code": None,
                "negative_response_name": None,
                "request_hex": "22F190",
                "response_hex": "62F19056494E",
                "timing_ms": 0.1,
                "decoded": {"decoder": "decode_ascii", "value": "VIN"},
            }
        ],
    }
    state_path.write_text(json.dumps(state_payload), encoding="utf-8")

    calls: list[int] = []

    def sender(request: bytes) -> bytes:
        did = int.from_bytes(request[1:3], byteorder="big")
        calls.append(did)
        return _did_sender(request)

    config = DIDEnumerationConfig(
        use_common_dids=False,
        explicit_dids=[0xF190, 0xF186],
        output_dir=str(tmp_path),
        state_filename="resume_state.json",
        report_basename="resume_report",
        enable_resume=True,
    )

    plugin = DIDEnumerationAttackPlugin(config=config)
    result = plugin.execute(
        PluginContext(
            values={
                "request_sender": sender,
                "output_dir": str(tmp_path),
            }
        )
    )

    assert result.success
    assert calls == [0xF186]


def test_did_enumeration_rate_limiting_uses_sleep(tmp_path) -> None:
    """Rate limit should schedule waits between sequential requests."""
    fake_now = {"t": 0.0}
    sleep_calls: list[float] = []

    def now_func() -> float:
        return fake_now["t"]

    def sleep_func(delay: float) -> None:
        sleep_calls.append(delay)
        fake_now["t"] += delay

    config = DIDEnumerationConfig(
        use_common_dids=False,
        explicit_dids=[0x0001, 0x0002, 0x0003],
        requests_per_second=2.0,
        output_dir=str(tmp_path),
        report_basename="rate_limit",
    )
    plugin = DIDEnumerationAttackPlugin(
        config=config,
        now_func=now_func,
        sleep_func=sleep_func,
    )

    def sender(request: bytes) -> bytes:
        return b"\x7F\x22\x31"

    result = plugin.execute(PluginContext(values={"request_sender": sender, "output_dir": str(tmp_path)}))

    assert result.success
    # With 3 requests at 2 req/s, two waits should be inserted.
    assert len(sleep_calls) == 2
    assert sleep_calls[0] == pytest.approx(0.5, abs=0.01)
    assert sleep_calls[1] == pytest.approx(0.5, abs=0.01)


def test_did_enumeration_optional_multithread_scan(tmp_path) -> None:
    """Optional multithread scan should execute across more than one worker thread."""
    thread_ids: set[int] = set()

    def sender(request: bytes) -> bytes:
        thread_ids.add(threading.get_ident())
        time.sleep(0.01)
        return b"\x7F\x22\x31"

    config = DIDEnumerationConfig(
        use_common_dids=False,
        explicit_dids=list(range(0x0100, 0x0110)),
        max_workers=4,
        output_dir=str(tmp_path),
        report_basename="threaded",
    )
    plugin = DIDEnumerationAttackPlugin(config=config)

    result = plugin.execute(PluginContext(values={"request_sender": sender, "output_dir": str(tmp_path)}))

    assert result.success
    assert len(thread_ids) > 1


def test_did_enumeration_supports_custom_did_ranges(tmp_path) -> None:
    """Custom DID ranges should be expanded and scanned."""
    seen: list[int] = []

    def sender(request: bytes) -> bytes:
        seen.append(int.from_bytes(request[1:3], byteorder="big"))
        return b"\x7F\x22\x31"

    config = DIDEnumerationConfig(
        use_common_dids=False,
        custom_did_ranges=[(0x1000, 0x1002)],
        output_dir=str(tmp_path),
        report_basename="ranges",
    )

    plugin = DIDEnumerationAttackPlugin(config=config)
    result = plugin.execute(PluginContext(values={"request_sender": sender, "output_dir": str(tmp_path)}))

    assert result.success
    assert seen == [0x1000, 0x1001, 0x1002]