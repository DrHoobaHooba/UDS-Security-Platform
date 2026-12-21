"""Unit tests for generic UDS fuzzing framework."""

from __future__ import annotations

import json

import pytest

from uds_security_platform.attacks.fuzzing import (
    CorpusStorage,
    CrashDetectionHook,
    ExceptionCrashHook,
    MutationEngine,
    PayloadFuzzer,
    SequenceFuzzer,
    ServiceFuzzer,
    SubfunctionFuzzer,
)
from uds_security_platform.plugins.base import PluginContext
from uds_security_platform.plugins.uds_fuzzing import (
    UDSFuzzingAttackPlugin,
    UDSFuzzingConfig,
)


def _sender(payload: bytes) -> bytes:
    """Deterministic sender for fuzzer unit tests."""
    if payload == b"\xEE":
        raise RuntimeError("simulated crash")

    sid = payload[0] if payload else 0x00
    if sid == 0x10:
        return b"\x50\x03"
    if sid == 0x22:
        return b"\x62\x00\x01\xAA"
    if sid == 0x27 and len(payload) >= 2:
        return b"\x7F\x27\x22"
    return bytes([0x7F, sid, 0x11])


class EmptyResponseCrashHook(CrashDetectionHook):
    """Detect empty responses as crash-like events."""

    def detect(self, request: bytes, response: bytes | None, error: Exception | None) -> tuple[bool, str | None]:
        if response == b"":
            return True, "empty-response"
        return False, None


def test_service_fuzzer_and_subfunction_fuzzer() -> None:
    """Service and subfunction fuzzers should generate and execute cases."""
    service = ServiceFuzzer(request_sender=_sender, service_ids=[0x10, 0x22], include_out_of_range=False)
    service_result = service.fuzz()

    assert service_result.fuzzer_name == "service-fuzzer"
    assert len(service_result.results) == 2
    assert all(item.classification in {"positive", "negative_unsupported"} for item in service_result.results)

    sub = SubfunctionFuzzer(
        request_sender=_sender,
        service_id=0x27,
        subfunction_start=0x01,
        subfunction_end=0x03,
    )
    sub_result = sub.fuzz()

    assert sub_result.fuzzer_name == "subfunction-fuzzer"
    assert len(sub_result.results) == 3
    assert all(item.status == "conditional" for item in sub_result.results)


def test_payload_fuzzer_with_corpus_and_mutation(tmp_path) -> None:
    """Payload fuzzer should mutate seeds and persist corpus/results."""
    corpus = CorpusStorage(storage_path=tmp_path / "corpus.json")
    corpus.seeds = [b"\x22\x01\x02", b"\x22\x10\x20"]

    fuzzer = PayloadFuzzer(
        request_sender=_sender,
        service_id=0x22,
        iterations=8,
        mutation_rounds=2,
        mutation_engine=MutationEngine(seed=5),
        corpus=corpus,
    )

    result = fuzzer.fuzz()

    assert len(result.results) == 8
    assert (tmp_path / "corpus.json").exists()
    persisted = json.loads((tmp_path / "corpus.json").read_text(encoding="utf-8"))
    assert "seeds" in persisted
    assert len(persisted["seeds"]) >= 2


def test_sequence_fuzzer_and_crash_hook() -> None:
    """Sequence fuzzer should execute sequence steps and trigger crash hooks."""
    sequences = [[b"\x10\x03", b"\xEE"], [b"\x22\x00\x01"]]

    fuzzer = SequenceFuzzer(
        request_sender=_sender,
        sequences=sequences,
        mutate_sequences=False,
        crash_hooks=[EmptyResponseCrashHook(), ExceptionCrashHook()],
    )
    result = fuzzer.fuzz()

    assert len(result.results) == 3
    crash_items = [item for item in result.results if item.is_crash]
    assert crash_items
    assert any(item.error == "RuntimeError" for item in result.results)


@pytest.mark.asyncio
async def test_fuzzing_plugin_persists_report_and_results(tmp_path) -> None:
    """Fuzzing plugin should persist its bounded async campaign and artifacts."""
    config = UDSFuzzingConfig(
        fuzzer_type="service",
        service_ids=[0x10, 0x22, 0x31],
        include_out_of_range_services=False,
        output_dir=str(tmp_path),
        report_basename="fuzz_report",
        corpus_filename="fuzz_corpus.json",
        result_filename="fuzz_results.json",
    )

    plugin = UDSFuzzingAttackPlugin(config=config)
    result = await plugin.execute_async(PluginContext(values={
        "request_sender": _sender,
        "mode": "simulation",
        "output_dir": str(tmp_path),
    }))

    assert result.success
    assert not hasattr(plugin, "execute")
    artifacts = result.data["artifacts"]
    assert artifacts["json"] == str(tmp_path / "fuzz_report.json")
    assert artifacts["html"] == str(tmp_path / "fuzz_report.html")
    assert artifacts["corpus"] == str(tmp_path / "fuzz_corpus.json")
    assert artifacts["results"] == str(tmp_path / "fuzz_results.json")

    report = json.loads((tmp_path / "fuzz_report.json").read_text(encoding="utf-8"))
    assert report["summary"]["total_cases"] == 3
    assert report["campaign"]["fuzzer_name"] == "service-fuzzer"
    assert (tmp_path / "fuzz_results.json").exists()


@pytest.mark.asyncio
async def test_payload_plugin_mode_with_sequence_and_subfunction_configs(tmp_path) -> None:
    """Plugin should support other fuzzer modes through modular configuration."""
    payload_plugin = UDSFuzzingAttackPlugin(
        config=UDSFuzzingConfig(
            fuzzer_type="payload",
            service_id=0x22,
            payload_iterations=5,
            payload_mutation_rounds=1,
            output_dir=str(tmp_path),
            report_basename="payload_mode",
            mutation_seed=7,
        )
    )
    payload_result = await payload_plugin.execute_async(PluginContext(values={
        "request_sender": _sender,
        "mode": "simulation",
        "output_dir": str(tmp_path),
    }))
    assert payload_result.success
    assert payload_result.data["report"]["campaign"]["fuzzer_name"] == "payload-fuzzer"

    seq_plugin = UDSFuzzingAttackPlugin(
        config=UDSFuzzingConfig(
            fuzzer_type="sequence",
            sequence_payloads=[[b"\x10\x03", b"\x22\x00\x01"]],
            mutate_sequences=False,
            output_dir=str(tmp_path),
            report_basename="seq_mode",
        )
    )
    seq_result = await seq_plugin.execute_async(PluginContext(values={
        "request_sender": _sender,
        "mode": "simulation",
        "output_dir": str(tmp_path),
    }))
    assert seq_result.success
    assert seq_result.data["report"]["campaign"]["fuzzer_name"] == "sequence-fuzzer"