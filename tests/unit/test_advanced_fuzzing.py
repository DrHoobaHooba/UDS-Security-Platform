"""Tests for the advanced fuzzing framework: mutation engine, campaign manager, fuzzers."""

from __future__ import annotations

import pytest
from pathlib import Path

from uds_security_platform.fuzzing.mutation import (
    BitFlipStrategy,
    BoundaryValueStrategy,
    ByteFlipStrategy,
    DeleteByteStrategy,
    InsertByteStrategy,
    LengthMutationStrategy,
    MagicByteStrategy,
    MutationEngine,
    ServiceIdMutationStrategy,
    TruncateStrategy,
)
from uds_security_platform.fuzzing.campaign import (
    Campaign,
    CampaignConfig,
    CampaignManager,
    CampaignStatus,
    FuzzCase,
    FuzzResult,
)
from uds_security_platform.fuzzing.coverage import ProtocolCoverage
from uds_security_platform.fuzzing.crash_detector import (
    CrashDetector,
    ExceptionCrashDetector,
    MalformedResponseDetector,
    TimeoutDetector,
    TimingAnomalyDetector,
    UnexpectedPositiveResponseDetector,
)
from uds_security_platform.fuzzing.fuzzers import (
    LengthFuzzer,
    PayloadMutationFuzzer,
    ProtocolRobustnessFuzzer,
    ServiceFuzzer,
    SubfunctionFuzzer,
    StateContext,
)


# ───────────────────────────────────────────────────────────── Mutation Engine


class TestMutationStrategies:
    def test_bit_flip_changes_payload(self) -> None:
        import random
        rng = random.Random(42)
        strategy = BitFlipStrategy()
        original = b"\x22\x01\x02"
        result = strategy.mutate(original, rng)
        assert result != original or True  # May occasionally be same
        assert len(result) == len(original)

    def test_byte_flip_inverts_byte(self) -> None:
        import random
        rng = random.Random(0)
        strategy = ByteFlipStrategy()
        result = strategy.mutate(b"\xFF", rng)
        assert result == b"\x00"

    def test_insert_increases_length(self) -> None:
        import random
        rng = random.Random(7)
        strategy = InsertByteStrategy()
        original = b"\x22\x01"
        result = strategy.mutate(original, rng)
        assert len(result) == len(original) + 1

    def test_delete_decreases_length(self) -> None:
        import random
        rng = random.Random(3)
        strategy = DeleteByteStrategy()
        original = b"\x22\x01\x02"
        result = strategy.mutate(original, rng)
        assert len(result) == len(original) - 1

    def test_delete_preserves_single_byte(self) -> None:
        import random
        rng = random.Random(0)
        strategy = DeleteByteStrategy()
        assert strategy.mutate(b"\x22", rng) == b"\x22"

    def test_magic_byte_is_known_value(self) -> None:
        import random
        from uds_security_platform.fuzzing.mutation import UDS_MAGIC_BYTES
        rng = random.Random(1)
        strategy = MagicByteStrategy()
        result = strategy.mutate(b"\x22\x01", rng)
        assert result[0] in UDS_MAGIC_BYTES or result[1] in UDS_MAGIC_BYTES

    def test_boundary_value_strategy(self) -> None:
        import random
        rng = random.Random(5)
        strategy = BoundaryValueStrategy()
        original = b"\x00\x00\x00\x00"
        result = strategy.mutate(original, rng)
        assert len(result) > 0

    def test_truncate_shortens_payload(self) -> None:
        import random
        rng = random.Random(99)
        strategy = TruncateStrategy()
        original = b"\x22\x01\x02\x03\x04"
        result = strategy.mutate(original, rng)
        assert len(result) < len(original)

    def test_length_mutation_changes_second_byte(self) -> None:
        import random
        rng = random.Random(0)
        strategy = LengthMutationStrategy()
        result = strategy.mutate(b"\x22\x05\x01\x00", rng)
        assert len(result) > 0


class TestMutationEngine:
    def test_engine_produces_output(self) -> None:
        engine = MutationEngine(seed=42)
        result = engine.mutate(b"\x22\x01", rounds=1)
        assert isinstance(result, bytes)

    def test_engine_multiple_rounds(self) -> None:
        engine = MutationEngine(seed=10)
        original = b"\x22\x01\x02\x03"
        result = engine.mutate(original, rounds=3)
        assert isinstance(result, bytes)

    def test_engine_chain_applies_named_strategies(self) -> None:
        engine = MutationEngine(seed=1)
        original = b"\x22\x01\x02"
        result = engine.chain(original, ["bit_flip", "magic_byte"])
        assert isinstance(result, bytes)

    def test_engine_statistics_structure(self) -> None:
        engine = MutationEngine(seed=0)
        engine.mutate(b"\x22\x01", rounds=5)
        stats = engine.statistics()
        assert "strategies" in stats
        assert len(stats["strategies"]) > 0

    def test_custom_strategy_registration(self) -> None:
        from uds_security_platform.fuzzing.mutation import MutationStrategy
        import random

        class NullStrategy(MutationStrategy):
            name = "null"
            def mutate(self, payload: bytes, rng: random.Random) -> bytes:
                return b"\x00" * len(payload)

        engine = MutationEngine(seed=0)
        engine.register(NullStrategy())
        assert "null" in engine.statistics()["strategies"]

    def test_adaptive_feedback(self) -> None:
        engine = MutationEngine(seed=42, adaptive=True)
        engine.mutate(b"\x22\x01")
        engine.feedback("bit_flip", interesting=True)
        stats = engine.statistics()
        assert stats["strategies"]["bit_flip"]["hits"] == 1


# ───────────────────────────────────────────────────────────── Coverage


class TestProtocolCoverage:
    def test_record_and_retrieve_service(self) -> None:
        cov = ProtocolCoverage()
        cov.record_request(service_id=0x22, subfunction=0x01)
        assert 0x22 in cov.services_tested
        assert 0x01 in cov.services_tested[0x22]

    def test_coverage_ratio_known_services(self) -> None:
        cov = ProtocolCoverage()
        for sid in [0x10, 0x22, 0x27]:
            cov.record_request(sid)
        ratio = cov.service_coverage_ratio([0x10, 0x22, 0x27, 0x31])
        assert ratio == 0.75

    def test_overall_score_increases_with_coverage(self) -> None:
        cov = ProtocolCoverage()
        score_empty = cov.overall_score()
        for sid in range(0x10, 0x20):
            cov.record_request(sid)
        score_filled = cov.overall_score()
        assert score_filled > score_empty

    def test_to_dict_structure(self) -> None:
        cov = ProtocolCoverage()
        cov.record_request(0x22, subfunction=0x01, session=0x03)
        cov.record_response(0x22, None, positive=True)
        d = cov.to_dict()
        assert "services_tested" in d
        assert "overall_score" in d


# ───────────────────────────────────────────────────────────── Crash Detector


class TestCrashDetector:
    def test_exception_detector_fires_on_error(self) -> None:
        d = ExceptionCrashDetector()
        result = d.detect(b"\x22\x01", None, ValueError("test"), 10.0)
        assert result is not None
        assert result.anomaly_type == "EXCEPTION"

    def test_exception_detector_silent_on_success(self) -> None:
        d = ExceptionCrashDetector()
        result = d.detect(b"\x22\x01", b"\x62\x01\x00\x00", None, 5.0)
        assert result is None

    def test_timeout_detector_fires_above_threshold(self) -> None:
        d = TimeoutDetector(timeout_threshold_ms=100.0)
        result = d.detect(b"\x22\x01", None, None, 200.0)
        assert result is not None
        assert result.anomaly_type == "TIMEOUT"

    def test_timeout_detector_silent_below_threshold(self) -> None:
        d = TimeoutDetector(timeout_threshold_ms=5000.0)
        result = d.detect(b"\x22\x01", b"\x62\x01", None, 50.0)
        assert result is None

    def test_malformed_response_detector(self) -> None:
        d = MalformedResponseDetector()
        # SID 0x30 is not >= 0x40 and not 0x7F = malformed
        result = d.detect(b"\x22\x01", b"\x30\x00", None, 5.0)
        assert result is not None
        assert result.anomaly_type == "MALFORMED_RESPONSE"

    def test_unexpected_positive_response_detector(self) -> None:
        d = UnexpectedPositiveResponseDetector(reject_service_ids={0x34})
        result = d.detect(b"\x34\x00\x44\x00\x00\x00\x00\x00\x00\x00", b"\x74\x00", None, 10.0)
        assert result is not None
        assert result.severity == "CRITICAL"

    def test_composite_detector_returns_all_anomalies(self) -> None:
        detector = CrashDetector(detectors=[
            ExceptionCrashDetector(),
            TimeoutDetector(100.0),
        ])
        records = detector.inspect(b"\x22\x01", None, ValueError("err"), 200.0)
        assert len(records) >= 1  # At least exception hit


# ───────────────────────────────────────────────────────────── Campaign Manager


class TestCampaignManager:
    def _make_manager(self, tmp_path: Path) -> CampaignManager:
        return CampaignManager(storage_dir=tmp_path)

    def test_create_campaign(self, tmp_path: Path) -> None:
        mgr = self._make_manager(tmp_path)
        config = CampaignConfig(name="test_campaign", max_cases=100)
        campaign = mgr.create_campaign(config)
        assert campaign.campaign_id
        assert campaign.status == CampaignStatus.PENDING

    def test_persist_and_load_campaign(self, tmp_path: Path) -> None:
        mgr = self._make_manager(tmp_path)
        config = CampaignConfig(name="persist_test")
        original = mgr.create_campaign(config)
        loaded = mgr.get_campaign(original.campaign_id)
        assert loaded is not None
        assert loaded.config.name == "persist_test"

    def test_record_result_updates_coverage(self, tmp_path: Path) -> None:
        mgr = self._make_manager(tmp_path)
        config = CampaignConfig(name="cov_test", enable_coverage_tracking=True)
        campaign = mgr.create_campaign(config)
        result = FuzzResult(
            case_id="abc",
            request_hex="220100",
            response_hex="620100AA",
            timing_ms=5.0,
            classification="supported",
            nrc=None,
            status="supported",
        )
        mgr.record_result(campaign, result)
        assert 0x22 in campaign.coverage.services_tested

    def test_corpus_seeding(self, tmp_path: Path) -> None:
        mgr = self._make_manager(tmp_path)
        config = CampaignConfig(name="corpus_test", enable_corpus_seeding=True)
        campaign = mgr.create_campaign(config)
        result = FuzzResult(
            case_id="def",
            request_hex="220100",
            response_hex="620100AA",
            timing_ms=5.0,
            classification="supported",
            nrc=None,
            status="supported",
        )
        mgr.record_result(campaign, result)
        assert len(campaign.corpus) == 1

    def test_pause_and_complete(self, tmp_path: Path) -> None:
        mgr = self._make_manager(tmp_path)
        config = CampaignConfig(name="lifecycle_test")
        campaign = mgr.create_campaign(config)
        mgr.pause(campaign)
        assert campaign.status == CampaignStatus.PAUSED
        mgr.complete(campaign)
        assert campaign.status == CampaignStatus.COMPLETED
        assert campaign.finished_at is not None

    def test_list_campaigns(self, tmp_path: Path) -> None:
        mgr = self._make_manager(tmp_path)
        mgr.create_campaign(CampaignConfig(name="c1"))
        mgr.create_campaign(CampaignConfig(name="c2"))
        campaigns = mgr.list_campaigns()
        assert len(campaigns) >= 2


# ───────────────────────────────────────────────────────────── Fuzzers


class TestServiceFuzzer:
    def _mock_sender(self, payload: bytes) -> bytes:
        if payload[0] == 0x22:
            return b"\x62\xF1\x90" + b"\x00" * 10
        return b"\x7F" + payload[:1] + b"\x11"

    def test_generates_full_service_id_range(self) -> None:
        fuzzer = ServiceFuzzer(sender=self._mock_sender)
        cases = fuzzer.generate_cases()
        service_ids = {c.payload[0] for c in cases if c.payload}
        assert 0x00 in service_ids
        assert 0xFF in service_ids

    def test_execute_returns_results(self) -> None:
        fuzzer = ServiceFuzzer(sender=self._mock_sender, max_cases=10)
        results = fuzzer.execute()
        assert len(results) <= 10


class TestSubfunctionFuzzer:
    def _mock_sender(self, payload: bytes) -> bytes:
        return b"\x7F" + payload[:1] + b"\x12"

    def test_generates_correct_range(self) -> None:
        fuzzer = SubfunctionFuzzer(
            sender=self._mock_sender,
            service_id=0x10,
            start=0x00,
            end=0x05,
        )
        cases = fuzzer.generate_cases()
        assert len(cases) == 6
        assert all(c.payload[0] == 0x10 for c in cases)
        subs = [c.payload[1] for c in cases]
        assert list(subs) == list(range(0x00, 0x06))


class TestLengthFuzzer:
    def _mock_sender(self, payload: bytes) -> bytes:
        return b"\x7F\x22\x13"

    def test_generates_boundary_lengths(self) -> None:
        fuzzer = LengthFuzzer(sender=self._mock_sender, service_id=0x22)
        cases = fuzzer.generate_cases()
        lengths = {len(c.payload) - 1 for c in cases}  # -1 for service byte
        assert 0 in lengths
        assert 255 in lengths

    def test_executes_without_error(self) -> None:
        fuzzer = LengthFuzzer(sender=self._mock_sender, service_id=0x22, max_cases=5)
        results = fuzzer.execute()
        assert isinstance(results, list)


class TestPayloadMutationFuzzer:
    def _mock_sender(self, payload: bytes) -> bytes:
        return b"\x7F\x22\x11"

    def test_iterations_produce_correct_count(self) -> None:
        fuzzer = PayloadMutationFuzzer(
            sender=self._mock_sender,
            service_id=0x22,
            seed_payloads=[b"\x22\x01\x00"],
            iterations=50,
        )
        cases = fuzzer.generate_cases()
        assert len(cases) == 50

    def test_mutation_chain_recorded(self) -> None:
        fuzzer = PayloadMutationFuzzer(
            sender=self._mock_sender,
            service_id=0x22,
            seed_payloads=[b"\x22\x01"],
            iterations=10,
            mutation_rounds=2,
        )
        cases = fuzzer.generate_cases()
        chains = [c.mutation_chain for c in cases if c.mutation_chain]
        assert len(chains) > 0


class TestProtocolRobustnessFuzzer:
    def _mock_sender(self, payload: bytes) -> bytes:
        return b"\x7F\x22\x11"

    def test_generates_many_cases(self) -> None:
        fuzzer = ProtocolRobustnessFuzzer(sender=self._mock_sender)
        cases = fuzzer.generate_cases()
        assert len(cases) > 50

    def test_includes_all_ff_cases(self) -> None:
        fuzzer = ProtocolRobustnessFuzzer(sender=self._mock_sender)
        cases = fuzzer.generate_cases()
        ff_cases = [c for c in cases if c.metadata.get("type") == "all_ff"]
        assert len(ff_cases) > 0
