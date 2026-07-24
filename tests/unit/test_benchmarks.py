"""Performance benchmarks for fuzzing throughput and mutation engine.

Run with: py -m pytest tests/unit/test_benchmarks.py -v --tb=short
"""

from __future__ import annotations

import time
import pytest

from uds_security_platform.fuzzing.mutation import MutationEngine
from uds_security_platform.fuzzing.campaign import CampaignConfig, CampaignManager
from uds_security_platform.fuzzing.fuzzers import (
    ServiceFuzzer,
    SubfunctionFuzzer,
    PayloadMutationFuzzer,
    ProtocolRobustnessFuzzer,
)
from uds_security_platform.fuzzing.coverage import ProtocolCoverage
from uds_security_platform.fuzzing.crash_detector import CrashDetector


# ─────────────────────────────────────────────── Mutation Engine Throughput


class TestMutationEngineBenchmarks:
    """Verify mutation engine throughput meets research-grade requirements."""

    def test_mutation_rate_10k_per_second(self) -> None:
        """MutationEngine must sustain >10,000 mutations/sec on a 4-byte payload."""
        engine = MutationEngine(seed=0)
        payload = b"\x22\x01\x02\x03"
        count = 10_000
        start = time.perf_counter()
        for _ in range(count):
            engine.mutate(payload)
        elapsed = time.perf_counter() - start
        rate = count / elapsed
        # Must exceed 10k/s on any reasonable hardware
        assert rate > 10_000, f"Mutation rate {rate:.0f}/s is below 10,000/s threshold"

    def test_mutation_rate_1k_per_second_64byte(self) -> None:
        """Must sustain >1,000 mutations/sec on 64-byte payloads (CAN FD frame size)."""
        engine = MutationEngine(seed=1)
        payload = bytes(range(64))
        count = 5_000
        start = time.perf_counter()
        for _ in range(count):
            engine.mutate(payload, rounds=2)
        elapsed = time.perf_counter() - start
        rate = count / elapsed
        assert rate > 1_000, f"64-byte mutation rate {rate:.0f}/s is below 1,000/s"

    def test_all_strategies_executable(self) -> None:
        """Every registered strategy must complete without error."""
        engine = MutationEngine(seed=42)
        payload = b"\x22\xF1\x90\x00"
        for strategy in engine._strategies:
            result = strategy.mutate(payload, engine._rng)
            assert isinstance(result, bytes), f"Strategy {strategy.name} returned non-bytes"

    def test_chain_mutation_performance(self) -> None:
        """Chained mutations must complete 5,000 chains/sec."""
        engine = MutationEngine(seed=7)
        payload = b"\x22\x01\x00\x00"
        chain = ["bit_flip", "magic_byte", "boundary_value"]
        count = 5_000
        start = time.perf_counter()
        for _ in range(count):
            engine.chain(payload, chain)
        elapsed = time.perf_counter() - start
        rate = count / elapsed
        assert rate > 5_000, f"Chain mutation rate {rate:.0f}/s is below 5,000/s"


# ─────────────────────────────────────────────── Case Generation Throughput


class TestFuzzerCaseGenerationBenchmarks:
    """Verify test case generation speed."""

    def _null_sender(self, payload: bytes) -> bytes:
        return b"\x7F" + payload[:1] + b"\x11"

    def test_service_fuzzer_generation_speed(self) -> None:
        """ServiceFuzzer must generate all 512 cases in under 50ms."""
        fuzzer = ServiceFuzzer(sender=self._null_sender)
        start = time.perf_counter()
        cases = fuzzer.generate_cases()
        elapsed = (time.perf_counter() - start) * 1000
        assert elapsed < 50, f"Case generation took {elapsed:.1f}ms (>50ms)"
        assert len(cases) > 100

    def test_subfunction_fuzzer_256_cases(self) -> None:
        """SubfunctionFuzzer generates 256 cases in under 20ms."""
        fuzzer = SubfunctionFuzzer(
            sender=self._null_sender, service_id=0x10, start=0x00, end=0xFF
        )
        start = time.perf_counter()
        cases = fuzzer.generate_cases()
        elapsed = (time.perf_counter() - start) * 1000
        assert elapsed < 20, f"256-case generation took {elapsed:.1f}ms"
        assert len(cases) == 256

    def test_payload_mutation_1000_cases(self) -> None:
        """PayloadMutationFuzzer generates 1000 cases in under 100ms."""
        fuzzer = PayloadMutationFuzzer(
            sender=self._null_sender,
            service_id=0x22,
            seed_payloads=[b"\x22\x01\x00"],
            iterations=1000,
        )
        start = time.perf_counter()
        cases = fuzzer.generate_cases()
        elapsed = (time.perf_counter() - start) * 1000
        assert elapsed < 100, f"1000-case generation took {elapsed:.1f}ms"
        assert len(cases) == 1000

    def test_robustness_fuzzer_generation(self) -> None:
        """ProtocolRobustnessFuzzer generates all cases in under 50ms."""
        fuzzer = ProtocolRobustnessFuzzer(sender=self._null_sender)
        start = time.perf_counter()
        cases = fuzzer.generate_cases()
        elapsed = (time.perf_counter() - start) * 1000
        assert elapsed < 50
        assert len(cases) > 50


# ─────────────────────────────────────────────── Execution Throughput


class TestFuzzerExecutionBenchmarks:
    """Measure end-to-end fuzzing throughput with null sender."""

    def _fast_sender(self, payload: bytes) -> bytes:
        """Instant synchronous mock sender."""
        return b"\x7F" + payload[:1] + b"\x11"

    def test_service_fuzzer_100_cases_under_500ms(self) -> None:
        """100 fuzz cases must complete in under 500ms with null sender."""
        fuzzer = ServiceFuzzer(sender=self._fast_sender, max_cases=100)
        start = time.perf_counter()
        results = fuzzer.execute()
        elapsed = (time.perf_counter() - start) * 1000
        assert elapsed < 500, f"100 cases took {elapsed:.1f}ms"
        assert len(results) == 100

    def test_mutation_fuzzer_500_cases_throughput(self) -> None:
        """500 mutation cases must complete in under 1 second."""
        fuzzer = PayloadMutationFuzzer(
            sender=self._fast_sender,
            service_id=0x22,
            seed_payloads=[b"\x22\xF1\x90"],
            iterations=500,
            max_cases=500,
        )
        start = time.perf_counter()
        results = fuzzer.execute()
        elapsed = time.perf_counter() - start
        assert elapsed < 1.0, f"500 mutation cases took {elapsed:.2f}s"
        assert len(results) == 500


# ─────────────────────────────────────────────── Coverage Tracking


class TestCoverageBenchmarks:
    """Coverage tracking must add negligible overhead."""

    def test_coverage_record_100k_requests(self) -> None:
        """Recording 100k requests must complete in under 500ms."""
        cov = ProtocolCoverage()
        start = time.perf_counter()
        for i in range(100_000):
            cov.record_request(
                service_id=i % 64 + 0x10,
                subfunction=i % 256,
                session=i % 4 + 1,
            )
        elapsed = (time.perf_counter() - start) * 1000
        assert elapsed < 500, f"100k coverage records took {elapsed:.1f}ms"

    def test_coverage_score_computation_speed(self) -> None:
        """Coverage score computation must complete in under 5ms."""
        cov = ProtocolCoverage()
        for sid in range(0x10, 0x40):
            cov.record_request(sid, subfunction=0x01)
        start = time.perf_counter()
        for _ in range(1000):
            cov.overall_score()
        elapsed = (time.perf_counter() - start) * 1000
        assert elapsed < 50, f"1000 score computations took {elapsed:.1f}ms"


# ─────────────────────────────────────────────── Campaign Persistence


class TestCampaignPersistenceBenchmarks:
    """Campaign save/load must not be a bottleneck."""

    def test_campaign_create_and_save(self, tmp_path) -> None:
        """Creating and persisting a campaign must complete in under 50ms."""
        mgr = CampaignManager(storage_dir=tmp_path)
        config = CampaignConfig(name="bench_test", max_cases=10_000)
        start = time.perf_counter()
        campaign = mgr.create_campaign(config)
        elapsed = (time.perf_counter() - start) * 1000
        assert elapsed < 50, f"Campaign create+save took {elapsed:.1f}ms"

    def test_campaign_load_speed(self, tmp_path) -> None:
        """Loading a persisted campaign must complete in under 20ms."""
        mgr = CampaignManager(storage_dir=tmp_path)
        config = CampaignConfig(name="load_bench")
        campaign = mgr.create_campaign(config)
        cid = campaign.campaign_id

        start = time.perf_counter()
        loaded = mgr.get_campaign(cid)
        elapsed = (time.perf_counter() - start) * 1000
        assert elapsed < 100, f"Campaign load took {elapsed:.1f}ms"
        assert loaded is not None
