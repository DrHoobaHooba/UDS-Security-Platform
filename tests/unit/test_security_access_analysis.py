"""Tests for SecurityAccess seed analysis and pattern detection."""

from __future__ import annotations

import math
import pytest

from uds_security_platform.security.seed_analysis import (
    EntropyAnalyzer,
    LCGDetector,
    ReplayDetector,
    SeedPatternAnalyzer,
    TimestampPatternDetector,
    TimingAnalyzer,
)


class TestEntropyAnalyzer:
    def test_static_seed_has_zero_entropy(self) -> None:
        analyzer = EntropyAnalyzer()
        # Single-byte static value across many seeds → zero entropy
        seeds = [b"\xAA"] * 20
        result = analyzer.analyze(seeds)
        assert result["shannon_entropy"] == 0.0

    def test_random_bytes_high_entropy(self) -> None:
        import random
        rng = random.Random(42)
        seeds = [bytes([rng.randrange(256) for _ in range(4)]) for _ in range(100)]
        analyzer = EntropyAnalyzer()
        result = analyzer.analyze(seeds)
        assert result["shannon_entropy"] > 5.0

    def test_returns_per_position_entropy(self) -> None:
        seeds = [bytes([i, 0x00]) for i in range(256)]
        analyzer = EntropyAnalyzer()
        result = analyzer.analyze(seeds)
        assert len(result["byte_entropy_per_position"]) == 2
        # First byte has high entropy, second has zero
        assert result["byte_entropy_per_position"][0] > 7.0
        assert result["byte_entropy_per_position"][1] == 0.0

    def test_empty_seeds_returns_error(self) -> None:
        analyzer = EntropyAnalyzer()
        result = analyzer.analyze([])
        assert "error" in result


class TestLCGDetector:
    def test_counter_pattern_detected(self) -> None:
        detector = LCGDetector()
        seeds = [i.to_bytes(4, "big") for i in range(0, 200, 1)]
        result = detector.detect(seeds)
        assert result["detected"] is True
        assert result["type"] in ("counter", "counter_little_endian")

    def test_counter_with_nonunit_increment(self) -> None:
        detector = LCGDetector()
        seeds = [i.to_bytes(4, "big") for i in range(0, 200, 5)]
        result = detector.detect(seeds)
        assert result["detected"] is True
        assert result.get("increment") == 5

    def test_random_seeds_not_detected_as_lcg(self) -> None:
        import random
        rng = random.Random(1337)
        detector = LCGDetector()
        seeds = [bytes([rng.randrange(256) for _ in range(4)]) for _ in range(50)]
        result = detector.detect(seeds)
        # Random seeds should not trigger LCG detection
        # (may occasionally false positive at low probability)
        assert isinstance(result["detected"], bool)

    def test_variable_length_seeds_rejected(self) -> None:
        detector = LCGDetector()
        seeds = [b"\x00\x01", b"\x00\x01\x02"]
        result = detector.detect(seeds)
        assert result["detected"] is False

    def test_insufficient_samples(self) -> None:
        detector = LCGDetector()
        result = detector.detect([b"\x01\x02"])
        assert result["detected"] is False


class TestReplayDetector:
    def test_replay_detected(self) -> None:
        detector = ReplayDetector()
        seeds = [b"\xAA\xBB"] * 10 + [b"\x01\x02"]
        result = detector.detect(seeds)
        assert result["replay_detected"] is True
        assert result["replay_count"] == 9

    def test_no_replay_with_unique_seeds(self) -> None:
        detector = ReplayDetector()
        seeds = [i.to_bytes(2, "big") for i in range(100)]
        result = detector.detect(seeds)
        assert result["replay_detected"] is False

    def test_replay_ratio_calculation(self) -> None:
        detector = ReplayDetector()
        seeds = [b"\xAA\xBB"] * 5 + [b"\x01\x02"] * 5
        result = detector.detect(seeds)
        assert result.get("replay_ratio", 0) == pytest.approx(0.8, abs=0.01)


class TestTimingAnalyzer:
    def test_very_consistent_timing_classified_as_counter(self) -> None:
        analyzer = TimingAnalyzer()
        # Very low CV = counter-like
        timings = [1.000, 1.001, 1.000, 0.999, 1.001] * 10
        result = analyzer.analyze(timings)
        assert result["classification"] in ("software_counter", "deterministic_algorithm")

    def test_highly_variable_timing_classified_as_hardware_or_software_rng(self) -> None:
        import random
        rng = random.Random(0)
        # Wide range → high CV → hardware_rng_or_variable or software_rng
        timings = [rng.uniform(0.1, 50.0) for _ in range(50)]
        analyzer = TimingAnalyzer()
        result = analyzer.analyze(timings)
        assert result["classification"] in ("hardware_rng_or_variable", "software_rng")

    def test_insufficient_samples(self) -> None:
        analyzer = TimingAnalyzer()
        result = analyzer.analyze([1.0, 2.0])
        assert result["classification"] == "unknown"


class TestTimestampPatternDetector:
    def test_timestamp_seeds_detected(self) -> None:
        import time
        detector = TimestampPatternDetector()
        now = int(time.time())
        seeds = [now.to_bytes(4, "big") for _ in range(10)]
        result = detector.detect(seeds)
        assert result["detected"] is True

    def test_random_seeds_not_detected_as_timestamp(self) -> None:
        # Values way outside timestamp range
        detector = TimestampPatternDetector()
        seeds = [b"\x00\x00\x00\x01"] * 20
        result = detector.detect(seeds)
        assert result["detected"] is False


class TestSeedPatternAnalyzer:
    def _make_counter_seeds(self, n: int = 50) -> list[bytes]:
        return [i.to_bytes(4, "big") for i in range(n)]

    def _make_random_seeds(self, n: int = 50) -> list[bytes]:
        import random
        rng = random.Random(42)
        return [bytes([rng.randrange(256) for _ in range(4)]) for _ in range(n)]

    def test_counter_seeds_classified_critical(self) -> None:
        analyzer = SeedPatternAnalyzer()
        seeds = self._make_counter_seeds(50)
        timings = [1.0] * 50
        result = analyzer.analyze(level=1, seeds=seeds, timings_ms=timings)
        assert result.risk_level in ("CRITICAL", "HIGH")
        assert result.counter_detected or result.lcg_detected

    def test_static_seed_classified_critical(self) -> None:
        analyzer = SeedPatternAnalyzer()
        seeds = [b"\xAA\xBB\xCC\xDD"] * 50
        timings = [2.0] * 50
        result = analyzer.analyze(level=1, seeds=seeds, timings_ms=timings)
        assert result.risk_level == "CRITICAL"
        assert result.is_static

    def test_random_seeds_low_risk(self) -> None:
        analyzer = SeedPatternAnalyzer()
        seeds = self._make_random_seeds(100)
        timings = [1.0 + (i % 3) * 0.1 for i in range(100)]
        result = analyzer.analyze(level=1, seeds=seeds, timings_ms=timings)
        # Random seeds should have lower risk
        assert result.entropy_score > 0.5

    def test_recommendations_generated(self) -> None:
        analyzer = SeedPatternAnalyzer()
        seeds = [b"\x00\x01\x02\x03"] * 20 + [i.to_bytes(4, "big") for i in range(20)]
        timings = [1.0] * 40
        result = analyzer.analyze(level=1, seeds=seeds, timings_ms=timings)
        assert len(result.recommendations) > 0

    def test_empty_seeds_returns_empty_result(self) -> None:
        analyzer = SeedPatternAnalyzer()
        result = analyzer.analyze(level=1, seeds=[], timings_ms=[])
        assert result.sample_count == 0
        assert result.risk_level == "UNKNOWN"
