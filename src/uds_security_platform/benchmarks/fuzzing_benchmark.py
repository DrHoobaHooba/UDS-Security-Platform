"""Performance benchmarks and throughput measurement for fuzzing campaigns.

Run with: pytest tests/benchmarks/ -v --benchmark-only
or standalone: python -m uds_security_platform.benchmarks.fuzzing_benchmark
"""

from __future__ import annotations

import statistics
import time
from dataclasses import dataclass, field
from typing import Any

from uds_security_platform.fuzzing.mutation import MutationEngine, MutationStrategy
from uds_security_platform.fuzzing.campaign import CampaignConfig, FuzzResult
from uds_security_platform.fuzzing.coverage import ProtocolCoverage


@dataclass
class BenchmarkResult:
    """Result of a single benchmark measurement."""

    name: str
    iterations: int
    total_s: float
    mean_us: float
    stddev_us: float
    ops_per_second: float
    metadata: dict[str, Any] = field(default_factory=dict)

    def summary(self) -> str:
        return (
            f"{self.name:<45} "
            f"{self.ops_per_second:>10.0f} ops/s  "
            f"mean={self.mean_us:.1f}µs  "
            f"stddev={self.stddev_us:.1f}µs"
        )


def _bench(name: str, fn: Any, iterations: int = 10_000) -> BenchmarkResult:
    """Run a benchmark and collect timing samples."""
    # Warm up
    for _ in range(min(100, iterations // 10)):
        fn()

    samples: list[float] = []
    total_start = time.perf_counter()

    for _ in range(iterations):
        t0 = time.perf_counter()
        fn()
        t1 = time.perf_counter()
        samples.append((t1 - t0) * 1_000_000)  # microseconds

    total_s = time.perf_counter() - total_start
    mean = statistics.mean(samples)
    stddev = statistics.pstdev(samples)

    return BenchmarkResult(
        name=name,
        iterations=iterations,
        total_s=total_s,
        mean_us=mean,
        stddev_us=stddev,
        ops_per_second=iterations / max(total_s, 1e-9),
    )


class MutationEngineBenchmark:
    """Benchmark mutation engine strategy throughput."""

    def __init__(self) -> None:
        self.engine = MutationEngine(seed=42, adaptive=False)
        self.payload_4 = b"\x22\x01\xF1\x90"
        self.payload_64 = bytes(range(64))
        self.payload_256 = bytes(range(256))

    def run_all(self) -> list[BenchmarkResult]:
        results = []

        results.append(_bench(
            "MutationEngine.mutate (4-byte payload, 1 round)",
            lambda: self.engine.mutate(self.payload_4, rounds=1),
        ))
        results.append(_bench(
            "MutationEngine.mutate (64-byte payload, 1 round)",
            lambda: self.engine.mutate(self.payload_64, rounds=1),
        ))
        results.append(_bench(
            "MutationEngine.mutate (256-byte payload, 1 round)",
            lambda: self.engine.mutate(self.payload_256, rounds=1),
        ))
        results.append(_bench(
            "MutationEngine.mutate (4-byte payload, 5 rounds)",
            lambda: self.engine.mutate(self.payload_4, rounds=5),
        ))

        # Individual strategy benchmarks
        for strategy in self.engine._strategies:
            import random
            rng = random.Random(0)
            s = strategy
            results.append(_bench(
                f"  Strategy: {s.name:<30}",
                lambda s=s, rng=rng: s.mutate(self.payload_4, rng),
                iterations=50_000,
            ))

        return results


class CoverageBenchmark:
    """Benchmark protocol coverage tracking."""

    def run_all(self) -> list[BenchmarkResult]:
        results = []

        cov = ProtocolCoverage()
        results.append(_bench(
            "ProtocolCoverage.record_request",
            lambda: cov.record_request(0x22, subfunction=0x01, session=0x03),
        ))

        cov_full = ProtocolCoverage()
        for sid in range(0x10, 0x40):
            for sub in range(0x00, 0x20):
                cov_full.record_request(sid, subfunction=sub, session=0x03)

        results.append(_bench(
            "ProtocolCoverage.overall_score (full coverage)",
            lambda: cov_full.overall_score(),
        ))
        results.append(_bench(
            "ProtocolCoverage.service_coverage_ratio",
            lambda: cov_full.service_coverage_ratio(),
        ))
        results.append(_bench(
            "ProtocolCoverage.to_dict",
            lambda: cov_full.to_dict(),
            iterations=1_000,
        ))

        return results


class FuzzerThroughputBenchmark:
    """Benchmark end-to-end fuzzer case generation throughput."""

    def run_all(self) -> list[BenchmarkResult]:
        from uds_security_platform.fuzzing.fuzzers import (
            ServiceFuzzer,
            SubfunctionFuzzer,
            LengthFuzzer,
            PayloadMutationFuzzer,
        )

        results = []

        def null_sender(p: bytes) -> bytes:
            return b"\x7F" + p[:1] + b"\x11"

        sf = ServiceFuzzer(sender=null_sender)
        results.append(_bench(
            "ServiceFuzzer.generate_cases (full range)",
            lambda: sf.generate_cases(),
            iterations=1_000,
        ))

        subfn = SubfunctionFuzzer(sender=null_sender, service_id=0x10, start=0x00, end=0xFF)
        results.append(_bench(
            "SubfunctionFuzzer.generate_cases (256 subfunctions)",
            lambda: subfn.generate_cases(),
            iterations=1_000,
        ))

        lf = LengthFuzzer(sender=null_sender, service_id=0x22)
        results.append(_bench(
            "LengthFuzzer.generate_cases",
            lambda: lf.generate_cases(),
            iterations=5_000,
        ))

        pmf = PayloadMutationFuzzer(
            sender=null_sender,
            service_id=0x22,
            seed_payloads=[b"\x22\x01\xF1\x90"],
            iterations=1000,
        )
        results.append(_bench(
            "PayloadMutationFuzzer.generate_cases (1000 cases)",
            lambda: pmf.generate_cases(),
            iterations=100,
        ))

        return results


def run_all_benchmarks() -> None:
    """Run all benchmarks and print a formatted report."""
    print("\n" + "=" * 80)
    print("UDS Security Platform — Performance Benchmark Report")
    print("=" * 80)

    all_results: list[BenchmarkResult] = []

    print("\n### Mutation Engine ###")
    bench = MutationEngineBenchmark()
    for r in bench.run_all():
        print(r.summary())
        all_results.append(r)

    print("\n### Protocol Coverage ###")
    bench2 = CoverageBenchmark()
    for r in bench2.run_all():
        print(r.summary())
        all_results.append(r)

    print("\n### Fuzzer Throughput ###")
    bench3 = FuzzerThroughputBenchmark()
    for r in bench3.run_all():
        print(r.summary())
        all_results.append(r)

    print("\n" + "=" * 80)
    top_speed = max(all_results, key=lambda r: r.ops_per_second)
    print(f"Fastest: {top_speed.name.strip()} @ {top_speed.ops_per_second:,.0f} ops/s")
    print("=" * 80)


if __name__ == "__main__":
    run_all_benchmarks()
