"""SecurityAccess seed pattern analysis: LCG detection, timing analysis, entropy."""

from __future__ import annotations

import math
import statistics
from dataclasses import dataclass, field
from typing import Any


@dataclass
class SeedAnalysisResult:
    """Result of comprehensive seed analysis."""

    level: int
    sample_count: int
    unique_count: int
    duplicate_ratio: float

    # Entropy
    shannon_entropy: float
    byte_entropy_per_position: list[float]
    entropy_score: float  # 0.0 (terrible) to 1.0 (excellent)

    # Pattern detection
    is_static: bool
    is_monotonic_increasing: bool
    is_monotonic_decreasing: bool
    lcg_detected: bool
    lcg_params: dict[str, Any]
    counter_detected: bool
    timestamp_detected: bool
    replay_detected: bool

    # Timing analysis
    timing_mean_ms: float
    timing_stddev_ms: float
    timing_cv: float  # Coefficient of variation
    timing_jitter_classification: str  # "hardware_rng" | "software_counter" | "mixed" | "unknown"

    # Risk assessment
    risk_level: str  # CRITICAL / HIGH / MEDIUM / LOW
    risk_factors: list[str]
    recommendations: list[str]


class EntropyAnalyzer:
    """Shannon entropy and byte-distribution analysis for seed bytes."""

    def analyze(self, seeds: list[bytes]) -> dict[str, Any]:
        if not seeds:
            return {"error": "no_samples"}

        # Flatten all bytes
        all_bytes = [b for seed in seeds for b in seed]
        freq: dict[int, int] = {}
        for b in all_bytes:
            freq[b] = freq.get(b, 0) + 1

        total = len(all_bytes)
        shannon = -sum((c / total) * math.log2(c / total) for c in freq.values())

        # Maximum possible entropy for byte values: log2(256) = 8.0
        normalized = shannon / 8.0

        # Per-position entropy
        max_len = max(len(s) for s in seeds)
        pos_entropy = []
        for pos in range(max_len):
            pos_bytes = [s[pos] for s in seeds if len(s) > pos]
            if len(pos_bytes) < 2:
                pos_entropy.append(0.0)
                continue
            pf: dict[int, int] = {}
            for b in pos_bytes:
                pf[b] = pf.get(b, 0) + 1
            pt = len(pos_bytes)
            e = -sum((c / pt) * math.log2(c / pt) for c in pf.values())
            pos_entropy.append(round(e, 4))

        return {
            "shannon_entropy": round(shannon, 4),
            "normalized_entropy": round(normalized, 4),
            "byte_entropy_per_position": pos_entropy,
            "unique_byte_count": len(freq),
        }


class LCGDetector:
    """Detect Linear Congruential Generator (LCG) patterns in seed sequences.

    LCGs follow: X(n+1) = (a * X(n) + c) mod m

    Detection approach:
    1. Convert seeds to integer sequences
    2. Check if differences between consecutive values are constant (simple counter)
    3. Try to recover LCG parameters from 3-4 consecutive values
    """

    def detect(self, seeds: list[bytes]) -> dict[str, Any]:
        if len(seeds) < 4:
            return {"detected": False, "reason": "insufficient_samples"}

        # Ensure uniform length
        lengths = {len(s) for s in seeds}
        if len(lengths) > 1:
            return {"detected": False, "reason": "variable_length_seeds"}

        seed_len = next(iter(lengths))
        if seed_len > 8:
            return {"detected": False, "reason": "seed_too_long_for_lcg_check"}

        integers = [int.from_bytes(s, "big") for s in seeds]
        modulus = 2 ** (seed_len * 8)

        # Counter detection: differences are all equal
        diffs = [(integers[i+1] - integers[i]) % modulus for i in range(len(integers) - 1)]
        if len(set(diffs)) == 1:
            return {
                "detected": True,
                "type": "counter",
                "increment": diffs[0],
                "modulus": modulus,
                "confidence": 1.0,
            }

        # Alternating counter (little-endian vs big-endian confusion sometimes)
        le_integers = [int.from_bytes(s, "little") for s in seeds]
        le_diffs = [(le_integers[i+1] - le_integers[i]) % modulus for i in range(len(le_integers) - 1)]
        if len(set(le_diffs)) == 1:
            return {
                "detected": True,
                "type": "counter_little_endian",
                "increment": le_diffs[0],
                "modulus": modulus,
                "confidence": 0.95,
            }

        # LCG parameter recovery using 4 consecutive values
        # X2 = a*X1 + c (mod m)
        # X3 = a*X2 + c (mod m)
        # X3 - X2 = a*(X2 - X1) (mod m)
        # a = (X3 - X2) * modinverse(X2 - X1, m) (mod m)
        lcg_matches = 0
        params: dict[str, Any] = {}

        for start in range(len(integers) - 3):
            x0, x1, x2, x3 = integers[start:start+4]
            diff1 = (x1 - x0) % modulus
            diff2 = (x2 - x1) % modulus

            if diff1 == 0:
                continue

            try:
                a = (diff2 * pow(diff1, -1, modulus)) % modulus
                c = (x1 - a * x0) % modulus

                # Verify against remaining values
                predicted = [(a * integers[i] + c) % modulus for i in range(start, len(integers) - 1)]
                actual = integers[start+1:]

                matches = sum(1 for p, ac in zip(predicted, actual) if p == ac)
                confidence = matches / max(1, len(actual))

                if confidence > 0.8 and matches > 2:
                    lcg_matches += 1
                    params = {"a": a, "c": c, "modulus": modulus, "confidence": confidence}
            except (ValueError, TypeError):
                continue

        if lcg_matches > 0:
            return {
                "detected": True,
                "type": "lcg",
                **params,
            }

        return {"detected": False}


class TimingAnalyzer:
    """Analyze response timing to classify RNG type."""

    def analyze(self, timings_ms: list[float]) -> dict[str, Any]:
        if len(timings_ms) < 3:
            return {"classification": "unknown", "reason": "insufficient_samples"}

        mean = statistics.mean(timings_ms)
        stddev = statistics.pstdev(timings_ms)
        cv = stddev / max(mean, 0.001)

        # Hardware RNG: very consistent timing (deterministic hardware operation)
        # Software counter/PRNG: slightly variable due to interrupt/OS scheduling
        # Timestamp-based: consistent but slightly longer (datetime operations)
        classification: str
        if cv < 0.05:
            classification = "software_counter"  # Too consistent = likely counter
        elif cv < 0.20:
            classification = "deterministic_algorithm"  # Consistent but not trivially so
        elif cv < 0.50:
            classification = "software_rng"
        else:
            classification = "hardware_rng_or_variable"

        return {
            "mean_ms": round(mean, 4),
            "stddev_ms": round(stddev, 4),
            "min_ms": round(min(timings_ms), 4),
            "max_ms": round(max(timings_ms), 4),
            "cv": round(cv, 4),
            "classification": classification,
        }


class ReplayDetector:
    """Detect seed replay: does ECU reissue identical seeds?"""

    def detect(self, seeds: list[bytes]) -> dict[str, Any]:
        if not seeds:
            return {"replay_detected": False}

        seen: dict[bytes, list[int]] = {}
        for idx, seed in enumerate(seeds):
            if seed not in seen:
                seen[seed] = []
            seen[seed].append(idx)

        replays = {seed: positions for seed, positions in seen.items() if len(positions) > 1}

        if replays:
            return {
                "replay_detected": True,
                "replay_count": sum(len(p) - 1 for p in replays.values()),
                "unique_seeds": len(seen),
                "total_seeds": len(seeds),
                "replay_ratio": round(1.0 - len(seen) / len(seeds), 4),
                "examples": [
                    {
                        "seed_hex": seed.hex().upper(),
                        "positions": positions[:5],
                    }
                    for seed, positions in list(replays.items())[:3]
                ],
            }

        return {
            "replay_detected": False,
            "unique_seeds": len(seen),
            "total_seeds": len(seeds),
        }


class TimestampPatternDetector:
    """Detect if seeds embed Unix timestamps or other time-based patterns."""

    def detect(self, seeds: list[bytes]) -> dict[str, Any]:
        if len(seeds) < 5:
            return {"detected": False}

        # Look for 4-byte substrings that look like reasonable Unix timestamps
        # (between year 2000 and year 2040: 946684800 – 2208988800)
        TIMESTAMP_MIN = 946_684_800
        TIMESTAMP_MAX = 2_208_988_800

        potential_timestamps: list[dict[str, Any]] = []
        for seed in seeds[:20]:  # Sample first 20 seeds
            for width in [4]:
                for start in range(max(0, len(seed) - width + 1)):
                    chunk = seed[start:start + width]
                    if len(chunk) < width:
                        continue
                    val_be = int.from_bytes(chunk, "big")
                    val_le = int.from_bytes(chunk, "little")
                    for val, endian in [(val_be, "big"), (val_le, "little")]:
                        if TIMESTAMP_MIN <= val <= TIMESTAMP_MAX:
                            potential_timestamps.append({
                                "offset": start,
                                "endian": endian,
                                "value": val,
                            })

        if len(potential_timestamps) >= len(seeds) // 2:
            return {"detected": True, "evidence": potential_timestamps[:3]}

        return {"detected": False}


class SeedPatternAnalyzer:
    """Comprehensive seed analysis orchestrator."""

    def __init__(self) -> None:
        self._entropy = EntropyAnalyzer()
        self._lcg = LCGDetector()
        self._timing = TimingAnalyzer()
        self._replay = ReplayDetector()
        self._timestamp = TimestampPatternDetector()

    def analyze(
        self,
        level: int,
        seeds: list[bytes],
        timings_ms: list[float],
    ) -> SeedAnalysisResult:
        """Run full analysis and produce structured result."""
        if not seeds:
            return self._empty_result(level)

        unique_seeds = list(dict.fromkeys(seeds))
        dup_ratio = round(1.0 - len(unique_seeds) / len(seeds), 4)

        entropy_data = self._entropy.analyze(seeds)
        lcg_data = self._lcg.detect(seeds)
        timing_data = self._timing.analyze(timings_ms) if timings_ms else {}
        replay_data = self._replay.detect(seeds)
        ts_data = self._timestamp.detect(seeds)

        shannon = entropy_data.get("shannon_entropy", 0.0)
        normalized_entropy = entropy_data.get("normalized_entropy", 0.0)

        # Compute entropy score (0.0–1.0)
        entropy_score = round(normalized_entropy, 4)

        # Detect patterns
        is_static = dup_ratio > 0.9
        nums = [int.from_bytes(s, "big") for s in unique_seeds if s]
        is_mono_inc = all(b > a for a, b in zip(nums, nums[1:])) if len(nums) > 1 else False
        is_mono_dec = all(b < a for a, b in zip(nums, nums[1:])) if len(nums) > 1 else False

        # Risk assessment
        risk_factors: list[str] = []
        if is_static:
            risk_factors.append("STATIC_SEED: ECU returns identical seeds")
        if dup_ratio > 0.3:
            risk_factors.append(f"HIGH_DUPLICATE_RATIO: {dup_ratio:.1%} of seeds are duplicates")
        if entropy_score < 0.5:
            risk_factors.append(f"LOW_ENTROPY: Shannon entropy {shannon:.2f} bits (expected ≥4.0)")
        if lcg_data.get("detected"):
            risk_factors.append(f"LCG_PATTERN: {lcg_data.get('type', 'unknown')} detected with confidence {lcg_data.get('confidence', 0):.0%}")
        if replay_data.get("replay_detected"):
            risk_factors.append(f"SEED_REPLAY: {replay_data.get('replay_count', 0)} replayed seeds")
        if ts_data.get("detected"):
            risk_factors.append("TIMESTAMP_SEED: Seed appears to embed current timestamp")
        if is_mono_inc or is_mono_dec:
            risk_factors.append("MONOTONIC_COUNTER: Seed increments/decrements monotonically")

        risk_level = self._compute_risk(risk_factors, entropy_score)
        recommendations = self._build_recommendations(risk_factors, entropy_score)

        return SeedAnalysisResult(
            level=level,
            sample_count=len(seeds),
            unique_count=len(unique_seeds),
            duplicate_ratio=dup_ratio,
            shannon_entropy=shannon,
            byte_entropy_per_position=entropy_data.get("byte_entropy_per_position", []),
            entropy_score=entropy_score,
            is_static=is_static,
            is_monotonic_increasing=is_mono_inc,
            is_monotonic_decreasing=is_mono_dec,
            lcg_detected=lcg_data.get("detected", False),
            lcg_params=lcg_data if lcg_data.get("detected") else {},
            counter_detected=lcg_data.get("type") in ("counter", "counter_little_endian"),
            timestamp_detected=ts_data.get("detected", False),
            replay_detected=replay_data.get("replay_detected", False),
            timing_mean_ms=timing_data.get("mean_ms", 0.0),
            timing_stddev_ms=timing_data.get("stddev_ms", 0.0),
            timing_cv=timing_data.get("cv", 0.0),
            timing_jitter_classification=timing_data.get("classification", "unknown"),
            risk_level=risk_level,
            risk_factors=risk_factors,
            recommendations=recommendations,
        )

    def _empty_result(self, level: int) -> SeedAnalysisResult:
        return SeedAnalysisResult(
            level=level, sample_count=0, unique_count=0, duplicate_ratio=0.0,
            shannon_entropy=0.0, byte_entropy_per_position=[], entropy_score=0.0,
            is_static=False, is_monotonic_increasing=False, is_monotonic_decreasing=False,
            lcg_detected=False, lcg_params={}, counter_detected=False,
            timestamp_detected=False, replay_detected=False,
            timing_mean_ms=0.0, timing_stddev_ms=0.0, timing_cv=0.0,
            timing_jitter_classification="unknown",
            risk_level="UNKNOWN", risk_factors=[], recommendations=[],
        )

    def _compute_risk(self, factors: list[str], entropy_score: float) -> str:
        critical_keywords = {"STATIC_SEED", "LCG_PATTERN", "SEED_REPLAY", "TIMESTAMP_SEED"}
        high_keywords = {"HIGH_DUPLICATE_RATIO", "MONOTONIC_COUNTER"}

        for f in factors:
            for kw in critical_keywords:
                if kw in f:
                    return "CRITICAL"

        for f in factors:
            for kw in high_keywords:
                if kw in f:
                    return "HIGH"

        if entropy_score < 0.5:
            return "HIGH"
        if entropy_score < 0.7:
            return "MEDIUM"

        return "LOW" if factors else "INFO"

    def _build_recommendations(self, factors: list[str], entropy_score: float) -> list[str]:
        recs: list[str] = []
        if any("STATIC" in f for f in factors):
            recs.append("Replace static seed with CSPRNG (e.g., hardware RNG from MCU TRNG peripheral)")
        if any("LCG" in f for f in factors):
            recs.append("Replace LCG with cryptographically secure PRNG (ChaCha20, AES-CTR, or hardware RNG)")
        if any("COUNTER" in f for f in factors):
            recs.append("Counter-based seeds are trivially predictable — use CSPRNG with at least 4 bytes of entropy")
        if any("REPLAY" in f for f in factors):
            recs.append("Implement nonce/counter to prevent seed replay; ensure seeds are not reused across sessions")
        if any("TIMESTAMP" in f for f in factors):
            recs.append("Timestamp-based seeds leak timing information; combine with CSPRNG output")
        if entropy_score < 0.6:
            recs.append(f"Increase seed length and entropy source quality (current normalized entropy: {entropy_score:.0%})")
        if not recs:
            recs.append("Seed generation appears adequate — continue monitoring for pattern drift")
        return recs
