"""SecurityAccess framework with plugin-based key calculation and orchestration."""

from __future__ import annotations

import asyncio
import inspect
import json
import math
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic, perf_counter
from typing import Any


@dataclass(frozen=True, slots=True)
class SecurityLevelProfile:
    """Security access level abstraction for UDS 0x27 service."""

    level: int
    seed_sub_function: int
    key_sub_function: int
    label: str

    @classmethod
    def from_level(cls, level: int, label: str | None = None) -> SecurityLevelProfile:
        """Create a validated profile from a numeric security level."""
        if not isinstance(level, int) or not 0x01 <= level <= 0x3F:
            raise ValueError(f"Invalid security level: {level}")

        return cls(
            level=level,
            seed_sub_function=(level * 2) - 1,
            key_sub_function=level * 2,
            label=label or f"Security Level {level}",
        )


@dataclass(slots=True)
class SeedCaptureRecord:
    """Seed capture record from a single SecurityAccess seed request."""

    level: int
    request_hex: str
    response_hex: str
    seed_hex: str | None
    status: str
    negative_response_code: int | None
    timing_ms: float
    captured_at: str


@dataclass(slots=True)
class SecurityUnlockAttempt:
    """Result of a key submission attempt for one security level."""

    level: int
    plugin_id: str
    seed_hex: str | None
    key_hex: str | None
    status: str
    negative_response_code: int | None
    timing_ms: float
    attempted_at: str


class KeyCalculationPluginInterface(ABC):
    """OEM-extensible plugin interface for seed-to-key computation."""

    plugin_id: str
    version: str = "1.0.0"

    def supports_level(self, profile: SecurityLevelProfile) -> bool:
        """Return True when plugin supports a given security profile."""
        return True

    @abstractmethod
    def calculate_key(self, seed: bytes, profile: SecurityLevelProfile, context: dict[str, Any]) -> bytes:
        """Calculate key bytes for a captured seed."""


class XorKeyCalculationPlugin(KeyCalculationPluginInterface):
    """Reference key plugin using XOR masking."""

    plugin_id = "xor.default"

    def __init__(self, mask: bytes = b"\xAA") -> None:
        self.mask = mask

    def calculate_key(self, seed: bytes, profile: SecurityLevelProfile, context: dict[str, Any]) -> bytes:
        repeated = self.mask * (len(seed) // len(self.mask) + 1)
        return bytes(s ^ m for s, m in zip(seed, repeated[: len(seed)]))


@dataclass(slots=True)
class KeyCalculationPluginRegistry:
    """Runtime registry for key calculation plugins."""

    plugins: dict[str, KeyCalculationPluginInterface] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if "xor.default" not in self.plugins:
            self.register(XorKeyCalculationPlugin())

    def register(self, plugin: KeyCalculationPluginInterface) -> None:
        """Register a plugin instance by plugin_id."""
        plugin_id = getattr(plugin, "plugin_id", None)
        if not plugin_id:
            raise ValueError("Key calculation plugin must define plugin_id")
        self.plugins[plugin_id] = plugin

    def get(self, plugin_id: str) -> KeyCalculationPluginInterface:
        """Resolve a plugin by ID or raise KeyError."""
        return self.plugins[plugin_id]

    def list_ids(self) -> list[str]:
        """List registered key plugin IDs."""
        return sorted(self.plugins.keys())


@dataclass(slots=True)
class SeedCaptureModule:
    """Capture and persistence module for SecurityAccess seed collection."""

    storage_path: Path
    records: list[SeedCaptureRecord] = field(default_factory=list)

    def load(self) -> None:
        """Load persisted capture records when available."""
        if not self.storage_path.exists():
            return

        payload = json.loads(self.storage_path.read_text(encoding="utf-8"))
        self.records = [SeedCaptureRecord(**item) for item in payload.get("records", [])]

    def save(self) -> None:
        """Persist capture records to disk."""
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "updated_at": datetime.now(UTC).isoformat(),
            "records": [asdict(record) for record in self.records],
        }
        self.storage_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def append(self, record: SeedCaptureRecord) -> None:
        """Append a record and persist state."""
        self.records.append(record)
        self.save()

    def get_records_for_level(self, level: int) -> list[SeedCaptureRecord]:
        """Return all captures for a specific security level."""
        return [item for item in self.records if item.level == level]

    def analyze_patterns(self, level: int) -> dict[str, Any]:
        """Analyze seed patterns for a given level."""
        level_records = self.get_records_for_level(level)
        seeds = [bytes.fromhex(item.seed_hex) for item in level_records if item.seed_hex]

        if not seeds:
            return {
                "samples": 0,
                "unique": 0,
                "duplicate_ratio": None,
                "average_length": None,
                "entropy_bits": None,
                "monotonic_increase": None,
            }

        unique = {seed for seed in seeds}
        lengths = [len(seed) for seed in seeds]

        all_bytes = [value for seed in seeds for value in seed]
        frequencies: dict[int, int] = {}
        for byte_value in all_bytes:
            frequencies[byte_value] = frequencies.get(byte_value, 0) + 1

        entropy = 0.0
        total_bytes = len(all_bytes)
        for count in frequencies.values():
            p = count / total_bytes
            entropy -= p * math.log2(p)

        monotonic = False
        if len(seeds) >= 2 and len({len(seed) for seed in seeds}) == 1:
            numeric = [int.from_bytes(seed, byteorder="big") for seed in seeds]
            monotonic = all(curr > prev for prev, curr in zip(numeric, numeric[1:]))

        return {
            "samples": len(seeds),
            "unique": len(unique),
            "duplicate_ratio": round(1.0 - (len(unique) / len(seeds)), 4),
            "average_length": round(sum(lengths) / len(lengths), 3),
            "entropy_bits": round(entropy, 4),
            "monotonic_increase": monotonic,
        }


class SecurityAccessAttackEngine:
    """Attack orchestration engine for SecurityAccess workflows."""

    def __init__(
        self,
        send_request: Any,
        seed_capture: SeedCaptureModule,
        plugin_registry: KeyCalculationPluginRegistry,
        requests_per_second: float = 0.0,
    ) -> None:
        self.send_request = send_request
        self.seed_capture = seed_capture
        self.plugin_registry = plugin_registry
        self.requests_per_second = requests_per_second

        self._rate_lock = asyncio.Lock()
        self._next_allowed = 0.0

    async def collect_seeds(self, profile: SecurityLevelProfile, sample_count: int) -> list[SeedCaptureRecord]:
        """Collect a number of seeds for one security level."""
        captures: list[SeedCaptureRecord] = []

        for _ in range(sample_count):
            await self._wait_for_rate_slot()

            request = bytes([0x27, profile.seed_sub_function])
            response, timing_ms = await self._send_timed(request)

            status, seed_hex, nrc = self._classify_seed_response(profile, response)
            record = SeedCaptureRecord(
                level=profile.level,
                request_hex=request.hex().upper(),
                response_hex=response.hex().upper(),
                seed_hex=seed_hex,
                status=status,
                negative_response_code=nrc,
                timing_ms=timing_ms,
                captured_at=datetime.now(UTC).isoformat(),
            )
            self.seed_capture.append(record)
            captures.append(record)

        return captures

    async def replay_seed_requests(self, profile: SecurityLevelProfile, replay_count: int) -> dict[str, Any]:
        """Replay seed requests and return timing/status summary."""
        captures = await self.collect_seeds(profile, replay_count)
        timings = [item.timing_ms for item in captures]

        return {
            "replay_count": replay_count,
            "timing": self._timing_summary(timings),
            "statuses": [item.status for item in captures],
        }

    async def run_unlock_attempts(
        self,
        profile: SecurityLevelProfile,
        plugin_id: str,
        attempts: int,
    ) -> list[SecurityUnlockAttempt]:
        """Run key calculation and key submission attempts."""
        plugin = self.plugin_registry.get(plugin_id)
        if not plugin.supports_level(profile):
            raise ValueError(f"Plugin {plugin_id} does not support level {profile.level}")

        results: list[SecurityUnlockAttempt] = []

        for index in range(attempts):
            await self._wait_for_rate_slot()

            seed_request = bytes([0x27, profile.seed_sub_function])
            seed_response, _ = await self._send_timed(seed_request)
            seed_status, seed_hex, nrc = self._classify_seed_response(profile, seed_response)

            if seed_status != "seed_captured" or seed_hex is None:
                results.append(
                    SecurityUnlockAttempt(
                        level=profile.level,
                        plugin_id=plugin_id,
                        seed_hex=seed_hex,
                        key_hex=None,
                        status="seed_unavailable",
                        negative_response_code=nrc,
                        timing_ms=0.0,
                        attempted_at=datetime.now(UTC).isoformat(),
                    )
                )
                continue

            seed_bytes = bytes.fromhex(seed_hex)
            key_bytes = plugin.calculate_key(seed_bytes, profile, {"attempt": index})

            key_request = bytes([0x27, profile.key_sub_function]) + key_bytes
            key_response, timing_ms = await self._send_timed(key_request)
            status, response_nrc = self._classify_key_response(key_response)

            results.append(
                SecurityUnlockAttempt(
                    level=profile.level,
                    plugin_id=plugin_id,
                    seed_hex=seed_hex,
                    key_hex=key_bytes.hex().upper(),
                    status=status,
                    negative_response_code=response_nrc,
                    timing_ms=timing_ms,
                    attempted_at=datetime.now(UTC).isoformat(),
                )
            )

        return results

    async def execute_campaign(
        self,
        levels: list[int],
        seed_samples_per_level: int,
        replay_per_level: int,
        unlock_attempts: int,
        plugin_id: str,
    ) -> dict[str, Any]:
        """Execute complete SecurityAccess campaign across levels."""
        level_results: dict[str, Any] = {}

        for level in levels:
            profile = SecurityLevelProfile.from_level(level)

            captures = await self.collect_seeds(profile, seed_samples_per_level)
            replay = await self.replay_seed_requests(profile, replay_per_level)
            pattern = self.seed_capture.analyze_patterns(level)
            unlocks = await self.run_unlock_attempts(profile, plugin_id, unlock_attempts)

            level_results[f"0x{level:02X}"] = {
                "profile": {
                    "level": profile.level,
                    "seed_sub_function": profile.seed_sub_function,
                    "key_sub_function": profile.key_sub_function,
                    "label": profile.label,
                },
                "seed_collection": {
                    "requested": seed_samples_per_level,
                    "captured": len(captures),
                    "timing": self._timing_summary([item.timing_ms for item in captures]),
                    "statuses": [item.status for item in captures],
                },
                "replay": replay,
                "pattern_analysis": pattern,
                "unlock_attempts": [asdict(item) for item in unlocks],
            }

        return {
            "levels": level_results,
            "plugin_ids": self.plugin_registry.list_ids(),
            "capture_record_count": len(self.seed_capture.records),
        }

    async def _wait_for_rate_slot(self) -> None:
        if self.requests_per_second <= 0:
            return

        interval = 1.0 / self.requests_per_second
        async with self._rate_lock:
            now = monotonic()
            wait = self._next_allowed - now
            if wait > 0:
                await asyncio.sleep(wait)
                now = monotonic()
            self._next_allowed = now + interval

    async def _send_timed(self, request: bytes) -> tuple[bytes, float]:
        started = perf_counter()
        response = self.send_request(request)
        if inspect.isawaitable(response):  # type: ignore[name-defined]
            response = await response
        elapsed_ms = round((perf_counter() - started) * 1000.0, 3)
        return response, elapsed_ms

    @staticmethod
    def _classify_seed_response(profile: SecurityLevelProfile, response: bytes) -> tuple[str, str | None, int | None]:
        if len(response) >= 3 and response[0] == 0x67 and response[1] == profile.seed_sub_function:
            return "seed_captured", response[2:].hex().upper(), None

        if len(response) >= 2 and response[0] == 0x67:
            # Accept reduced mock format where sub-function may be omitted.
            return "seed_captured", response[1:].hex().upper(), None

        if len(response) >= 3 and response[0] == 0x7F and response[1] == 0x27:
            return "negative_response", None, response[2]

        return "invalid_response", None, None

    @staticmethod
    def _classify_key_response(response: bytes) -> tuple[str, int | None]:
        if len(response) >= 2 and response[0] == 0x67:
            return "unlocked", None
        if len(response) >= 3 and response[0] == 0x7F and response[1] == 0x27:
            return "denied", response[2]
        return "invalid_response", None

    @staticmethod
    def _timing_summary(values: list[float]) -> dict[str, Any]:
        if not values:
            return {
                "samples": 0,
                "min_ms": None,
                "max_ms": None,
                "avg_ms": None,
            }

        return {
            "samples": len(values),
            "min_ms": round(min(values), 3),
            "max_ms": round(max(values), 3),
            "avg_ms": round(sum(values) / len(values), 3),
        }

