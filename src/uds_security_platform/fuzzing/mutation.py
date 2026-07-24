"""Advanced mutation engine with pluggable strategy architecture."""

from __future__ import annotations

import random
import struct
from abc import ABC, abstractmethod
from typing import Any


# Protocol-aware magic values for automotive/UDS contexts
UDS_MAGIC_BYTES: list[int] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x1F,
    0x22, 0x24, 0x27, 0x28, 0x2E, 0x2F, 0x31, 0x34, 0x36, 0x37, 0x3D, 0x3E,
    0x40, 0x41, 0x42, 0x43, 0x44,
    0x7E, 0x7F,
    0x80, 0x81, 0x82, 0x83,
    0xFE, 0xFF,
]

INTEGER_BOUNDARIES: list[int] = [
    0x0000, 0x0001, 0x007F, 0x0080, 0x00FF,
    0x0100, 0x01FF, 0x03FF, 0x07FF, 0x0FFF,
    0x1000, 0x1FFF, 0x3FFF, 0x7FFF, 0x8000,
    0xFFFE, 0xFFFF,
    0xFFFFFFFE, 0xFFFFFFFF,
]


class MutationStrategy(ABC):
    """Base class for all pluggable mutation strategies."""

    name: str = "base"
    weight: float = 1.0

    @abstractmethod
    def mutate(self, payload: bytes, rng: random.Random) -> bytes:
        """Apply mutation and return new payload."""


class BitFlipStrategy(MutationStrategy):
    """Flip a single random bit in the payload."""

    name = "bit_flip"
    weight = 2.0

    def mutate(self, payload: bytes, rng: random.Random) -> bytes:
        if not payload:
            return b"\x00"
        data = bytearray(payload)
        idx = rng.randrange(len(data))
        data[idx] ^= 1 << rng.randrange(8)
        return bytes(data)


class ByteFlipStrategy(MutationStrategy):
    """Flip all bits in one random byte."""

    name = "byte_flip"
    weight = 1.5

    def mutate(self, payload: bytes, rng: random.Random) -> bytes:
        if not payload:
            return b"\xFF"
        data = bytearray(payload)
        idx = rng.randrange(len(data))
        data[idx] ^= 0xFF
        return bytes(data)


class RandomByteStrategy(MutationStrategy):
    """Replace a random byte with a uniformly random value."""

    name = "random_byte"
    weight = 2.0

    def mutate(self, payload: bytes, rng: random.Random) -> bytes:
        if not payload:
            return bytes([rng.randrange(256)])
        data = bytearray(payload)
        idx = rng.randrange(len(data))
        data[idx] = rng.randrange(256)
        return bytes(data)


class InsertByteStrategy(MutationStrategy):
    """Insert a random byte at a random position."""

    name = "insert_byte"
    weight = 1.0

    def mutate(self, payload: bytes, rng: random.Random) -> bytes:
        data = bytearray(payload)
        idx = rng.randrange(len(data) + 1)
        data.insert(idx, rng.randrange(256))
        return bytes(data)


class DeleteByteStrategy(MutationStrategy):
    """Delete a random byte."""

    name = "delete_byte"
    weight = 1.0

    def mutate(self, payload: bytes, rng: random.Random) -> bytes:
        if len(payload) <= 1:
            return payload
        data = bytearray(payload)
        del data[rng.randrange(len(data))]
        return bytes(data)


class MagicByteStrategy(MutationStrategy):
    """Replace a byte with a UDS/CAN protocol magic value."""

    name = "magic_byte"
    weight = 3.0

    def mutate(self, payload: bytes, rng: random.Random) -> bytes:
        if not payload:
            return bytes([rng.choice(UDS_MAGIC_BYTES)])
        data = bytearray(payload)
        idx = rng.randrange(len(data))
        data[idx] = rng.choice(UDS_MAGIC_BYTES)
        return bytes(data)


class BoundaryValueStrategy(MutationStrategy):
    """Replace 1–4 consecutive bytes with integer boundary values."""

    name = "boundary_value"
    weight = 3.0

    def mutate(self, payload: bytes, rng: random.Random) -> bytes:
        if not payload:
            return b"\xFF\xFF"
        width = rng.choice([1, 2, 4])
        max_val = (1 << (width * 8)) - 1
        value = min(rng.choice(INTEGER_BOUNDARIES), max_val)
        value_bytes = value.to_bytes(width, byteorder=rng.choice(["big", "little"]))

        data = bytearray(payload)
        if len(data) >= width:
            idx = rng.randrange(len(data) - width + 1)
            data[idx : idx + width] = value_bytes
        else:
            data = bytearray(value_bytes[: len(data)])
        return bytes(data)


class LengthMutationStrategy(MutationStrategy):
    """Set a length field byte to an extreme value."""

    name = "length_mutation"
    weight = 2.5

    def mutate(self, payload: bytes, rng: random.Random) -> bytes:
        if len(payload) < 2:
            return payload + b"\xFF"
        data = bytearray(payload)
        # Target the second byte (common length/subfunction field)
        length_idx = rng.choice([1, min(2, len(data) - 1)])
        data[length_idx] = rng.choice([0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF])
        return bytes(data)


class DuplicateSliceStrategy(MutationStrategy):
    """Duplicate a random slice of payload (buffer overflow trigger)."""

    name = "duplicate_slice"
    weight = 1.5

    def mutate(self, payload: bytes, rng: random.Random) -> bytes:
        if not payload:
            return payload
        start = rng.randrange(len(payload))
        end = rng.randrange(start + 1, len(payload) + 1)
        return payload + payload[start:end]


class TruncateStrategy(MutationStrategy):
    """Truncate payload to a shorter length."""

    name = "truncate"
    weight = 2.0

    def mutate(self, payload: bytes, rng: random.Random) -> bytes:
        if len(payload) <= 1:
            return payload
        new_len = rng.randint(1, max(1, len(payload) - 1))
        return payload[:new_len]


class PaddingStrategy(MutationStrategy):
    """Extend payload with padding bytes."""

    name = "padding"
    weight = 1.0

    def mutate(self, payload: bytes, rng: random.Random) -> bytes:
        extra = rng.choice([1, 2, 4, 7, 8, 16, 32, 64])
        pad_byte = rng.choice([0x00, 0xAA, 0xFF, rng.randrange(256)])
        return payload + bytes([pad_byte] * extra)


class Int16Mutation(MutationStrategy):
    """Replace 2-byte field with integer boundary or random 16-bit value."""

    name = "int16_mutation"
    weight = 2.0

    def mutate(self, payload: bytes, rng: random.Random) -> bytes:
        if len(payload) < 2:
            return struct.pack(">H", rng.choice([0x0000, 0x7FFF, 0x8000, 0xFFFF]))
        data = bytearray(payload)
        idx = rng.randrange(len(data) - 1)
        val = rng.choice([0x0000, 0x0001, 0x007F, 0x0080, 0x00FF, 0x01FF,
                          0x7FFE, 0x7FFF, 0x8000, 0x8001, 0xFFFE, 0xFFFF])
        struct.pack_into(">H", data, idx, val)
        return bytes(data)


class ServiceIdMutationStrategy(MutationStrategy):
    """Mutate the service ID byte specifically (first byte)."""

    name = "service_id_mutation"
    weight = 3.0

    _valid_sids = list(range(0x10, 0x3F)) + [0x83, 0x84, 0x85, 0x86, 0x87]
    _invalid_sids = [0x00, 0x0F, 0x3F, 0x40, 0x7F, 0x80, 0xFE, 0xFF]

    def mutate(self, payload: bytes, rng: random.Random) -> bytes:
        if not payload:
            return bytes([rng.choice(self._valid_sids)])
        data = bytearray(payload)
        pool = self._valid_sids if rng.random() < 0.7 else self._invalid_sids
        data[0] = rng.choice(pool)
        return bytes(data)


class MutationEngine:
    """Adaptive mutation engine with pluggable, weighted strategies.

    Strategies are selected probabilistically according to their weights.
    Adaptive mode adjusts weights based on outcome feedback.
    """

    def __init__(
        self,
        seed: int | None = None,
        strategies: list[MutationStrategy] | None = None,
        adaptive: bool = True,
    ) -> None:
        self._rng = random.Random(seed)
        self._adaptive = adaptive
        self._strategies: list[MutationStrategy] = strategies or [
            BitFlipStrategy(),
            ByteFlipStrategy(),
            RandomByteStrategy(),
            InsertByteStrategy(),
            DeleteByteStrategy(),
            MagicByteStrategy(),
            BoundaryValueStrategy(),
            LengthMutationStrategy(),
            DuplicateSliceStrategy(),
            TruncateStrategy(),
            PaddingStrategy(),
            Int16Mutation(),
            ServiceIdMutationStrategy(),
        ]
        # Track strategy performance for adaptive selection
        self._hits: dict[str, int] = {s.name: 0 for s in self._strategies}
        self._uses: dict[str, int] = {s.name: 0 for s in self._strategies}

    def register(self, strategy: MutationStrategy) -> None:
        """Register an additional mutation strategy."""
        self._strategies.append(strategy)
        self._hits[strategy.name] = 0
        self._uses[strategy.name] = 0

    def mutate(self, payload: bytes, rounds: int = 1) -> bytes:
        """Apply one or more mutation rounds using weighted strategy selection."""
        result = payload
        for _ in range(max(1, rounds)):
            strategy = self._select_strategy()
            result = strategy.mutate(result, self._rng)
            self._uses[strategy.name] += 1
        return result

    def feedback(self, strategy_name: str, interesting: bool) -> None:
        """Provide feedback to the adaptive selection mechanism."""
        if interesting and strategy_name in self._hits:
            self._hits[strategy_name] += 1

    def chain(self, payload: bytes, strategy_names: list[str]) -> bytes:
        """Apply a specific chain of named strategies in order."""
        result = payload
        strategy_map = {s.name: s for s in self._strategies}
        for name in strategy_names:
            if name in strategy_map:
                result = strategy_map[name].mutate(result, self._rng)
        return result

    def _select_strategy(self) -> MutationStrategy:
        """Select a strategy using weighted random selection with adaptive boost."""
        weights = []
        for s in self._strategies:
            w = s.weight
            if self._adaptive:
                uses = max(1, self._uses.get(s.name, 0))
                hits = self._hits.get(s.name, 0)
                # Boost strategies that have found interesting results
                hit_rate = hits / uses
                w *= (1.0 + hit_rate * 2.0)
            weights.append(w)

        return self._rng.choices(self._strategies, weights=weights, k=1)[0]

    def statistics(self) -> dict[str, Any]:
        """Return current strategy usage and hit statistics."""
        return {
            "strategies": {
                s.name: {
                    "uses": self._uses.get(s.name, 0),
                    "hits": self._hits.get(s.name, 0),
                    "hit_rate": round(
                        self._hits.get(s.name, 0) / max(1, self._uses.get(s.name, 0)), 4
                    ),
                }
                for s in self._strategies
            }
        }
