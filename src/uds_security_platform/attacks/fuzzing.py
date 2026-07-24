"""Generic UDS fuzzing framework with modular fuzzers and persistence."""

from __future__ import annotations

import asyncio
import inspect
import json
import random
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from threading import Thread
from time import perf_counter
from typing import Any, Awaitable, Callable, Sequence


RequestSender = Callable[[bytes], bytes | Awaitable[bytes]]


@dataclass(slots=True)
class FuzzCase:
    """Single fuzz request input plus trace metadata."""

    payload: bytes
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class FuzzResult:
    """Result of one fuzz request execution."""

    request_hex: str
    response_hex: str | None
    timing_ms: float
    classification: str
    negative_response_code: int | None
    status: str
    is_crash: bool
    crash_reason: str | None
    error: str | None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class FuzzCampaignResult:
    """Aggregate result for one fuzzing campaign."""

    fuzzer_name: str
    started_at: str
    finished_at: str
    results: list[FuzzResult]


@dataclass(slots=True)
class CorpusStorage:
    """Corpus seed management and persistence."""

    storage_path: Path
    seeds: list[bytes] = field(default_factory=list)

    def load(self) -> None:
        """Load corpus seeds from disk when file exists."""
        if not self.storage_path.exists():
            return

        payload = json.loads(self.storage_path.read_text(encoding="utf-8"))
        values = payload.get("seeds", [])
        self.seeds = [bytes.fromhex(item) for item in values if isinstance(item, str)]

    def save(self) -> None:
        """Persist corpus seeds to disk as hex values."""
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "updated_at": datetime.now(UTC).isoformat(),
            "seeds": [seed.hex().upper() for seed in self.seeds],
        }
        self.storage_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def add(self, payload: bytes) -> None:
        """Add seed to corpus if not present."""
        if payload not in self.seeds:
            self.seeds.append(payload)


class MutationEngine:
    """Payload mutation engine with reusable mutation strategies."""

    def __init__(self, seed: int | None = None) -> None:
        self._rng = random.Random(seed)

    def mutate(self, payload: bytes, rounds: int = 1) -> bytes:
        """Apply one or more random mutation rounds to a payload."""
        mutated = payload
        for _ in range(max(1, rounds)):
            strategy = self._rng.choice(
                [
                    self._flip_random_bit,
                    self._insert_random_byte,
                    self._delete_random_byte,
                    self._duplicate_slice,
                    self._replace_with_boundary,
                ]
            )
            mutated = strategy(mutated)
        return mutated

    def _flip_random_bit(self, payload: bytes) -> bytes:
        if not payload:
            return b"\x00"
        data = bytearray(payload)
        index = self._rng.randrange(len(data))
        mask = 1 << self._rng.randrange(8)
        data[index] ^= mask
        return bytes(data)

    def _insert_random_byte(self, payload: bytes) -> bytes:
        data = bytearray(payload)
        index = self._rng.randrange(len(data) + 1)
        data.insert(index, self._rng.randrange(0x100))
        return bytes(data)

    def _delete_random_byte(self, payload: bytes) -> bytes:
        if len(payload) <= 1:
            return payload
        data = bytearray(payload)
        index = self._rng.randrange(len(data))
        del data[index]
        return bytes(data)

    def _duplicate_slice(self, payload: bytes) -> bytes:
        if not payload:
            return payload
        start = self._rng.randrange(len(payload))
        end = self._rng.randrange(start + 1, len(payload) + 1)
        return payload + payload[start:end]

    def _replace_with_boundary(self, payload: bytes) -> bytes:
        if not payload:
            return b"\x00"
        data = bytearray(payload)
        index = self._rng.randrange(len(data))
        data[index] = self._rng.choice([0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF])
        return bytes(data)


class ResponseClassifier:
    """Classify UDS-like response payloads into stable fuzzing categories."""

    def classify(self, response: bytes | None, error: Exception | None = None) -> tuple[str, int | None, str]:
        """Return (classification, nrc, status)."""
        if error is not None:
            return "exception", None, "error"

        if response is None or not response:
            return "empty_response", None, "error"

        if response[0] == 0x7F and len(response) >= 3:
            nrc = response[2]
            if nrc in (0x11, 0x12, 0x31):
                return "negative_unsupported", nrc, "unsupported"
            if nrc in (0x13, 0x22, 0x24, 0x33, 0x78):
                return "negative_conditional", nrc, "conditional"
            return "negative_error", nrc, "error"

        if response[0] >= 0x40:
            return "positive", None, "supported"

        return "malformed", None, "error"


class CrashDetectionHook(ABC):
    """Hook contract for crash/anomaly detection decisions."""

    @abstractmethod
    def detect(self, request: bytes, response: bytes | None, error: Exception | None) -> tuple[bool, str | None]:
        """Return (is_crash, reason) for a fuzz exchange."""


class ExceptionCrashHook(CrashDetectionHook):
    """Mark runtime exceptions as crash events."""

    def detect(self, request: bytes, response: bytes | None, error: Exception | None) -> tuple[bool, str | None]:
        if error is None:
            return False, None
        return True, type(error).__name__


@dataclass(slots=True)
class ResultPersistence:
    """Persistence backend for fuzzing campaign results."""

    storage_path: Path

    def save_campaign(self, result: FuzzCampaignResult) -> None:
        """Persist campaign results to a JSON file."""
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "fuzzer_name": result.fuzzer_name,
            "started_at": result.started_at,
            "finished_at": result.finished_at,
            "results": [asdict(item) for item in result.results],
        }
        self.storage_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


class BaseFuzzer(ABC):
    """Base class for UDS fuzzers with shared execution pipeline."""

    name = "base-fuzzer"

    def __init__(
        self,
        request_sender: RequestSender,
        classifier: ResponseClassifier | None = None,
        mutation_engine: MutationEngine | None = None,
        corpus: CorpusStorage | None = None,
        crash_hooks: Sequence[CrashDetectionHook] | None = None,
        persistence: ResultPersistence | None = None,
    ) -> None:
        self.request_sender = request_sender
        self.classifier = classifier or ResponseClassifier()
        self.mutation_engine = mutation_engine or MutationEngine()
        self.corpus = corpus
        self.crash_hooks = list(crash_hooks or [ExceptionCrashHook()])
        self.persistence = persistence

    @abstractmethod
    def generate_cases(self) -> list[FuzzCase]:
        """Generate fuzzing cases for this fuzzer implementation."""

    def fuzz(self) -> FuzzCampaignResult:
        """Execute generated cases and return campaign aggregate."""
        started = datetime.now(UTC).isoformat()
        results: list[FuzzResult] = []

        for index, case in enumerate(self.generate_cases()):
            result = self._execute_case(case, index)
            results.append(result)

            if self.corpus is not None and result.status == "supported":
                self.corpus.add(case.payload)

        if self.corpus is not None:
            self.corpus.save()

        campaign = FuzzCampaignResult(
            fuzzer_name=self.name,
            started_at=started,
            finished_at=datetime.now(UTC).isoformat(),
            results=results,
        )

        if self.persistence is not None:
            self.persistence.save_campaign(campaign)

        return campaign

    def _execute_case(self, case: FuzzCase, index: int) -> FuzzResult:
        started = perf_counter()
        response: bytes | None = None
        error: Exception | None = None

        try:
            response = self.request_sender(case.payload)
            if inspect.isawaitable(response):
                response = self._run_awaitable_blocking(response)
        except Exception as exc:  # pragma: no cover - exercised through hook behavior
            error = exc

        elapsed_ms = round((perf_counter() - started) * 1000.0, 3)
        classification, nrc, status = self.classifier.classify(response, error)
        is_crash, crash_reason = self._detect_crash(case.payload, response, error)

        metadata = dict(case.metadata)
        metadata["case_index"] = index

        return FuzzResult(
            request_hex=case.payload.hex().upper(),
            response_hex=response.hex().upper() if response is not None else None,
            timing_ms=elapsed_ms,
            classification=classification,
            negative_response_code=nrc,
            status=status,
            is_crash=is_crash,
            crash_reason=crash_reason,
            error=type(error).__name__ if error is not None else None,
            metadata=metadata,
        )

    def _detect_crash(
        self,
        request: bytes,
        response: bytes | None,
        error: Exception | None,
    ) -> tuple[bool, str | None]:
        reasons: list[str] = []
        for hook in self.crash_hooks:
            triggered, reason = hook.detect(request, response, error)
            if triggered:
                reasons.append(reason or hook.__class__.__name__)
        if not reasons:
            return False, None
        return True, "; ".join(reasons)

    @staticmethod
    def _run_awaitable_blocking(awaitable: Awaitable[bytes]) -> bytes:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(awaitable)

        box: dict[str, Any] = {}

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            try:
                box["result"] = loop.run_until_complete(awaitable)
            except Exception as exc:  # pragma: no cover - defensive bridge
                box["error"] = exc
            finally:
                loop.close()

        thread = Thread(target=_runner, daemon=True)
        thread.start()
        thread.join()

        if "error" in box:
            raise box["error"]
        return box["result"]


class ServiceFuzzer(BaseFuzzer):
    """Fuzzer for service ID discovery and malformed service probing."""

    name = "service-fuzzer"

    def __init__(
        self,
        request_sender: RequestSender,
        service_ids: Sequence[int] | None = None,
        include_out_of_range: bool = True,
        **kwargs: Any,
    ) -> None:
        super().__init__(request_sender=request_sender, **kwargs)
        self.service_ids = list(service_ids or range(0x10, 0x3F))
        self.include_out_of_range = include_out_of_range

    def generate_cases(self) -> list[FuzzCase]:
        case_ids = list(self.service_ids)
        if self.include_out_of_range:
            case_ids.extend([0x00, 0x0F, 0x3F, 0x7F, 0xFF])

        cases = [
            FuzzCase(payload=bytes([sid & 0xFF]), metadata={"service_id": sid & 0xFF})
            for sid in case_ids
        ]
        return cases


class SubfunctionFuzzer(BaseFuzzer):
    """Fuzzer for one service across a sub-function range."""

    name = "subfunction-fuzzer"

    def __init__(
        self,
        request_sender: RequestSender,
        service_id: int,
        subfunction_start: int = 0x00,
        subfunction_end: int = 0xFF,
        **kwargs: Any,
    ) -> None:
        super().__init__(request_sender=request_sender, **kwargs)
        self.service_id = service_id & 0xFF
        self.subfunction_start = subfunction_start & 0xFF
        self.subfunction_end = subfunction_end & 0xFF

    def generate_cases(self) -> list[FuzzCase]:
        cases: list[FuzzCase] = []
        for sub in range(self.subfunction_start, self.subfunction_end + 1):
            cases.append(
                FuzzCase(
                    payload=bytes([self.service_id, sub]),
                    metadata={"service_id": self.service_id, "subfunction": sub},
                )
            )
        return cases


class PayloadFuzzer(BaseFuzzer):
    """Fuzzer that mutates payload corpus for a specific service."""

    name = "payload-fuzzer"

    def __init__(
        self,
        request_sender: RequestSender,
        service_id: int,
        iterations: int = 100,
        base_payloads: Sequence[bytes] | None = None,
        mutation_rounds: int = 1,
        **kwargs: Any,
    ) -> None:
        super().__init__(request_sender=request_sender, **kwargs)
        self.service_id = service_id & 0xFF
        self.iterations = max(1, iterations)
        self.base_payloads = list(base_payloads or [bytes([self.service_id, 0x00])])
        self.mutation_rounds = max(1, mutation_rounds)

    def generate_cases(self) -> list[FuzzCase]:
        seeds = list(self.base_payloads)
        if self.corpus is not None and self.corpus.seeds:
            seeds.extend(self.corpus.seeds)

        if not seeds:
            seeds = [bytes([self.service_id])]

        cases: list[FuzzCase] = []
        for index in range(self.iterations):
            seed = seeds[index % len(seeds)]
            if not seed:
                seed = bytes([self.service_id])
            if seed[0] != self.service_id:
                seed = bytes([self.service_id]) + seed[1:]

            mutated = self.mutation_engine.mutate(seed, rounds=self.mutation_rounds)
            if not mutated:
                mutated = bytes([self.service_id])
            if mutated[0] != self.service_id:
                mutated = bytes([self.service_id]) + mutated[1:]

            cases.append(
                FuzzCase(
                    payload=mutated,
                    metadata={"seed_index": index % len(seeds), "mutation_rounds": self.mutation_rounds},
                )
            )
        return cases


class SequenceFuzzer(BaseFuzzer):
    """Fuzzer for request sequences and protocol-state transitions."""

    name = "sequence-fuzzer"

    def __init__(
        self,
        request_sender: RequestSender,
        sequences: Sequence[Sequence[bytes]],
        mutate_sequences: bool = True,
        **kwargs: Any,
    ) -> None:
        super().__init__(request_sender=request_sender, **kwargs)
        self.sequences = [list(sequence) for sequence in sequences]
        self.mutate_sequences = mutate_sequences

    def generate_cases(self) -> list[FuzzCase]:
        cases: list[FuzzCase] = []
        for sequence_index, sequence in enumerate(self.sequences):
            for step_index, payload in enumerate(sequence):
                candidate = payload
                if self.mutate_sequences:
                    candidate = self.mutation_engine.mutate(payload, rounds=1)
                if not candidate:
                    candidate = payload or b"\x00"

                cases.append(
                    FuzzCase(
                        payload=candidate,
                        metadata={
                            "sequence_index": sequence_index,
                            "step_index": step_index,
                        },
                    )
                )
        return cases
