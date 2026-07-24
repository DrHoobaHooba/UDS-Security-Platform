"""RoutineControl testing framework for UDS service 0x31."""

from __future__ import annotations

import asyncio
import inspect
import json
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from threading import Thread
from time import monotonic, perf_counter
from typing import Any, Awaitable, Callable

from uds_security_platform.protocol.uds.request import UDSRequestBuilder


RequestSender = Callable[[bytes], bytes | Awaitable[bytes]]


@dataclass(slots=True)
class RoutineProbeRecord:
    """Captured exchange for one routine ID and one sub-function."""

    routine_id: int
    sub_function: int
    request_hex: str
    response_hex: str | None
    status: str
    classification: str
    negative_response_code: int | None
    timing_ms: float
    captured_at: str
    result_hex: str | None


@dataclass(slots=True)
class RoutineFinding:
    """Structured finding for a routine aggregated over sub-functions."""

    routine_id: int
    routine_hex: str
    categories: list[str]
    supported_subfunctions: list[int]
    records: list[RoutineProbeRecord] = field(default_factory=list)


class RoutineResponseClassifier:
    """Classify RoutineControl responses into normalized statuses."""

    def classify(self, sub_function: int, response: bytes | None, error: Exception | None) -> tuple[str, str, int | None, str | None]:
        """Return (status, classification, nrc, result_hex)."""
        if error is not None:
            return "error", "exception", None, None

        if response is None or not response:
            return "error", "empty_response", None, None

        if response[0] == 0x71:
            if len(response) >= 4:
                return "supported", "positive", None, response[4:].hex().upper()
            return "error", "malformed_positive", None, None

        if response[0] == 0x7F and len(response) >= 3 and response[1] == 0x31:
            nrc = response[2]
            if nrc in (0x11, 0x12, 0x31):
                return "unsupported", "negative_unsupported", nrc, None
            if nrc in (0x13, 0x22, 0x24, 0x33, 0x78):
                return "conditional", "negative_conditional", nrc, None
            return "error", "negative_error", nrc, None

        return "error", "unexpected_response", None, None


class RoutineCategoryStrategy(ABC):
    """Strategy interface to categorize routines from captured records."""

    @abstractmethod
    def categorize(self, records: list[RoutineProbeRecord]) -> list[str]:
        """Return routine categories based on probe records."""


class DefaultRoutineCategoryStrategy(RoutineCategoryStrategy):
    """Default routine categorization strategy."""

    def categorize(self, records: list[RoutineProbeRecord]) -> list[str]:
        categories: list[str] = []
        by_sub = {record.sub_function: record for record in records}

        if by_sub.get(0x01) and by_sub[0x01].status == "supported":
            categories.append("executable")
        if by_sub.get(0x02) and by_sub[0x02].status == "supported":
            categories.append("stoppable")
        if by_sub.get(0x03) and by_sub[0x03].status == "supported":
            categories.append("result_readable")

        statuses = {record.status for record in records}
        if "supported" in statuses:
            categories.append("supported")
        elif "conditional" in statuses:
            categories.append("conditional")
        elif "unsupported" in statuses:
            categories.append("unsupported")
        else:
            categories.append("error")

        return sorted(set(categories))


@dataclass(slots=True)
class RoutineCaptureStore:
    """Persistence helper for raw routine probe exchanges."""

    storage_path: Path

    def save(self, records: list[RoutineProbeRecord]) -> None:
        """Persist probe records as JSON."""
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "updated_at": datetime.now(UTC).isoformat(),
            "records": [asdict(record) for record in records],
        }
        self.storage_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


@dataclass(slots=True)
class RoutineResultPersistence:
    """Persistence helper for structured routine findings."""

    storage_path: Path

    def save(self, findings: list[RoutineFinding]) -> None:
        """Persist findings as JSON."""
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "updated_at": datetime.now(UTC).isoformat(),
            "findings": [
                {
                    "routine_id": finding.routine_id,
                    "routine_hex": finding.routine_hex,
                    "categories": list(finding.categories),
                    "supported_subfunctions": list(finding.supported_subfunctions),
                    "records": [asdict(record) for record in finding.records],
                }
                for finding in findings
            ],
        }
        self.storage_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


class RoutineControlTestEngine:
    """Orchestration engine for RoutineControl testing campaigns."""

    def __init__(
        self,
        request_sender: RequestSender,
        classifier: RoutineResponseClassifier | None = None,
        category_strategy: RoutineCategoryStrategy | None = None,
        requests_per_second: float = 0.0,
    ) -> None:
        self.request_sender = request_sender
        self.classifier = classifier or RoutineResponseClassifier()
        self.category_strategy = category_strategy or DefaultRoutineCategoryStrategy()
        self.requests_per_second = requests_per_second

        self._rate_lock = asyncio.Lock()
        self._next_allowed = 0.0

    @staticmethod
    def enumerate_routine_ids(
        common_ids: list[int] | None = None,
        custom_ranges: list[tuple[int, int]] | None = None,
        explicit_ids: list[int] | None = None,
    ) -> list[int]:
        """Enumerate routine IDs from common IDs, ranges, and explicit values."""
        values: set[int] = set()

        for value in common_ids or []:
            RoutineControlTestEngine._validate_routine_id(value)
            values.add(value)

        for rid_start, rid_end in custom_ranges or []:
            RoutineControlTestEngine._validate_routine_id(rid_start)
            RoutineControlTestEngine._validate_routine_id(rid_end)
            if rid_start > rid_end:
                raise ValueError("custom_ranges entries must be (start <= end)")
            values.update(range(rid_start, rid_end + 1))

        for value in explicit_ids or []:
            RoutineControlTestEngine._validate_routine_id(value)
            values.add(value)

        return sorted(values)

    async def run_campaign(
        self,
        routine_ids: list[int],
        sub_functions: list[int],
        routine_option_records: dict[int, bytes] | None = None,
    ) -> tuple[list[RoutineFinding], list[RoutineProbeRecord]]:
        """Run routine probing campaign and return structured findings plus records."""
        records: list[RoutineProbeRecord] = []

        for routine_id in routine_ids:
            for sub_function in sub_functions:
                record = await self._probe_once(
                    routine_id=routine_id,
                    sub_function=sub_function,
                    option_record=(routine_option_records or {}).get(sub_function),
                )
                records.append(record)

        findings = self._build_findings(records)
        return findings, records

    async def _probe_once(self, routine_id: int, sub_function: int, option_record: bytes | None) -> RoutineProbeRecord:
        self._validate_routine_id(routine_id)
        self._validate_sub_function(sub_function)
        await self._wait_for_rate_slot()

        request_obj = UDSRequestBuilder.with_routine_id(
            routine_id=routine_id,
            sub_function=sub_function,
            data=option_record or b"",
        )
        request = request_obj.payload

        started = perf_counter()
        response: bytes | None = None
        error: Exception | None = None

        try:
            response = self.request_sender(request)
            if inspect.isawaitable(response):
                response = await response
        except Exception as exc:  # pragma: no cover - defensive path
            error = exc

        elapsed_ms = round((perf_counter() - started) * 1000.0, 3)
        status, classification, nrc, result_hex = self.classifier.classify(sub_function, response, error)

        return RoutineProbeRecord(
            routine_id=routine_id,
            sub_function=sub_function,
            request_hex=request.hex().upper(),
            response_hex=response.hex().upper() if response is not None else None,
            status=status,
            classification=classification,
            negative_response_code=nrc,
            timing_ms=elapsed_ms,
            captured_at=datetime.now(UTC).isoformat(),
            result_hex=result_hex,
        )

    def _build_findings(self, records: list[RoutineProbeRecord]) -> list[RoutineFinding]:
        grouped: dict[int, list[RoutineProbeRecord]] = {}
        for record in records:
            grouped.setdefault(record.routine_id, []).append(record)

        findings: list[RoutineFinding] = []
        for routine_id in sorted(grouped.keys()):
            routine_records = grouped[routine_id]
            categories = self.category_strategy.categorize(routine_records)
            supported_subfunctions = sorted(
                record.sub_function
                for record in routine_records
                if record.status == "supported"
            )
            findings.append(
                RoutineFinding(
                    routine_id=routine_id,
                    routine_hex=f"0x{routine_id:04X}",
                    categories=categories,
                    supported_subfunctions=supported_subfunctions,
                    records=routine_records,
                )
            )
        return findings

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

    @staticmethod
    def _validate_routine_id(value: int) -> None:
        if not isinstance(value, int) or not 0x0000 <= value <= 0xFFFF:
            raise ValueError(f"Invalid routine ID: {value}")

    @staticmethod
    def _validate_sub_function(value: int) -> None:
        if value not in (0x01, 0x02, 0x03):
            raise ValueError(f"Invalid RoutineControl sub-function: {value}")


def run_async_blocking(coro: Awaitable[Any]) -> Any:
    """Run coroutine from sync code, including inside already-running loops."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)

    box: dict[str, Any] = {}

    def _runner() -> None:
        local_loop = asyncio.new_event_loop()
        try:
            box["result"] = local_loop.run_until_complete(coro)
        except Exception as exc:  # pragma: no cover - defensive bridge
            box["error"] = exc
        finally:
            local_loop.close()

    thread = Thread(target=_runner, daemon=True)
    thread.start()
    thread.join()

    if "error" in box:
        raise box["error"]
    return box["result"]
