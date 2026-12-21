"""Professional-grade fuzzing campaign manager with persistence, scheduling, and replay."""

from __future__ import annotations

import json
import os
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any

from uds_security_platform.utils.logging import get_logger

from .coverage import ProtocolCoverage
from .crash_detector import AnomalyRecord

logger = get_logger(__name__)


class CampaignStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    INCONCLUSIVE = "inconclusive"


@dataclass
class FuzzCase:
    """Single fuzz request with full provenance metadata."""

    payload: bytes
    case_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    service_id: int | None = None
    subfunction: int | None = None
    session_context: int | None = None
    mutation_chain: list[str] = field(default_factory=list)
    parent_seed_hex: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class FuzzResult:
    """Complete result of one fuzz case execution."""

    case_id: str
    request_hex: str
    response_hex: str | None
    timing_ms: float
    classification: str
    nrc: int | None
    status: str
    anomalies: list[dict[str, Any]] = field(default_factory=list)
    mutation_chain: list[str] = field(default_factory=list)
    session_context: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def is_interesting(self) -> bool:
        return bool(self.anomalies) or self.status == "supported"

    @property
    def has_crash(self) -> bool:
        return any(a.get("severity") in ("CRITICAL", "HIGH") for a in self.anomalies)


@dataclass
class CampaignConfig:
    """Configuration for a fuzzing campaign."""

    name: str
    description: str = ""
    target_services: list[int] = field(default_factory=list)
    target_sessions: list[int] = field(default_factory=lambda: [0x01])
    max_cases: int = 10_000
    timeout_per_case_ms: float = 5000.0
    inter_request_delay_ms: float = 10.0
    enable_state_awareness: bool = True
    enable_corpus_seeding: bool = True
    enable_coverage_tracking: bool = True
    mutation_rounds: int = 1
    seed: int | None = None
    tags: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class CampaignCheckpoint:
    """Persistent checkpoint for campaign pause/resume."""

    campaign_id: str
    cases_completed: int
    cases_total: int
    status: str
    coverage_snapshot: dict[str, Any]
    corpus_hex: list[str]
    saved_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


@dataclass
class Campaign:
    """Full campaign object with configuration, results, and coverage."""

    campaign_id: str
    config: CampaignConfig
    status: CampaignStatus = CampaignStatus.PENDING
    started_at: str | None = None
    finished_at: str | None = None
    results: list[FuzzResult] = field(default_factory=list)
    coverage: ProtocolCoverage = field(default_factory=ProtocolCoverage)
    corpus: list[bytes] = field(default_factory=list)
    anomalies: list[AnomalyRecord] = field(default_factory=list)
    error_message: str | None = None
    plan_sha256: str | None = None
    in_flight_case_id: str | None = None
    journaled_result_count: int = 0

    @property
    def total_cases(self) -> int:
        return len(self.results)

    @property
    def crash_count(self) -> int:
        return sum(1 for r in self.results if r.has_crash)

    @property
    def interesting_count(self) -> int:
        return sum(1 for r in self.results if r.is_interesting)

    @property
    def duration_s(self) -> float | None:
        if self.started_at and self.finished_at:
            start = datetime.fromisoformat(self.started_at)
            end = datetime.fromisoformat(self.finished_at)
            return (end - start).total_seconds()
        return None

    def summary(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "name": self.config.name,
            "status": self.status.value,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_s": self.duration_s,
            "total_cases": self.total_cases,
            "crash_count": self.crash_count,
            "interesting_count": self.interesting_count,
            "coverage_score": self.coverage.overall_score(),
        }


def _track_result(campaign: Campaign, result: FuzzResult) -> None:
    if campaign.config.enable_coverage_tracking:
        payload = bytes.fromhex(result.request_hex)
        if payload and result.status != "input_error":
            campaign.coverage.record_request(
                service_id=payload[0],
                subfunction=(
                    payload[1] & 0x7F if len(payload) > 1 and payload[0] in
                    {0x10, 0x11, 0x19, 0x27, 0x28, 0x31, 0x3E, 0x83, 0x85, 0x86, 0x87}
                    else None
                ),
                session=result.session_context,
                did=int.from_bytes(payload[1:3], "big") if payload[0] == 0x22 and len(payload) == 3 else None,
                routine=int.from_bytes(payload[2:4], "big") if payload[0] == 0x31 and len(payload) >= 4 else None,
                security_level=payload[1] & 0x7F if payload[0] == 0x27 and len(payload) >= 2 else None,
            )
            campaign.coverage.record_response(
                payload[0],
                result.nrc,
                bool(
                    result.response_hex
                    and bytes.fromhex(result.response_hex)[0] == payload[0] + 0x40
                ),
            )

    if campaign.config.enable_corpus_seeding and result.is_interesting:
        seed = bytes.fromhex(result.request_hex)
        if seed not in campaign.corpus:
            campaign.corpus.append(seed)
            campaign.coverage.record_interesting(seed)


class CampaignPersistence:
    """Filesystem-backed campaign persistence with checkpoint support."""

    def __init__(self, storage_dir: Path) -> None:
        self.storage_dir = storage_dir
        self.storage_dir.mkdir(parents=True, exist_ok=True)

    def save_campaign(self, campaign: Campaign, *, compact_results: bool = False) -> None:
        """Persist full campaign state to disk."""
        path = self._campaign_path(campaign.campaign_id)
        data = {
            "campaign_id": campaign.campaign_id,
            "config": asdict(campaign.config),
            "status": campaign.status.value,
            "started_at": campaign.started_at,
            "finished_at": campaign.finished_at,
            "results": [] if compact_results else [asdict(r) for r in campaign.results],
            "coverage": campaign.coverage.to_dict(),
            "corpus": [seed.hex().upper() for seed in campaign.corpus],
            "anomalies": [asdict(a) for a in campaign.anomalies],
            "error_message": campaign.error_message,
            "plan_sha256": campaign.plan_sha256,
            "in_flight_case_id": campaign.in_flight_case_id,
            "journaled_result_count": campaign.journaled_result_count,
        }
        temporary = path.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
        for attempt in range(5):
            try:
                temporary.replace(path)
                break
            except PermissionError as exc:
                # Windows scanners/sync clients can briefly hold the destination.
                if getattr(exc, "winerror", None) not in {5, 32, 33} or attempt == 4:
                    raise
                delay = 0.01 * 2 ** attempt
                logger.warning(
                    "Campaign snapshot replacement blocked; retrying in %.3fs: %s",
                    delay, exc,
                )
                time.sleep(delay)

    def append_result_events(self, campaign: Campaign) -> None:
        """Append new completed results to the durable JSONL event stream."""
        if campaign.journaled_result_count > len(campaign.results):
            raise ValueError("campaign result journal is ahead of in-memory results")
        path = self._event_path(campaign.campaign_id)
        path.touch(exist_ok=True)
        if campaign.journaled_result_count == len(campaign.results):
            return
        with path.open("a", encoding="utf-8") as handle:
            for index in range(campaign.journaled_result_count, len(campaign.results)):
                handle.write(json.dumps({
                    "sequence": index + 1,
                    "event": "case_result",
                    "result": asdict(campaign.results[index]),
                }, separators=(",", ":")) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        campaign.journaled_result_count = len(campaign.results)

    def load_campaign(self, campaign_id: str) -> Campaign | None:
        """Load campaign from disk, returning None if not found."""
        path = self._campaign_path(campaign_id)
        if not path.exists():
            return None

        data = json.loads(path.read_text(encoding="utf-8"))
        config_data = data["config"]
        config = CampaignConfig(**config_data)

        coverage = ProtocolCoverage.from_dict(data.get("coverage", {}))

        results = [FuzzResult(**r) for r in data.get("results", [])]
        saved_journal_count = data.get("journaled_result_count", 0)
        if (
            isinstance(saved_journal_count, bool)
            or not isinstance(saved_journal_count, int)
            or saved_journal_count < 0
        ):
            raise ValueError("campaign journaled_result_count is invalid")
        event_path = self._event_path(campaign_id)
        journal_results: list[FuzzResult] = []
        if event_path.exists():
            for index, line in enumerate(event_path.read_text(encoding="utf-8").splitlines(), start=1):
                event = json.loads(line)
                if event.get("sequence") != index or event.get("event") != "case_result":
                    raise ValueError(f"campaign event journal sequence is invalid at {index}")
                journal_results.append(FuzzResult(**event["result"]))
        elif saved_journal_count:
            raise ValueError("campaign result journal is missing")
        if len(journal_results) < saved_journal_count:
            raise ValueError("campaign result journal is shorter than its persisted checkpoint")
        for index, result in enumerate(results[:len(journal_results)]):
            if result != journal_results[index]:
                raise ValueError(f"campaign snapshot and event journal differ at result {index + 1}")
        if len(journal_results) > len(results):
            results.extend(journal_results[len(results):])
        journaled_result_count = len(journal_results)
        corpus = [bytes.fromhex(h) for h in data.get("corpus", [])]

        anomaly_records: list[AnomalyRecord] = []
        for a in data.get("anomalies", []):
            anomaly_records.append(AnomalyRecord(**a))

        campaign = Campaign(
            campaign_id=campaign_id,
            config=config,
            status=CampaignStatus(data.get("status", "pending")),
            started_at=data.get("started_at"),
            finished_at=data.get("finished_at"),
            results=results,
            coverage=coverage,
            corpus=corpus,
            anomalies=anomaly_records,
            error_message=data.get("error_message"),
            plan_sha256=data.get("plan_sha256"),
            in_flight_case_id=data.get("in_flight_case_id"),
            journaled_result_count=journaled_result_count,
        )
        if journal_results and len(journal_results) >= len(results):
            campaign.coverage = ProtocolCoverage()
            campaign.corpus = []
            for result in journal_results:
                _track_result(campaign, result)
            if campaign.in_flight_case_id == journal_results[-1].case_id:
                campaign.in_flight_case_id = None
        return campaign

    def save_checkpoint(self, checkpoint: CampaignCheckpoint) -> None:
        """Save a checkpoint for pause/resume support."""
        path = self.storage_dir / f"{checkpoint.campaign_id}_checkpoint.json"
        path.write_text(json.dumps(asdict(checkpoint), indent=2), encoding="utf-8")

    def load_checkpoint(self, campaign_id: str) -> CampaignCheckpoint | None:
        """Load the latest checkpoint for a campaign."""
        path = self.storage_dir / f"{campaign_id}_checkpoint.json"
        if not path.exists():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        return CampaignCheckpoint(**data)

    def list_campaigns(self) -> list[str]:
        """List all persisted campaign IDs."""
        return [
            p.stem
            for p in self.storage_dir.glob("*.json")
            if not p.stem.endswith("_checkpoint")
        ]

    def _campaign_path(self, campaign_id: str) -> Path:
        return self.storage_dir / f"{campaign_id}.json"

    def _event_path(self, campaign_id: str) -> Path:
        return self.storage_dir / f"{campaign_id}.events.jsonl"


class CampaignManager:
    """Manages fuzzing campaign lifecycle: create, run, pause, resume, replay."""

    def __init__(
        self,
        storage_dir: Path | str,
        fuzzer_factory: Callable[[CampaignConfig, Campaign], object] | None = None,
    ) -> None:
        self._storage = CampaignPersistence(Path(storage_dir))
        self._fuzzer_factory = fuzzer_factory
        self._active_campaigns: dict[str, Campaign] = {}

    def create_campaign(self, config: CampaignConfig) -> Campaign:
        """Create and persist a new campaign."""
        campaign_id = str(uuid.uuid4())
        campaign = Campaign(campaign_id=campaign_id, config=config)
        self._storage.save_campaign(campaign)
        return campaign

    def get_campaign(self, campaign_id: str) -> Campaign | None:
        """Retrieve a campaign by ID (from memory or disk)."""
        if campaign_id in self._active_campaigns:
            return self._active_campaigns[campaign_id]
        return self._storage.load_campaign(campaign_id)

    def list_campaigns(self) -> list[dict[str, Any]]:
        """List all campaigns with their summaries."""
        summaries = []
        for cid in self._storage.list_campaigns():
            campaign = self._storage.load_campaign(cid)
            if campaign:
                summaries.append(campaign.summary())
        return summaries

    def record_result(self, campaign: Campaign, result: FuzzResult) -> None:
        """Record a fuzz result into a campaign."""
        if (
            campaign.in_flight_case_id is not None
            and campaign.in_flight_case_id != result.case_id
        ):
            raise ValueError("result case ID does not match the persisted in-flight case")
        campaign.results.append(result)
        if campaign.in_flight_case_id == result.case_id:
            campaign.in_flight_case_id = None
        _track_result(campaign, result)

    def start(self, campaign: Campaign) -> None:
        """Start a new campaign; resumption requires a separate replay contract."""
        if campaign.status != CampaignStatus.PENDING:
            raise ValueError("only a pending campaign can be started")
        campaign.status = CampaignStatus.RUNNING
        campaign.started_at = datetime.now(UTC).isoformat()
        self._active_campaigns[campaign.campaign_id] = campaign
        self._storage.save_campaign(campaign)

    def persist(self, campaign: Campaign) -> None:
        """Append completed events and atomically persist compact progress."""
        self._storage.append_result_events(campaign)
        self._storage.save_campaign(campaign, compact_results=True)

    def mark_case_in_flight(self, campaign: Campaign, case_id: str) -> None:
        """Persist ambiguity before sending so interrupted requests are never auto-replayed."""
        if campaign.in_flight_case_id is not None:
            raise ValueError("campaign already has an unresolved in-flight case")
        campaign.in_flight_case_id = case_id
        self._storage.save_campaign(campaign, compact_results=True)

    def resume(self, campaign: Campaign) -> None:
        """Resume only a paused/cancelled campaign with no ambiguous request in flight."""
        if campaign.status not in {CampaignStatus.PAUSED, CampaignStatus.CANCELLED}:
            raise ValueError("only paused or cancelled campaigns can be resumed")
        if campaign.in_flight_case_id is not None:
            raise ValueError(
                "cannot resume with an unresolved in-flight case; reconcile it manually"
            )
        campaign.status = CampaignStatus.RUNNING
        campaign.finished_at = None
        campaign.error_message = None
        self._active_campaigns[campaign.campaign_id] = campaign
        self._storage.save_campaign(campaign)

    def finish(
        self, campaign: Campaign, status: CampaignStatus, error: str | None = None,
    ) -> None:
        """Persist a terminal execution outcome without equating it to ECU safety."""
        if status not in {
            CampaignStatus.COMPLETED, CampaignStatus.FAILED,
            CampaignStatus.CANCELLED, CampaignStatus.INCONCLUSIVE,
        }:
            raise ValueError("campaign finish requires a terminal status")
        campaign.status = status
        campaign.error_message = error
        campaign.finished_at = datetime.now(UTC).isoformat()
        self._storage.append_result_events(campaign)
        self._storage.save_campaign(campaign)
        self._active_campaigns.pop(campaign.campaign_id, None)

    def checkpoint(self, campaign: Campaign, cases_completed: int) -> None:
        """Save a mid-campaign checkpoint."""
        checkpoint = CampaignCheckpoint(
            campaign_id=campaign.campaign_id,
            cases_completed=cases_completed,
            cases_total=campaign.config.max_cases,
            status=campaign.status.value,
            coverage_snapshot=campaign.coverage.to_dict(),
            corpus_hex=[s.hex().upper() for s in campaign.corpus],
        )
        self._storage.save_checkpoint(checkpoint)

    def pause(self, campaign: Campaign) -> None:
        """Pause a running campaign."""
        campaign.status = CampaignStatus.PAUSED
        self._storage.append_result_events(campaign)
        self._storage.save_campaign(campaign, compact_results=True)

    def complete(self, campaign: Campaign) -> None:
        """Mark campaign as complete and persist final state."""
        self.finish(campaign, CampaignStatus.COMPLETED)

    def fail(self, campaign: Campaign, reason: str) -> None:
        """Mark campaign as failed."""
        self.finish(campaign, CampaignStatus.FAILED, reason)

    def replay_interesting(self, campaign: Campaign) -> Iterator[FuzzCase]:
        """Yield fuzz cases from the corpus of interesting results for replay."""
        from .mutation import MutationEngine
        engine = MutationEngine(seed=campaign.config.seed)
        for seed in campaign.corpus:
            yield FuzzCase(
                payload=seed,
                parent_seed_hex=seed.hex().upper(),
                metadata={"replay": True},
            )
            # Also yield mutations of corpus seeds
            mutated = engine.mutate(seed, rounds=campaign.config.mutation_rounds)
            yield FuzzCase(
                payload=mutated,
                parent_seed_hex=seed.hex().upper(),
                mutation_chain=["replay_mutation"],
                metadata={"replay": True, "mutated": True},
            )
