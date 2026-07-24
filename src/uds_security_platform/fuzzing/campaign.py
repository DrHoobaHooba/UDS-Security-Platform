"""Professional-grade fuzzing campaign manager with persistence, scheduling, and replay."""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Iterator

from .coverage import ProtocolCoverage
from .crash_detector import AnomalyRecord


class CampaignStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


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


class CampaignPersistence:
    """Filesystem-backed campaign persistence with checkpoint support."""

    def __init__(self, storage_dir: Path) -> None:
        self.storage_dir = storage_dir
        self.storage_dir.mkdir(parents=True, exist_ok=True)

    def save_campaign(self, campaign: Campaign) -> None:
        """Persist full campaign state to disk."""
        path = self._campaign_path(campaign.campaign_id)
        data = {
            "campaign_id": campaign.campaign_id,
            "config": asdict(campaign.config),
            "status": campaign.status.value,
            "started_at": campaign.started_at,
            "finished_at": campaign.finished_at,
            "results": [asdict(r) for r in campaign.results],
            "coverage": campaign.coverage.to_dict(),
            "corpus": [seed.hex().upper() for seed in campaign.corpus],
            "anomalies": [asdict(a) for a in campaign.anomalies],
            "error_message": campaign.error_message,
        }
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def load_campaign(self, campaign_id: str) -> Campaign | None:
        """Load campaign from disk, returning None if not found."""
        path = self._campaign_path(campaign_id)
        if not path.exists():
            return None

        data = json.loads(path.read_text(encoding="utf-8"))
        config_data = data["config"]
        config = CampaignConfig(**config_data)

        coverage = ProtocolCoverage()
        # Restore basic coverage counts from snapshot
        cov_data = data.get("coverage", {})
        for sid_hex, subfns in cov_data.get("services_tested", {}).items():
            sid = int(sid_hex, 16)
            coverage.services_tested[sid] = set(subfns)
        for session in cov_data.get("sessions_tested", []):
            coverage.sessions_tested.add(session)

        results = [FuzzResult(**r) for r in data.get("results", [])]
        corpus = [bytes.fromhex(h) for h in data.get("corpus", [])]

        anomaly_records: list[AnomalyRecord] = []
        for a in data.get("anomalies", []):
            anomaly_records.append(AnomalyRecord(**a))

        return Campaign(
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
        )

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


class CampaignManager:
    """Manages fuzzing campaign lifecycle: create, run, pause, resume, replay."""

    def __init__(
        self,
        storage_dir: Path | str,
        fuzzer_factory: Callable[[CampaignConfig, Campaign], "CampaignRunner"] | None = None,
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
        campaign.results.append(result)

        # Update coverage
        if campaign.config.enable_coverage_tracking:
            payload = bytes.fromhex(result.request_hex)
            if payload:
                campaign.coverage.record_request(
                    service_id=payload[0],
                    subfunction=payload[1] if len(payload) > 1 else None,
                    session=result.session_context,
                )
                campaign.coverage.record_response(
                    payload[0],
                    result.nrc,
                    result.status == "supported",
                )

        # Harvest corpus seeds from interesting results
        if campaign.config.enable_corpus_seeding and result.is_interesting:
            seed = bytes.fromhex(result.request_hex)
            if seed not in campaign.corpus:
                campaign.corpus.append(seed)
                campaign.coverage.record_interesting(seed)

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
        self._storage.save_campaign(campaign)

    def complete(self, campaign: Campaign) -> None:
        """Mark campaign as complete and persist final state."""
        campaign.status = CampaignStatus.COMPLETED
        campaign.finished_at = datetime.now(UTC).isoformat()
        self._storage.save_campaign(campaign)
        self._active_campaigns.pop(campaign.campaign_id, None)

    def fail(self, campaign: Campaign, reason: str) -> None:
        """Mark campaign as failed."""
        campaign.status = CampaignStatus.FAILED
        campaign.error_message = reason
        campaign.finished_at = datetime.now(UTC).isoformat()
        self._storage.save_campaign(campaign)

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
