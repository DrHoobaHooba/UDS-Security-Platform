"""Bounded async execution over the canonical campaign models."""

from __future__ import annotations

import asyncio
import hashlib
import itertools
import json
import math
import time
from collections.abc import Awaitable, Callable, Iterable

from uds_security_platform.core import ProtocolError, TransportError
from uds_security_platform.protocol.uds.transaction import suppresses_positive_response
from uds_security_platform.transport.exceptions import (
    FrameFormatError,
    IsoTpTimeoutError,
)
from uds_security_platform.utils.logging import get_logger

from .campaign import Campaign, CampaignManager, CampaignStatus, FuzzCase, FuzzResult

Exchange = Callable[[bytes, float], Awaitable[bytes | None]]
logger = get_logger(__name__)


class AsyncCampaignRunner:
    """Execute ordered cases once on the caller's loop, without session side effects."""

    def __init__(
        self, exchange: Exchange, *, max_duration_s: float = 300.0,
        suppression_aware: bool = False,
    ) -> None:
        if not math.isfinite(max_duration_s) or max_duration_s <= 0:
            raise ValueError("max_duration_s must be finite and positive")
        self.exchange = exchange
        self.max_duration_s = max_duration_s
        self.suppression_aware = suppression_aware

    async def run(
        self, campaign: Campaign, manager: CampaignManager, cases: Iterable[FuzzCase],
    ) -> Campaign:
        planned = self._bounded_plan(campaign, cases)
        digest = self._plan_digest(planned)
        if campaign.plan_sha256 is not None and campaign.plan_sha256 != digest:
            raise ValueError("campaign case plan differs from its persisted plan")
        campaign.plan_sha256 = digest
        return await self._execute(campaign, manager, planned, resume=False)

    async def resume(
        self, campaign: Campaign, manager: CampaignManager, cases: Iterable[FuzzCase],
        *, mode: str, restore: Callable[[], Awaitable[bool]],
    ) -> Campaign:
        """Resume offline only after caller-confirmed simulator-state restoration."""
        if mode != "simulation":
            raise ValueError("campaign resume is limited to simulation mode")
        if not callable(restore):
            raise TypeError("resume requires a caller-owned restoration callback")
        if campaign.status not in {CampaignStatus.PAUSED, CampaignStatus.CANCELLED}:
            raise ValueError("only paused or cancelled campaigns can be resumed")
        planned = self._bounded_plan(campaign, cases)
        digest = self._plan_digest(planned)
        if campaign.plan_sha256 is None or campaign.plan_sha256 != digest:
            raise ValueError("resume requires the exact persisted case plan")
        if campaign.in_flight_case_id is not None:
            raise ValueError(
                "cannot resume with an unresolved in-flight case; reconcile it manually"
            )
        by_id = {case.case_id: case for case in planned}
        if len(by_id) != len(planned):
            raise ValueError("campaign case IDs must be unique")
        if any(
            result.case_id not in by_id
            or result.request_hex != by_id[result.case_id].payload.hex().upper()
            for result in campaign.results
        ):
            raise ValueError("persisted results do not match the resume case plan")
        if len({result.case_id for result in campaign.results}) != len(campaign.results):
            raise ValueError("campaign contains duplicate completed case IDs")
        restored = await asyncio.wait_for(restore(), self.max_duration_s)
        if type(restored) is not bool or not restored:
            raise RuntimeError("caller did not confirm target restoration")
        manager.resume(campaign)
        return await self._execute(campaign, manager, planned, resume=True)

    @staticmethod
    def _bounded_plan(campaign: Campaign, cases: Iterable[FuzzCase]) -> list[FuzzCase]:
        config = campaign.config
        if type(config.max_cases) is not int or not 1 <= config.max_cases <= 10000:
            raise ValueError("max_cases must be in [1, 10000]")
        if not math.isfinite(config.timeout_per_case_ms) or config.timeout_per_case_ms <= 0:
            raise ValueError("timeout_per_case_ms must be finite and positive")
        if not math.isfinite(config.inter_request_delay_ms) or config.inter_request_delay_ms < 0:
            raise ValueError("inter_request_delay_ms must be finite and non-negative")
        return list(itertools.islice(cases, config.max_cases))

    @staticmethod
    def _plan_digest(cases: list[FuzzCase]) -> str:
        serialized = [
            {
                "case_id": case.case_id,
                "payload_hex": case.payload.hex().upper(),
                "service_id": case.service_id,
                "subfunction": case.subfunction,
                "session_context": case.session_context,
                "mutation_chain": case.mutation_chain,
                "parent_seed_hex": case.parent_seed_hex,
                "metadata": case.metadata,
            }
            for case in cases
        ]
        return hashlib.sha256(
            json.dumps(serialized, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    async def _execute(
        self, campaign: Campaign, manager: CampaignManager,
        cases: list[FuzzCase], *, resume: bool,
    ) -> Campaign:
        config = campaign.config
        if resume:
            existing_ids = {result.case_id for result in campaign.results}
        else:
            existing_ids = set()
            manager.start(campaign)
        deadline = time.monotonic() + self.max_duration_s
        status = CampaignStatus.COMPLETED
        reason = None
        try:
            for index, case in enumerate(cases):
                if case.case_id in existing_ids:
                    continue
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    status, reason = CampaignStatus.INCONCLUSIVE, "campaign duration budget exceeded"
                    break
                timeout = min(config.timeout_per_case_ms / 1000.0, remaining)
                manager.mark_case_in_flight(campaign, case.case_id)
                result = await self._execute_case(case, timeout)
                manager.record_result(campaign, result)
                manager.persist(campaign)
                if result.nrc in {0x36, 0x37}:
                    status, reason = CampaignStatus.INCONCLUSIVE, "security attempt limit/delay NRC; further sends blocked"
                    break
                if time.monotonic() > deadline:
                    status, reason = CampaignStatus.INCONCLUSIVE, "campaign duration budget exceeded"
                    break
                if result.status in {"timeout", "protocol_error", "transport_error", "no_response", "pending"}:
                    status, reason = CampaignStatus.INCONCLUSIVE, result.metadata.get("error") or result.status
                    break
                if result.status == "exception":
                    status, reason = CampaignStatus.FAILED, result.metadata["error"]
                    break
                if result.status == "input_error":
                    status, reason = CampaignStatus.INCONCLUSIVE, "one or more inputs could not be sent"
                if config.inter_request_delay_ms > 0 and index + 1 < config.max_cases:
                    await asyncio.sleep(min(config.inter_request_delay_ms / 1000.0, max(0, deadline - time.monotonic())))
            if not campaign.results and status == CampaignStatus.COMPLETED:
                status, reason = CampaignStatus.INCONCLUSIVE, "no cases generated"
        except asyncio.CancelledError:
            manager.finish(campaign, CampaignStatus.CANCELLED, "execution cancelled")
            raise
        except Exception as exc:
            manager.finish(campaign, CampaignStatus.FAILED, f"{type(exc).__name__}: {exc}")
            raise
        manager.finish(campaign, status, reason)
        return campaign

    async def _execute_case(self, case: FuzzCase, timeout_s: float) -> FuzzResult:
        started = time.monotonic()
        response = None
        nrc = None
        error = None
        try:
            raw_response = await asyncio.wait_for(self.exchange(case.payload, timeout_s), timeout_s)
            if raw_response is not None and not isinstance(raw_response, bytes):
                raise TypeError("exchange must return bytes or None")
            response = raw_response
            if response is None or response == b"":
                suppressed = (
                    self.suppression_aware and response is None
                    and suppresses_positive_response(case.payload)
                )
                classification, status = (
                    ("suppressed", "suppressed") if suppressed else ("empty_response", "no_response")
                )
            elif response[0] == 0x7F:
                if len(response) != 3 or not case.payload or response[1] != case.payload[0]:
                    raise ProtocolError("negative response does not match request")
                nrc = response[2]
                if nrc in {0x11, 0x12, 0x31}:
                    classification, status = "negative_unsupported", "unsupported"
                elif nrc == 0x78:
                    classification, status = "negative_pending", "pending"
                elif nrc in {0x13, 0x22, 0x24, 0x33}:
                    classification, status = "negative_conditional", "conditional"
                else:
                    classification, status = "negative_error", "rejected"
            elif not case.payload or response[0] != case.payload[0] + 0x40:
                raise ProtocolError("positive response SID does not match request")
            else:
                classification, status = "positive", "supported"
        except (asyncio.TimeoutError, TimeoutError, IsoTpTimeoutError) as exc:
            classification, status, error = "timeout", "timeout", f"{type(exc).__name__}: {exc}"
        except (ProtocolError, FrameFormatError) as exc:
            classification, status, error = "protocol_error", "protocol_error", f"{type(exc).__name__}: {exc}"
        except TransportError as exc:
            classification, status, error = "transport_error", "transport_error", f"{type(exc).__name__}: {exc}"
        except ValueError as exc:
            classification, status, error = "input_error", "input_error", f"{type(exc).__name__}: {exc}"
        except Exception as exc:
            logger.exception("Campaign sender failed for case %s", case.case_id)
            classification, status, error = "exception", "exception", f"{type(exc).__name__}: {exc}"
        return FuzzResult(
            case_id=case.case_id, request_hex=case.payload.hex().upper(),
            response_hex=response.hex().upper() if response is not None else None,
            timing_ms=round((time.monotonic() - started) * 1000.0, 3),
            classification=classification, nrc=nrc, status=status,
            mutation_chain=list(case.mutation_chain), session_context=case.session_context,
            metadata={**case.metadata, "error": error},
        )
