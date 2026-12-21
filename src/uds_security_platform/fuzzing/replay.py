"""Explicit ordered replay and bounded sequence delta-debugging."""

from __future__ import annotations

import asyncio
import json
import math
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .async_runner import AsyncCampaignRunner, Exchange
from .campaign import Campaign, CampaignConfig, CampaignManager, FuzzCase


def replay_cases(source: Campaign, *, case_ids: Sequence[str] | None = None) -> list[FuzzCase]:
    """Reconstruct exact recorded bytes in original order, never mutate or resume."""
    selected = set(case_ids) if case_ids is not None else None
    available = {result.case_id for result in source.results}
    if selected is not None and not selected <= available:
        raise ValueError("replay includes unknown case IDs")
    return [
        FuzzCase(
            payload=bytes.fromhex(result.request_hex), case_id=f"replay-{index:06d}",
            session_context=result.session_context,
            mutation_chain=list(result.mutation_chain),
            parent_seed_hex=result.request_hex,
            metadata={
                **result.metadata, "source_campaign_id": source.campaign_id,
                "source_case_id": result.case_id, "source_index": index,
            },
        )
        for index, result in enumerate(source.results)
        if selected is None or result.case_id in selected
    ]


def authorize_plan(
    payloads: Sequence[bytes], *, mode: str, authorize_active: bool,
    approved_requests: Sequence[bytes],
) -> None:
    if mode not in {"simulation", "hardware"}:
        raise ValueError("replay/minimization requires explicit mode")
    if mode == "hardware":
        if authorize_active is not True:
            raise ValueError("hardware replay/minimization requires authorize_active=True")
        allowed = set(approved_requests)
        if not payloads or any(payload not in allowed for payload in payloads):
            raise ValueError("every hardware request must be explicitly approved byte-for-byte")


async def replay_campaign(
    source: Campaign, manager: CampaignManager, exchange: Exchange, *, mode: str,
    case_ids: Sequence[str] | None = None, authorize_active: bool = False,
    approved_requests: Sequence[bytes] = (), max_cases: int = 1000,
    timeout_s: float = 1.0, max_duration_s: float = 60.0,
    suppression_aware: bool = False,
) -> Campaign:
    if type(max_cases) is not int or not 1 <= max_cases <= 10000:
        raise ValueError("max_cases must be in [1, 10000]")
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ValueError("replay timeout_s must be finite and positive")
    runner = AsyncCampaignRunner(
        exchange, max_duration_s=max_duration_s, suppression_aware=suppression_aware,
    )
    cases = replay_cases(source, case_ids=case_ids)
    if len(cases) > max_cases:
        raise ValueError("replay exceeds max_cases; explicitly select a smaller plan")
    authorize_plan(
        [case.payload for case in cases], mode=mode,
        authorize_active=authorize_active, approved_requests=approved_requests,
    )
    campaign = manager.create_campaign(CampaignConfig(
        name=f"replay-{source.campaign_id}", max_cases=max_cases,
        timeout_per_case_ms=timeout_s * 1000, inter_request_delay_ms=0,
        enable_state_awareness=False, target_sessions=[],
        extra={"source_campaign_id": source.campaign_id, "mode": mode, "replay": True},
    ))
    return await runner.run(campaign, manager, cases)


@dataclass
class MinimizationResult:
    status: str
    original_hex: list[str]
    minimized_hex: list[str]
    attempts: int = 0
    confirmed: bool = False
    trials: list[dict[str, object]] = field(default_factory=list)
    error: str | None = None


class SequenceMinimizer:
    """Remove sequence chunks while an explicitly supplied failure oracle holds.

    The oracle owns bench restoration/isolation between trials. No automatic
    reset, unlock, session restart, byte mutation or hidden recovery is performed.
    """

    def __init__(
        self, oracle: Callable[[tuple[bytes, ...]], Awaitable[bool]], *,
        max_attempts: int = 64, max_duration_s: float = 60.0,
        restore: Callable[[], Awaitable[bool]] | None = None,
    ) -> None:
        if type(max_attempts) is not int or not 4 <= max_attempts <= 1000:
            raise ValueError("max_attempts must be in [4, 1000]")
        if not math.isfinite(max_duration_s) or max_duration_s <= 0:
            raise ValueError("max_duration_s must be finite and positive")
        self.oracle, self.max_attempts, self.max_duration_s = oracle, max_attempts, max_duration_s
        self.restore = restore

    async def minimize(
        self, payloads: Sequence[bytes], *, output: Path, mode: str,
        authorize_active: bool = False, approved_requests: Sequence[bytes] = (),
        granularity: str = "sequence",
    ) -> MinimizationResult:
        if not payloads or len(payloads) > 10000 or any(
            not isinstance(payload, bytes) or not payload or len(payload) > 4095
            for payload in payloads
        ):
            raise ValueError("minimization requires 1..10000 nonempty ISO-TP byte payloads")
        if granularity not in {"sequence", "bytes"}:
            raise ValueError("granularity must be 'sequence' or 'bytes'")
        if granularity == "bytes" and mode == "hardware":
            raise ValueError("byte-level minimization is simulation-only")
        authorize_plan(payloads, mode=mode, authorize_active=authorize_active, approved_requests=approved_requests)
        if mode == "hardware" and self.restore is None:
            raise ValueError("hardware minimization requires an explicit restore callback")
        current = tuple(payloads)
        result = MinimizationResult("running", [p.hex().upper() for p in current], [p.hex().upper() for p in current])
        deadline = 0.0

        def save() -> None:
            output.write_text(json.dumps({**asdict(result), "mode": mode,
                "granularity": granularity,
                "limitation": "Minimization is not independent ECU crash confirmation or proof of global minimality."},
                indent=2), encoding="utf-8")

        async def test(candidate: tuple[bytes, ...]) -> bool:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or result.attempts >= self.max_attempts:
                raise TimeoutError("minimization budget exhausted")
            result.attempts += 1
            if self.restore is not None:
                restored = await asyncio.wait_for(self.restore(), remaining)
                if type(restored) is not bool or not restored:
                    raise RuntimeError("trial environment restoration was not confirmed")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("minimization budget exhausted during restoration")
            matched = await asyncio.wait_for(self.oracle(candidate), remaining)
            if type(matched) is not bool:
                raise TypeError("minimization oracle must return bool")
            result.trials.append({"requests": [p.hex().upper() for p in candidate], "matched": matched})
            save()
            return matched

        try:
            save()
            deadline = time.monotonic() + self.max_duration_s
            first = await test(current)
            second = await test(current)
            if not first or not second:
                result.status = "not_reproducible"
                return result
            byte_level = granularity == "bytes"
            partitions = 2
            while (
                (len(current) >= 2 if not byte_level
                 else any(len(payload) >= 2 for payload in current))
                and result.attempts < self.max_attempts - 2
            ):
                unit_count = (
                    len(current) if not byte_level
                    else max((len(payload) for payload in current), default=0)
                )
                chunk = math.ceil(unit_count / partitions)
                reduced = False
                if not byte_level:
                    candidates = (
                        current[:start] + current[start + chunk:]
                        for start in range(0, len(current), chunk)
                    )
                else:
                    candidates = (
                        current[:index] + (
                            payload[:start] + payload[start + chunk:],
                        ) + current[index + 1:]
                        for index, payload in enumerate(current)
                        if len(payload) > 1
                        for start in range(0, len(payload), chunk)
                    )
                for candidate in candidates:
                    if result.attempts >= self.max_attempts - 2:
                        break
                    if (not byte_level and not candidate) or any(
                        not payload for payload in candidate
                    ):
                        continue
                    if await test(candidate):
                        current = candidate
                        result.minimized_hex = [p.hex().upper() for p in current]
                        partitions = max(2, partitions - 1)
                        reduced = True
                        break
                if not reduced:
                    if partitions >= unit_count:
                        break
                    partitions = min(unit_count, partitions * 2)
            final_first = await test(current)
            final_second = await test(current)
            result.confirmed = final_first and final_second
            reduced = (
                len(current) < len(payloads) if not byte_level
                else sum(map(len, current)) < sum(map(len, payloads))
            )
            result.status = (
                ("reduced" if reduced else "unchanged")
                if result.confirmed else "unstable"
            )
        except (asyncio.TimeoutError, TimeoutError) as exc:
            result.status, result.error = "budget_exhausted", str(exc)
        except asyncio.CancelledError:
            result.status = "cancelled"
            raise
        except Exception as exc:
            result.status, result.error = "failed", f"{type(exc).__name__}: {exc}"
            raise
        finally:
            save()
        return result
