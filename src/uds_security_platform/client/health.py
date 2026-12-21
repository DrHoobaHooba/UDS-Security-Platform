"""Explicit, read-only periodic health checks sharing the client's transaction lock."""

from __future__ import annotations

import asyncio
import json
import math
import time
from collections import deque
from pathlib import Path

from uds_security_platform.client.ecu_client import ECUClient
from uds_security_platform.client.isotp_adapter import IsoTpTransportAdapter
from uds_security_platform.core.exceptions import PlatformError
from uds_security_platform.transport.exceptions import IsoTpTimeoutError
from uds_security_platform.utils.logging import get_logger

logger = get_logger(__name__)


class HealthMonitor:
    """Observe dispatch telemetry and explicitly approved single-DID probes.

    Activity is not proof of target health. Failures are communication evidence,
    never a crash verdict. The caller must stop the monitor before disconnecting.
    """

    def __init__(
        self, client: ECUClient, *, did: int, approved_dids: list[int],
        mode: str, authorize_active: bool = False, interval_s: float = 1.0,
        timeout_s: float = 0.5, max_checks: int = 60,
        failure_threshold: int = 3, history_size: int = 256,
    ) -> None:
        if mode not in {"simulation", "hardware"}:
            raise ValueError("health monitoring requires explicit mode")
        if mode == "hardware" and authorize_active is not True:
            raise ValueError("hardware health monitoring requires authorize_active=True")
        if type(did) is not int or not 0 <= did <= 0xFFFF or did not in approved_dids:
            raise ValueError("health DID must be explicitly approved")
        if any(not math.isfinite(value) or value <= 0 for value in (interval_s, timeout_s)):
            raise ValueError("health interval/timeout must be finite and positive")
        if any(type(value) is not int or value < 1 for value in (max_checks, failure_threshold, history_size)):
            raise ValueError("health counts must be positive integers")
        if not isinstance(client.transport, IsoTpTransportAdapter) or client.transport.dispatcher is None:
            raise ValueError("health monitoring requires receive_dispatch=True")
        self.client, self.did, self.mode = client, did, mode
        self.interval_s, self.timeout_s = interval_s, timeout_s
        self.max_checks, self.failure_threshold = max_checks, failure_threshold
        self.history: deque[dict[str, object]] = deque(maxlen=history_size)
        self.state = "not_assessed"
        self.consecutive_failures = 0
        self.checks = 0
        self._task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        if self._task is not None:
            raise RuntimeError("health monitor already started")
        if not self.client.is_connected():
            raise RuntimeError("health client is not connected")
        self._task = asyncio.create_task(self._loop(), name="uds-health-monitor")

    async def stop(self) -> None:
        if self._task is None:
            return
        task, self._task = self._task, None
        if not task.done():
            task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    async def wait(self) -> None:
        if self._task is None:
            raise RuntimeError("health monitor not started")
        await asyncio.shield(self._task)

    def snapshot(self) -> dict[str, object]:
        transport = self.client.transport
        if not isinstance(transport, IsoTpTransportAdapter) or transport.dispatcher is None:
            raise RuntimeError("health transport changed")
        return {
            "mode": self.mode, "did": self.did, "state": self.state,
            "checks": self.checks, "consecutive_failures": self.consecutive_failures,
            "running": self._task is not None and not self._task.done(),
            "receive": transport.dispatcher.snapshot(), "observations": list(self.history),
            "limitation": "Communication evidence only; not independent ECU crash confirmation.",
        }

    def save(self, path: Path) -> None:
        path.write_text(json.dumps(self.snapshot(), indent=2), encoding="utf-8")

    async def _loop(self) -> None:
        request = b"\x22" + self.did.to_bytes(2, "big")
        try:
            for index in range(self.max_checks):
                if not self.client.is_connected():
                    self.state = "disconnected"
                    break
                observation: dict[str, object] = {
                    "monotonic_s": time.monotonic(), "request_hex": request.hex().upper(),
                }
                try:
                    response = await self.client.exchange(request, self.timeout_s)
                    positive = response is not None and response[:3] == b"\x62" + request[1:]
                    observation["response_hex"] = response.hex().upper() if response else None
                    observation["outcome"] = "responsive" if positive else "rejected"
                    if positive:
                        self.consecutive_failures = 0
                        self.state = "responsive"
                    else:
                        self.consecutive_failures = 0
                        self.state = "probe_rejected"
                except (IsoTpTimeoutError, asyncio.TimeoutError) as exc:
                    observation.update(outcome="timeout", error=f"{type(exc).__name__}: {exc}")
                    self.consecutive_failures += 1
                except (PlatformError, OSError) as exc:
                    observation.update(outcome="communication_error", error=f"{type(exc).__name__}: {exc}")
                    self.consecutive_failures += 1
                if self.consecutive_failures:
                    self.state = (
                        "communication_failure" if self.consecutive_failures >= self.failure_threshold
                        else "suspect"
                    )
                self.checks += 1
                self.history.append(observation)
                if index + 1 < self.max_checks:
                    await asyncio.sleep(self.interval_s)
        except asyncio.CancelledError:
            raise
        except Exception:
            self.state = "monitor_error"
            logger.exception("Health monitor failed")
            raise
