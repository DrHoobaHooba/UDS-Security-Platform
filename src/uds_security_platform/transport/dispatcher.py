"""Opt-in bounded, single-reader dispatch for one diagnostic channel."""

from __future__ import annotations

import math
import time
from collections import deque
from dataclasses import asdict, dataclass
from threading import Condition, Event, Thread

from uds_security_platform.transport.base import TransportFrame, TransportInterface
from uds_security_platform.transport.exceptions import (
    ConnectionStateError,
    ReceiveError,
)
from uds_security_platform.transport.models import IsoTpChannelConfig
from uds_security_platform.utils.logging import get_logger

logger = get_logger(__name__)


@dataclass
class ReceiveTelemetry:
    frames: int = 0
    diagnostic_frames: int = 0
    error_frames: int = 0
    unrelated_frames: int = 0
    queue_overflows: int = 0
    last_frame_at: float | None = None
    failure: str | None = None
    running: bool = False


class ReceiveDispatcher(TransportInterface):
    """Own raw receives; deliver matching frames to ISO-TP and count all traffic.

    Queue overflow is fatal to the transaction path, never silent packet loss.
    Raw transport must support concurrent send/receive as its interface requires.
    """

    def __init__(
        self, transport: TransportInterface, channel: IsoTpChannelConfig,
        *, capacity: int = 1024, poll_s: float = 0.02,
    ) -> None:
        if type(capacity) is not int or capacity < 1:
            raise ValueError("dispatcher capacity must be positive")
        if not math.isfinite(poll_s) or not 0 < poll_s <= 1:
            raise ValueError("dispatcher poll_s must be in (0, 1]")
        self.raw = transport
        self.channel = channel
        self.capacity, self.poll_s = capacity, poll_s
        self._condition = Condition()
        self._stop = Event()
        self._queue: deque[TransportFrame] = deque()
        self._thread: Thread | None = None
        self._failure: Exception | None = None
        self._telemetry = ReceiveTelemetry()

    def snapshot(self) -> dict[str, object]:
        with self._condition:
            return asdict(self._telemetry)

    def connect(self) -> None:
        if self._thread is not None:
            raise ConnectionStateError("dispatcher is already connected")
        self.raw.connect()
        self._stop.clear()
        with self._condition:
            self._queue.clear()
            self._failure = None
            self._telemetry = ReceiveTelemetry(running=True)
        thread = Thread(target=self._read_loop, name="uds-can-receiver", daemon=True)
        try:
            thread.start()
        except RuntimeError:
            with self._condition:
                self._telemetry.running = False
            self.raw.disconnect()
            raise
        self._thread = thread

    def disconnect(self) -> None:
        self._stop.set()
        with self._condition:
            self._condition.notify_all()
        if self._thread is not None:
            # Drain a driver receive before closing it. Driver deadlines still apply.
            self._thread.join()
            self._thread = None
        try:
            self.raw.disconnect()
        finally:
            with self._condition:
                self._telemetry.running = False

    def send(self, frame: TransportFrame) -> None:
        with self._condition:
            self._raise_failure()
            if not self._telemetry.running:
                raise ConnectionStateError("dispatcher is not running")
        self.raw.send(frame)

    def receive(self, timeout_s: float) -> TransportFrame | None:
        if not math.isfinite(timeout_s) or timeout_s < 0:
            raise ValueError("receive timeout must be finite and non-negative")
        deadline = time.monotonic() + timeout_s
        with self._condition:
            while True:
                self._raise_failure()
                if self._queue:
                    return self._queue.popleft()
                if self._stop.is_set():
                    raise ConnectionStateError("dispatcher stopped")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._condition.wait(remaining)

    def _raise_failure(self) -> None:
        if self._failure is not None:
            raise ReceiveError(f"receive dispatcher failed: {self._failure}") from self._failure

    def _read_loop(self) -> None:
        try:
            while not self._stop.is_set():
                frame = self.raw.receive(self.poll_s)
                if frame is None:
                    continue
                with self._condition:
                    stats = self._telemetry
                    stats.frames += 1
                    stats.last_frame_at = time.monotonic()
                    if frame.is_error_frame:
                        stats.error_frames += 1
                    elif (
                        frame.arbitration_id == self.channel.rx_id
                        and frame.is_extended_id == self.channel.is_extended_id
                        and not frame.is_remote_frame
                        and (
                            self.channel.rx_address is None
                            or (
                                len(frame.payload) >= 1
                                and frame.payload[0] == self.channel.rx_address
                            )
                        )
                    ):
                        stats.diagnostic_frames += 1
                        if len(self._queue) >= self.capacity:
                            stats.queue_overflows += 1
                            raise ReceiveError("diagnostic receive queue overflow")
                        self._queue.append(frame)
                        self._condition.notify_all()
                    else:
                        stats.unrelated_frames += 1
        except Exception as exc:
            logger.exception("CAN receive dispatcher stopped")
            with self._condition:
                self._failure = exc
                self._telemetry.failure = f"{type(exc).__name__}: {exc}"
                self._condition.notify_all()
        finally:
            with self._condition:
                self._telemetry.running = False
