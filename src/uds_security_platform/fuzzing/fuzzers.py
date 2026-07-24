"""State-aware, session-aware UDS fuzzers for professional security assessment."""

from __future__ import annotations

import asyncio
import inspect
import time
from abc import ABC, abstractmethod
from threading import Thread
from time import perf_counter
from typing import Any, Awaitable, Callable

from ..fuzzing.campaign import FuzzCase, FuzzResult, Campaign, CampaignManager
from ..fuzzing.coverage import ProtocolCoverage
from ..fuzzing.crash_detector import CrashDetector, AnomalyRecord
from ..fuzzing.mutation import MutationEngine


RequestSender = Callable[[bytes], bytes | Awaitable[bytes]]


def _run_awaitable(awaitable: Awaitable[bytes]) -> bytes:
    """Bridge async sender to synchronous execution context."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(awaitable)

    box: dict[str, Any] = {}

    def _runner() -> None:
        loop = asyncio.new_event_loop()
        try:
            box["result"] = loop.run_until_complete(awaitable)
        except Exception as exc:
            box["error"] = exc
        finally:
            loop.close()

    t = Thread(target=_runner, daemon=True)
    t.start()
    t.join()
    if "error" in box:
        raise box["error"]
    return box["result"]


def _send_sync(sender: RequestSender, payload: bytes) -> tuple[bytes | None, float, Exception | None]:
    """Send a payload and return (response, timing_ms, error)."""
    start = perf_counter()
    response = None
    error = None
    try:
        raw = sender(payload)
        if inspect.isawaitable(raw):
            raw = _run_awaitable(raw)
        response = raw
    except Exception as exc:
        error = exc
    elapsed = round((perf_counter() - start) * 1000.0, 3)
    return response, elapsed, error


def _classify_response(response: bytes | None, error: Exception | None) -> tuple[str, int | None]:
    """Return (status, nrc) classification."""
    if error is not None:
        return "exception", None
    if response is None or len(response) == 0:
        return "no_response", None
    if response[0] == 0x7F:
        nrc = response[2] if len(response) >= 3 else None
        if nrc in (0x11, 0x12, 0x31):
            return "unsupported", nrc
        if nrc == 0x78:
            return "pending", nrc
        return "rejected", nrc
    if response[0] >= 0x40:
        return "supported", None
    return "malformed", None


class StateContext:
    """ECU communication state context for state-aware fuzzing."""

    def __init__(
        self,
        sender: RequestSender,
        session: int = 0x01,
        security_level: int | None = None,
        tester_present_interval_ms: float = 2000.0,
    ) -> None:
        self.sender = sender
        self.session = session
        self.security_level = security_level
        self.tester_present_interval_ms = tester_present_interval_ms
        self._last_tp_time = 0.0

    def establish_session(self, session: int) -> bool:
        """Send DiagnosticSessionControl and verify response."""
        request = bytes([0x10, session])
        response, _, error = _send_sync(self.sender, request)
        if error is None and response and response[0] == 0x50:
            self.session = session
            return True
        return False

    def send_tester_present(self) -> None:
        """Send TesterPresent to keep session alive."""
        now = time.monotonic() * 1000.0
        if now - self._last_tp_time >= self.tester_present_interval_ms:
            _send_sync(self.sender, bytes([0x3E, 0x80]))  # suppressPosRspMsgIndicationBit
            self._last_tp_time = now

    def reset_to_default(self) -> None:
        """Return ECU to default session."""
        _send_sync(self.sender, bytes([0x10, 0x01]))
        self.session = 0x01
        self.security_level = None


class BaseFuzzer(ABC):
    """Base class for all professional-grade UDS fuzzers."""

    name: str = "base"

    def __init__(
        self,
        sender: RequestSender,
        mutation_engine: MutationEngine | None = None,
        crash_detector: CrashDetector | None = None,
        inter_request_delay_ms: float = 0.0,
        max_cases: int = 1000,
    ) -> None:
        self.sender = sender
        self.engine = mutation_engine or MutationEngine()
        self.detector = crash_detector or CrashDetector()
        self.delay_s = inter_request_delay_ms / 1000.0
        self.max_cases = max_cases
        self._paused = False
        self._cancelled = False

    def pause(self) -> None:
        self._paused = True

    def resume(self) -> None:
        self._paused = False

    def cancel(self) -> None:
        self._cancelled = True

    @abstractmethod
    def generate_cases(self) -> list[FuzzCase]:
        """Generate the ordered list of test cases."""

    def execute(
        self,
        campaign: Campaign | None = None,
        manager: CampaignManager | None = None,
        checkpoint_interval: int = 500,
    ) -> list[FuzzResult]:
        """Execute all cases and return results."""
        cases = self.generate_cases()[: self.max_cases]
        results: list[FuzzResult] = []

        for idx, case in enumerate(cases):
            if self._cancelled:
                break

            while self._paused:
                time.sleep(0.1)

            result = self._run_case(case)
            results.append(result)

            if campaign and manager:
                manager.record_result(campaign, result)
                if idx % checkpoint_interval == 0:
                    manager.checkpoint(campaign, idx)

            if self.delay_s > 0:
                time.sleep(self.delay_s)

        return results

    def _run_case(self, case: FuzzCase) -> FuzzResult:
        response, timing_ms, error = _send_sync(self.sender, case.payload)
        status, nrc = _classify_response(response, error)
        anomalies = self.detector.inspect(case.payload, response, error, timing_ms)

        return FuzzResult(
            case_id=case.case_id,
            request_hex=case.payload.hex().upper(),
            response_hex=response.hex().upper() if response else None,
            timing_ms=timing_ms,
            classification=status,
            nrc=nrc,
            status=status,
            anomalies=[
                {
                    "type": a.anomaly_type,
                    "severity": a.severity,
                    "description": a.description,
                    "detector": a.detector_name,
                }
                for a in anomalies
            ],
            mutation_chain=case.mutation_chain,
            session_context=case.session_context,
            metadata=case.metadata,
        )


class ServiceFuzzer(BaseFuzzer):
    """Probe all UDS service IDs including OEM-reserved range."""

    name = "service_fuzzer"

    def __init__(self, sender: RequestSender, include_oem: bool = True, **kwargs: Any) -> None:
        super().__init__(sender, **kwargs)
        self.include_oem = include_oem

    def generate_cases(self) -> list[FuzzCase]:
        sids = list(range(0x00, 0x100))
        cases = []
        for sid in sids:
            cases.append(FuzzCase(
                payload=bytes([sid]),
                service_id=sid,
                metadata={"fuzzer": self.name, "sid": f"0x{sid:02X}"},
            ))
            # Also send with empty subfunction
            cases.append(FuzzCase(
                payload=bytes([sid, 0x00]),
                service_id=sid,
                metadata={"fuzzer": self.name, "sid": f"0x{sid:02X}", "with_subfunction": True},
            ))
        return cases


class SubfunctionFuzzer(BaseFuzzer):
    """Exhaustively fuzz subfunctions for a target service."""

    name = "subfunction_fuzzer"

    def __init__(
        self,
        sender: RequestSender,
        service_id: int,
        start: int = 0x00,
        end: int = 0xFF,
        **kwargs: Any,
    ) -> None:
        super().__init__(sender, **kwargs)
        self.service_id = service_id
        self.start = start
        self.end = end

    def generate_cases(self) -> list[FuzzCase]:
        cases = []
        for sub in range(self.start, self.end + 1):
            cases.append(FuzzCase(
                payload=bytes([self.service_id, sub]),
                service_id=self.service_id,
                subfunction=sub,
                metadata={"fuzzer": self.name},
            ))
        return cases


class LengthFuzzer(BaseFuzzer):
    """Fuzz message lengths: zero, one, extreme long, and intermediate lengths."""

    name = "length_fuzzer"

    def __init__(
        self,
        sender: RequestSender,
        service_id: int,
        **kwargs: Any,
    ) -> None:
        super().__init__(sender, **kwargs)
        self.service_id = service_id

    def generate_cases(self) -> list[FuzzCase]:
        lengths = [0, 1, 2, 3, 4, 6, 7, 8, 12, 16, 32, 64, 128, 255, 256, 512, 1024, 4094, 4095]
        cases = []
        for length in lengths:
            payload = bytes([self.service_id]) + (b"\x00" * length)
            cases.append(FuzzCase(
                payload=payload,
                service_id=self.service_id,
                metadata={"fuzzer": self.name, "length": length},
            ))
            # Also try with 0xFF padding
            payload_ff = bytes([self.service_id]) + (b"\xFF" * length)
            cases.append(FuzzCase(
                payload=payload_ff,
                service_id=self.service_id,
                metadata={"fuzzer": self.name, "length": length, "pad": "0xFF"},
            ))
        return cases


class PayloadMutationFuzzer(BaseFuzzer):
    """Mutate payload corpus using the pluggable mutation engine."""

    name = "payload_mutation_fuzzer"

    def __init__(
        self,
        sender: RequestSender,
        service_id: int,
        seed_payloads: list[bytes] | None = None,
        iterations: int = 500,
        mutation_rounds: int = 2,
        **kwargs: Any,
    ) -> None:
        super().__init__(sender, **kwargs)
        self.service_id = service_id
        self.seeds = seed_payloads or [bytes([service_id])]
        self.iterations = iterations
        self.mutation_rounds = mutation_rounds

    def generate_cases(self) -> list[FuzzCase]:
        cases: list[FuzzCase] = []
        seed_pool = list(self.seeds)

        for i in range(self.iterations):
            seed = seed_pool[i % len(seed_pool)]
            strategy_names: list[str] = []

            # Track which strategies were applied
            mutated = seed
            for _ in range(self.mutation_rounds):
                chosen = self.engine._select_strategy()
                mutated = chosen.mutate(mutated, self.engine._rng)
                strategy_names.append(chosen.name)

            cases.append(FuzzCase(
                payload=mutated,
                service_id=self.service_id,
                parent_seed_hex=seed.hex().upper(),
                mutation_chain=strategy_names,
                metadata={"fuzzer": self.name, "iteration": i},
            ))

        return cases


class StateAwareFuzzer(BaseFuzzer):
    """Fuzz services in the correct session context using state management."""

    name = "state_aware_fuzzer"

    def __init__(
        self,
        sender: RequestSender,
        service_configs: list[dict[str, Any]],
        state_context: StateContext | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(sender, **kwargs)
        self.service_configs = service_configs
        self.state = state_context or StateContext(sender)

    def generate_cases(self) -> list[FuzzCase]:
        """Generate cases parameterized by session context."""
        cases = []
        for config in self.service_configs:
            service_id = config.get("service_id", 0x22)
            session = config.get("session", 0x01)
            seed = config.get("seed", bytes([service_id]))
            iterations = config.get("iterations", 100)

            for i in range(iterations):
                mutated = self.engine.mutate(seed, rounds=self.mutation_rounds if hasattr(self, 'mutation_rounds') else 1)
                cases.append(FuzzCase(
                    payload=mutated,
                    service_id=service_id,
                    session_context=session,
                    parent_seed_hex=seed.hex().upper(),
                    metadata={"fuzzer": self.name, "required_session": session},
                ))
        return cases

    def execute(
        self,
        campaign: Campaign | None = None,
        manager: CampaignManager | None = None,
        checkpoint_interval: int = 500,
    ) -> list[FuzzResult]:
        """Execute with session establishment before each service group."""
        cases = self.generate_cases()[: self.max_cases]
        results: list[FuzzResult] = []
        current_session: int | None = None

        for idx, case in enumerate(cases):
            if self._cancelled:
                break
            while self._paused:
                time.sleep(0.1)

            # Establish required session if different from current
            required_session = case.session_context or 0x01
            if required_session != current_session:
                if required_session != 0x01:
                    self.state.establish_session(required_session)
                else:
                    self.state.reset_to_default()
                current_session = required_session

            # Keep session alive
            self.state.send_tester_present()

            result = self._run_case(case)
            results.append(result)

            if campaign and manager:
                manager.record_result(campaign, result)
                if idx % checkpoint_interval == 0:
                    manager.checkpoint(campaign, idx)

            if self.delay_s > 0:
                time.sleep(self.delay_s)

        return results


class SecurityAccessFuzzer(BaseFuzzer):
    """Targeted fuzzer for SecurityAccess (0x27) key/seed space."""

    name = "security_access_fuzzer"

    def __init__(
        self,
        sender: RequestSender,
        security_levels: list[int] | None = None,
        key_iterations: int = 200,
        seed_replay_count: int = 50,
        **kwargs: Any,
    ) -> None:
        super().__init__(sender, **kwargs)
        self.levels = security_levels or [0x01, 0x03, 0x05, 0x11, 0x13]
        self.key_iterations = key_iterations
        self.seed_replay_count = seed_replay_count

    def generate_cases(self) -> list[FuzzCase]:
        cases: list[FuzzCase] = []

        for level in self.levels:
            seed_sub = (level * 2) - 1
            key_sub = level * 2

            # Seed request cases
            for _ in range(self.seed_replay_count):
                cases.append(FuzzCase(
                    payload=bytes([0x27, seed_sub]),
                    service_id=0x27,
                    subfunction=seed_sub,
                    security_level=level,
                    metadata={"fuzzer": self.name, "type": "seed_request", "level": level},
                ))

            # Key submission with random/boundary key values
            for i in range(self.key_iterations):
                key_len = [2, 4, 6, 8][i % 4]
                if i % 5 == 0:
                    key_bytes = bytes([0x00] * key_len)
                elif i % 5 == 1:
                    key_bytes = bytes([0xFF] * key_len)
                else:
                    import random
                    key_bytes = bytes([random.randrange(256) for _ in range(key_len)])

                cases.append(FuzzCase(
                    payload=bytes([0x27, key_sub]) + key_bytes,
                    service_id=0x27,
                    subfunction=key_sub,
                    security_level=level,
                    metadata={"fuzzer": self.name, "type": "key_submission", "level": level},
                ))

        return cases


class ProgrammingFuzzer(BaseFuzzer):
    """Security assessment fuzzer for RequestDownload/TransferData/RequestTransferExit."""

    name = "programming_fuzzer"

    def __init__(
        self,
        sender: RequestSender,
        base_addresses: list[int] | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(sender, **kwargs)
        self.base_addresses = base_addresses or [
            0x00000000, 0x00000001, 0x7FFFFFFF, 0x80000000,
            0xDEADBEEF, 0xFFFFFFFF, 0x08000000, 0x20000000,
        ]

    def generate_cases(self) -> list[FuzzCase]:
        cases: list[FuzzCase] = []

        # RequestDownload (0x34) fuzzing
        for addr in self.base_addresses:
            for length in [0x00, 0x01, 0x100, 0xFFFF, 0xFFFFFFFF]:
                # ALFID: 4 address bytes, 4 length bytes
                alfid = 0x44
                payload = (
                    bytes([0x34, 0x00, alfid])
                    + addr.to_bytes(4, "big")
                    + length.to_bytes(4, "big")
                )
                cases.append(FuzzCase(
                    payload=payload,
                    service_id=0x34,
                    metadata={"fuzzer": self.name, "type": "request_download",
                              "address": f"0x{addr:08X}", "length": length},
                ))

        # TransferData (0x36) fuzzing
        for block_seq in [0x00, 0x01, 0x80, 0xFF]:
            for data_len in [0, 1, 7, 8, 255]:
                payload = bytes([0x36, block_seq]) + bytes([0xAA] * data_len)
                cases.append(FuzzCase(
                    payload=payload,
                    service_id=0x36,
                    metadata={"fuzzer": self.name, "type": "transfer_data", "block": block_seq},
                ))

        # RequestTransferExit (0x37) with various trailing data
        for trailing in [b"", b"\x00", b"\xFF\xFF\xFF\xFF"]:
            cases.append(FuzzCase(
                payload=bytes([0x37]) + trailing,
                service_id=0x37,
                metadata={"fuzzer": self.name, "type": "transfer_exit"},
            ))

        return cases


class IsoTpLayerFuzzer(BaseFuzzer):
    """Fuzz the ISO-TP transport layer with malformed/edge-case frames.

    Note: This fuzzer requires direct CAN frame injection capability.
    Use with a transport that supports raw frame sending.
    """

    name = "isotp_layer_fuzzer"

    def __init__(
        self,
        sender: RequestSender,
        target_id: int = 0x7DF,
        **kwargs: Any,
    ) -> None:
        super().__init__(sender, **kwargs)
        self.target_id = target_id

    def generate_cases(self) -> list[FuzzCase]:
        cases: list[FuzzCase] = []

        # Single Frame (SF) edge cases
        for length in [0x00, 0x07, 0x08, 0x0F]:  # 0x00 = invalid, 0x07 = max valid
            cases.append(FuzzCase(
                payload=bytes([length & 0x0F]) + bytes([0xAA] * 7),
                metadata={"fuzzer": self.name, "type": "sf", "length": length},
            ))

        # First Frame (FF) edge cases
        for total in [0x0000, 0x0001, 0x0007, 0x0008, 0x0FFF]:
            ff = bytes([0x10 | ((total >> 8) & 0x0F), total & 0xFF]) + bytes([0xAA] * 6)
            cases.append(FuzzCase(
                payload=ff,
                metadata={"fuzzer": self.name, "type": "ff", "total": total},
            ))

        # Consecutive Frames (CF) with bad sequence numbers
        for sn in [0x00, 0x01, 0x0F, 0x10, 0xFF]:
            cf = bytes([0x20 | (sn & 0x0F)]) + bytes([0xAA] * 7)
            cases.append(FuzzCase(
                payload=cf,
                metadata={"fuzzer": self.name, "type": "cf", "sn": sn},
            ))

        # Flow Control (FC) fuzzing
        for fs in [0x00, 0x01, 0x02, 0x03, 0x0F]:  # 0x02/0x03 = overflow/reserved
            for bs in [0x00, 0x01, 0xFF]:
                for stmin in [0x00, 0x7F, 0xF1, 0xF9, 0xFF]:
                    fc = bytes([0x30 | (fs & 0x0F), bs, stmin]) + bytes([0x00] * 5)
                    cases.append(FuzzCase(
                        payload=fc,
                        metadata={"fuzzer": self.name, "type": "fc",
                                  "fs": fs, "bs": bs, "stmin": stmin},
                    ))

        return cases


class ProtocolRobustnessFuzzer(BaseFuzzer):
    """Test protocol robustness: malformed, chained, timing, and confusion attacks."""

    name = "protocol_robustness_fuzzer"

    def __init__(self, sender: RequestSender, **kwargs: Any) -> None:
        super().__init__(sender, **kwargs)

    def generate_cases(self) -> list[FuzzCase]:
        cases: list[FuzzCase] = []

        # Empty payloads for every service
        for sid in range(0x10, 0x40):
            cases.append(FuzzCase(
                payload=bytes([sid]),
                service_id=sid,
                metadata={"fuzzer": self.name, "type": "minimal_request"},
            ))

        # Mismatched service ID in payload vs SID byte
        for sid in [0x22, 0x27, 0x31, 0x34]:
            for fake_sid in [0x00, 0xFF, 0x7F, sid ^ 0x40]:
                cases.append(FuzzCase(
                    payload=bytes([fake_sid, sid, 0x00]),
                    service_id=sid,
                    metadata={"fuzzer": self.name, "type": "sid_mismatch"},
                ))

        # Service chaining: rapid back-to-back requests without waiting
        for sid_a, sid_b in [(0x10, 0x27), (0x27, 0x31), (0x22, 0x2E)]:
            cases.append(FuzzCase(
                payload=bytes([sid_a, 0x03]) + bytes([sid_b, 0x01]),
                metadata={"fuzzer": self.name, "type": "service_chain"},
            ))

        # Requests with all-zero DID/routine fields
        for sid, field_bytes in [
            (0x22, b"\x00\x00"),
            (0x2E, b"\x00\x00"),
            (0x31, b"\x01\x00\x00"),
        ]:
            cases.append(FuzzCase(
                payload=bytes([sid]) + field_bytes,
                service_id=sid,
                metadata={"fuzzer": self.name, "type": "zero_fields"},
            ))

        # All-0xFF payloads of various lengths
        for length in [1, 2, 4, 8, 16, 64, 256]:
            cases.append(FuzzCase(
                payload=bytes([0xFF] * length),
                metadata={"fuzzer": self.name, "type": "all_ff", "length": length},
            ))

        return cases
