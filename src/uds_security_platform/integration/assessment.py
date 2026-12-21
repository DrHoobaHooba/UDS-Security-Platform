"""Explicit-mode, bounded read-only assessments with streamed wire evidence."""

from __future__ import annotations

import asyncio
import json
import math
import sys
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict
from datetime import datetime, timezone
from functools import partial
from hashlib import sha256
from html import escape
from pathlib import Path
from threading import Event, RLock
from typing import TextIO

from uds_security_platform import __version__
from uds_security_platform.client.doip_adapter import DoipTransportAdapter
from uds_security_platform.client.ecu_client import ECUClient
from uds_security_platform.client.isotp_adapter import (
    IsoTpTransportAdapter,
    run_transport_io,
)
from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import (
    ConfigurationError,
    PlatformError,
    ProtocolError,
)
from uds_security_platform.fuzzing.campaign import (
    Campaign,
    CampaignConfig,
    CampaignManager,
    CampaignStatus,
    FuzzCase,
    FuzzResult,
)
from uds_security_platform.protocol.uds.description import load_description
from uds_security_platform.protocol.uds.memory import encode_memory_read
from uds_security_platform.transport.base import TransportFrame, TransportInterface
from uds_security_platform.transport.can.adapter import PythonCanTransport
from uds_security_platform.transport.doip_tcp import (
    DoipError,
    DoipTcpTransport,
    DoipTimeoutError,
)
from uds_security_platform.transport.exceptions import (
    FrameFormatError,
    IsoTpTimeoutError,
)
from uds_security_platform.transport.models import (
    CanConnectionConfig,
    IsoTpChannelConfig,
)
from uds_security_platform.utils.logging import get_logger

from .simulation import SimulatedEcuTransport, simulation_did_values

TransportFactory = Callable[[CanConnectionConfig], TransportInterface]
logger = get_logger(__name__)


def _optional_read_requests(config: AppConfig) -> list[tuple[int, int | None, bytes]]:
    requests: list[tuple[int, int | None, bytes]] = []
    if config.assessment.read_dtc_information:
        requests.extend(
            (0x19, None, payload)
            for payload in (
                b"\x19\x01\xff", b"\x19\x02\xff", b"\x19\x07\xff\xff", b"\x19\x0a",
            )
        )
    if config.assessment.read_scaling_data_by_identifier:
        requests.extend(
            (0x24, did, b"\x24" + did.to_bytes(2, "big"))
            for did in dict.fromkeys(config.assessment.dids)
        )
    if config.assessment.read_memory_by_address:
        requests.extend(
            (0x23, None, encode_memory_read(address, size))
            for address, size in config.assessment.decoded_memory_reads()
        )
    return requests


class _EvidenceLog:
    """Write serialized assessment events with stage and case provenance."""

    def __init__(
        self, handle: TextIO, run_id: str, mode: str, *, kind: str = "can",
    ) -> None:
        self.handle = handle
        self.run_id = run_id
        self.mode = mode
        self.kind = kind
        self.stage = "connection"
        self.case_id: str | None = None
        self._record_lock = RLock()

    def record(self, event: str, **fields: object) -> None:
        with self._record_lock:
            self._record(event, **fields)

    def _record(self, event: str, **fields: object) -> None:
        self.handle.write(
            json.dumps(
                {
                    "schema_version": 1,
                    "run_id": self.run_id,
                    "mode": self.mode,
                    "simulation": self.mode == "simulation",
                    "observed_at": datetime.now(timezone.utc).isoformat(),
                    "monotonic_s": time.monotonic(),
                    "stage": self.stage,
                    "case_id": self.case_id,
                    "event": event,
                    **({"transport": "doip"} if self.kind == "doip" else {}),
                    **fields,
                }
            )
            + "\n"
        )
        self.handle.flush()


class _EvidenceTransport(_EvidenceLog, TransportInterface):
    """Observe the sole CAN receive path without consuming frames independently."""

    def __init__(
        self, transport: TransportInterface, handle: TextIO, run_id: str, mode: str
    ) -> None:
        super().__init__(handle, run_id, mode)
        self.transport = transport
        self.observed_frames = 0
        self.error_frames = 0

    def connect(self) -> None:
        self.transport.connect()
        self.record("connected")

    def disconnect(self) -> None:
        self.transport.disconnect()
        self.record("disconnected")

    def send(self, frame: TransportFrame) -> None:
        self.record("tx_attempt", frame=self._frame(frame))
        self.transport.send(frame)
        self.record("tx", frame=self._frame(frame))

    def receive(self, timeout_s: float) -> TransportFrame | None:
        frame = self.transport.receive(timeout_s)
        if frame is not None:
            self.observed_frames += 1
            self.error_frames += int(frame.is_error_frame)
            self.record("rx", frame=self._frame(frame))
        return frame

    @staticmethod
    def _frame(frame: TransportFrame) -> dict[str, object]:
        return {**asdict(frame), "payload": frame.payload.hex().upper()}


class AssessmentRunner:
    """Read-only vertical slice; no writes, resets, unlock attempts or routines.

    Observation is synchronous on the single receive path, not a continuous
    independent watchdog. Results are observations, not vulnerability verdicts.
    """

    def __init__(
        self,
        config: AppConfig,
        transport_factory: TransportFactory = PythonCanTransport,
        *, receive_dispatch: bool = False,
    ) -> None:
        self.config = config
        self.transport_factory = transport_factory
        self.receive_dispatch = receive_dispatch
        self.cancelled = Event()
        self.description = (
            load_description(
                Path(config.description.file),
                variant=config.description.variant,
                services=config.description.services,
            )
            if config.description.file
            else None
        )

    def cancel(self) -> None:
        self.cancelled.set()

    def _plan_cases(
        self, optional_requests: list[tuple[int, int | None, bytes]],
    ) -> list[FuzzCase]:
        target = self.config.assessment
        valid_only = target.valid_only or not self.config.access_profile.allow_malformed_reads
        did_case_count = max(0, target.max_cases - len(optional_requests))
        cases: list[FuzzCase] = []
        for index in range(target.max_cases):
            if index < did_case_count:
                did = target.dids[(index if valid_only else index // 3) % len(target.dids)]
                valid = b"\x22" + did.to_bytes(2, "big")
                is_valid = valid_only or index % 3 == 0
                payload = valid if valid_only else (valid, b"\x22", valid + b"\x00")[index % 3]
                service_id = 0x22
            else:
                service_id, did, payload = optional_requests[index - did_case_count]
                is_valid = True
            cases.append(FuzzCase(
                payload=payload,
                case_id=f"case-{index:04d}",
                service_id=service_id,
                metadata={
                    "generator_version": 1,
                    "expected": "positive_or_nrc" if is_valid else "nrc_13",
                    "did": did,
                    "service_id": service_id,
                    "service_name": (
                        next(
                            service.name for service in self.description.services
                            if service.did == did
                        )
                        if self.description is not None and service_id == 0x22
                        else None
                    ),
                },
            ))
        return cases

    def preview(
        self, mode: str, *, active_authorized: bool = False, transport: str = "can",
    ) -> dict[str, object]:
        """Validate and preview the active plan without connecting or writing artifacts."""
        if transport == "doip":
            self._doip_transport(mode, active_authorized, False)
        elif transport == "can":
            self._channel(mode, active_authorized, False)
        else:
            raise ConfigurationError("assessment transport must be can or doip")
        if mode == "simulation":
            simulation_did_values(self.config, self.description)
            self.config.simulation.decoded_dtcs()
            self.config.simulation.decoded_scenarios()
            self.config.simulation.decoded_memory_regions()
        optional = _optional_read_requests(self.config)
        cases = self._plan_cases(optional)
        baseline = (b"\x22" + self.config.assessment.dids[0].to_bytes(2, "big")).hex().upper()
        return {
            "mode": mode,
            **({"transport": "doip"} if transport == "doip" else {}),
            "baseline_request_hex": baseline,
            "case_budget": self.config.assessment.max_cases,
            "max_duration_s": self.config.assessment.max_duration_s,
            "cases": [
                {
                    "case_id": case.case_id,
                    "request_hex": case.payload.hex().upper(),
                    "expected": case.metadata["expected"],
                }
                for case in cases
            ],
            "omitted_optional_requests": [
                payload.hex().upper()
                for _, _, payload in optional[self.config.assessment.max_cases:]
            ],
            "post_health_request_hex": baseline,
            "limitations": (
                "Preview does not connect or prove authorization, compatibility or ECU safety. "
                "Baseline failure, cancellation, timeout or other errors may stop execution early."
            ),
        }

    def _validate_policy(self, mode: str, active_authorized: bool, passive: bool) -> None:
        if mode not in {"simulation", "hardware"}:
            raise ConfigurationError("select simulation or hardware mode explicitly")
        if mode == "hardware" and not passive and not active_authorized:
            raise ConfigurationError(
                "hardware assessment requires --authorize-active on an isolated bench"
            )
        target = self.config.assessment
        if not 1 <= target.max_cases <= 256 or not 1 <= target.max_duration_s <= 300:
            raise ConfigurationError("invalid assessment case or duration budget")
        if not isinstance(target.read_dtc_information, bool):
            raise ConfigurationError("assessment.read_dtc_information must be boolean")
        if not isinstance(target.read_scaling_data_by_identifier, bool):
            raise ConfigurationError(
                "assessment.read_scaling_data_by_identifier must be boolean"
            )
        if not isinstance(target.read_memory_by_address, bool):
            raise ConfigurationError("assessment.read_memory_by_address must be boolean")
        memory_reads = target.decoded_memory_reads()
        if (
            not target.dids
            or len(target.dids) > 256
            or any(
                isinstance(did, bool)
                or not isinstance(did, int)
                or not 0 <= did <= 0xFFFF
                for did in target.dids
            )
        ):
            raise ConfigurationError(
                "assessment.dids must contain 1..256 16-bit integers"
            )
        profile = self.config.access_profile
        memory_ranges = profile.decoded_memory_ranges()
        if (
            not isinstance(profile.name, str)
            or not profile.name.strip()
            or not isinstance(profile.allowed_service_ids, list)
            or not profile.allowed_service_ids
            or any(
                isinstance(sid, bool) or not isinstance(sid, int) or not 0 <= sid <= 0xBF
                for sid in profile.allowed_service_ids
            )
        ):
            raise ConfigurationError("invalid assessment access profile")
        if profile.allowed_dids is not None and (
            not isinstance(profile.allowed_dids, list)
            or any(
                isinstance(did, bool)
                or not isinstance(did, int)
                or not 0 <= did <= 0xFFFF
                for did in profile.allowed_dids
            )
        ):
            raise ConfigurationError("invalid assessment access-profile DID allowlist")
        if (
            isinstance(profile.max_cases, bool)
            or not isinstance(profile.max_cases, int)
            or not 1 <= profile.max_cases <= 256
            or isinstance(profile.max_duration_s, bool)
            or not isinstance(profile.max_duration_s, int)
            or not 1 <= profile.max_duration_s <= 300
        ):
            raise ConfigurationError("invalid assessment access-profile scope limits")
        if target.max_cases > profile.max_cases:
            raise ConfigurationError(
                f"assessment max_cases exceeds access profile {profile.name!r} limit"
            )
        if target.max_duration_s > profile.max_duration_s:
            raise ConfigurationError(
                f"assessment max_duration_s exceeds access profile {profile.name!r} limit"
            )
        if 0x22 not in profile.allowed_service_ids:
            raise ConfigurationError(
                f"access profile {profile.name!r} does not allow ReadDataByIdentifier (0x22)"
            )
        if target.read_dtc_information and 0x19 not in profile.allowed_service_ids:
            raise ConfigurationError(
                f"access profile {profile.name!r} does not allow ReadDTCInformation (0x19)"
            )
        if (
            target.read_scaling_data_by_identifier
            and 0x24 not in profile.allowed_service_ids
        ):
            raise ConfigurationError(
                f"access profile {profile.name!r} does not allow "
                "ReadScalingDataByIdentifier (0x24)"
            )
        if target.read_memory_by_address:
            if 0x23 not in profile.allowed_service_ids:
                raise ConfigurationError("access profile does not allow ReadMemoryByAddress (0x23)")
            if not memory_reads or not memory_ranges or profile.max_memory_read_bytes == 0:
                raise ConfigurationError("memory reads require explicit requests, address ranges and size limit")
            for address, size in memory_reads:
                if size > profile.max_memory_read_bytes or not any(
                    start <= address and address + size - 1 <= end
                    for start, end in memory_ranges
                ):
                    raise ConfigurationError("memory read is outside the authorized range or size limit")
        if profile.allowed_dids is not None:
            denied = set(target.dids) - set(profile.allowed_dids)
            if denied:
                raise ConfigurationError(
                    f"assessment DIDs are outside access profile {profile.name!r}: {sorted(denied)}"
                )
        if self.description is not None:
            missing = set(target.dids) - {
                service.did for service in self.description.services
            }
            if missing:
                raise ConfigurationError(
                    f"assessment DIDs are missing from the description: {sorted(missing)}"
                )

    def _channel(
        self, mode: str, active_authorized: bool, passive: bool
    ) -> IsoTpChannelConfig:
        self._validate_policy(mode, active_authorized, passive)
        target = self.config.assessment
        tx_id, rx_id = target.tx_id, target.rx_id
        if mode == "simulation":
            tx_id = 0x7E0 if tx_id is None else tx_id
            rx_id = 0x7E8 if rx_id is None else rx_id
        if not passive and (tx_id is None or rx_id is None):
            raise ConfigurationError(
                "hardware assessment requires explicit assessment.tx_id and rx_id"
            )
        limit = 0x1FFFFFFF if target.is_extended_id else 0x7FF
        if any(
            value is not None and not 0 <= value <= limit for value in (tx_id, rx_id)
        ):
            raise ConfigurationError("assessment CAN identifier out of range")
        timing = self.config.protocol
        n_bs_timeout_s, n_cr_timeout_s = timing.isotp_timeouts_s()
        if any(
            not math.isfinite(value) or value <= 0
            for value in (
                timing.request_timeout_ms,
                timing.p2_timeout_ms,
                timing.p2_star_timeout_ms,
            )
        ):
            raise ConfigurationError("protocol timeouts must be finite and positive")
        if (
            self.config.transport.bitrate <= 0
            or not self.config.transport.channel.strip()
        ):
            raise ConfigurationError("transport bitrate and channel must be configured")
        channel = IsoTpChannelConfig(
            tx_id=tx_id if tx_id is not None else 0x7E0,
            rx_id=rx_id if rx_id is not None else 0x7E8,
            is_extended_id=target.is_extended_id,
            timeout_s=timing.request_timeout_ms / 1000.0,
            tx_address=target.tx_address,
            rx_address=target.rx_address,
            addressing_mode=target.addressing_mode,
            n_bs_timeout_s=n_bs_timeout_s,
            n_cr_timeout_s=n_cr_timeout_s,
        )
        if channel.tx_id == channel.rx_id:
            raise ConfigurationError(
                "assessment transmit and receive identifiers must differ"
            )
        return channel

    def _doip_transport(
        self, mode: str, active_authorized: bool, passive: bool,
    ) -> DoipTcpTransport:
        self._validate_policy(mode, active_authorized, passive)
        if mode != "hardware" or passive:
            raise ConfigurationError("DoIP assessments require active hardware mode")
        if self.receive_dispatch:
            raise ConfigurationError("CAN receive dispatch is not supported for DoIP")
        config, timing = self.config.doip, self.config.protocol
        if config.host is None or config.tester_address is None or config.target_address is None:
            raise ConfigurationError("DoIP requires explicit host, tester_address and target_address")
        for field in ("request_timeout_ms", "p2_timeout_ms", "p2_star_timeout_ms"):
            value = getattr(timing, field)
            if (
                isinstance(value, bool) or not isinstance(value, (int, float))
                or not 0 < value <= 30000
            ):
                raise ConfigurationError(f"protocol.{field} must be in (0, 30000] for DoIP")
        timeout = timing.request_timeout_ms / 1000.0
        return DoipTcpTransport(
            config.host, config.tester_address, config.target_address,
            port=config.port, version=config.version,
            connect_timeout_s=min(timeout, float(self.config.assessment.max_duration_s)),
            p2_s=timing.p2_timeout_ms / 1000.0,
            p2_star_s=timing.p2_star_timeout_ms / 1000.0,
        )

    def run(
        self,
        mode: str,
        *,
        active_authorized: bool = False,
        passive: bool = False,
        observe_s: float = 1.0,
        transport: str = "can",
    ) -> dict[str, object]:
        """Synchronous CLI entrypoint; async applications must await run_async."""
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.run_async(
                mode, active_authorized=active_authorized, passive=passive,
                observe_s=observe_s, transport=transport,
            ))
        raise RuntimeError("an event loop is running; await AssessmentRunner.run_async()")

    async def run_async(
        self, mode: str, *, active_authorized: bool = False, passive: bool = False,
        observe_s: float = 1.0, transport: str = "can",
    ) -> dict[str, object]:
        channel = None
        doip = None
        if transport == "can":
            channel = self._channel(mode, active_authorized, passive)
        elif transport == "doip":
            doip = self._doip_transport(mode, active_authorized, passive)
        else:
            raise ConfigurationError("assessment transport must be can or doip")
        simulated_dids = (
            simulation_did_values(self.config, self.description)
            if mode == "simulation" and not passive
            else None
        )
        simulated_dtcs = (
            self.config.simulation.decoded_dtcs()
            if mode == "simulation" and not passive
            else None
        )
        simulated_scenarios = (
            self.config.simulation.decoded_scenarios()
            if mode == "simulation" and not passive
            else None
        )
        simulated_memory = (
            self.config.simulation.decoded_memory_regions()
            if mode == "simulation" and not passive
            else None
        )
        if not math.isfinite(observe_s) or not 0 < observe_s <= 60:
            raise ConfigurationError("observation duration must be in (0, 60] seconds")
        connection = (
            CanConnectionConfig(
                interface=self.config.transport.can_interface,
                channel=self.config.transport.channel,
                bitrate=self.config.transport.bitrate,
                passive=passive,
            )
            if transport == "can" else None
        )
        if mode == "hardware" and passive and connection is not None and connection.interface != "pcan":
            raise ConfigurationError(
                "hardware passive mode currently requires the PCAN backend"
            )
        output = Path(self.config.reporting.output_dir) / str(uuid.uuid4())
        output.mkdir(parents=True, exist_ok=False)
        summary: dict[str, object] = {
            "schema_version": 1,
            "run_id": output.name,
            "mode": mode,
            "simulation": mode == "simulation",
            "passive": passive,
            "receive_dispatch": self.receive_dispatch and not passive,
            **({"transport": "doip"} if transport == "doip" else {}),
            "status": "running",
            "target_health": "not_assessed" if passive else "not_verified",
            "configuration": asdict(self.config),
            "configuration_sha256": sha256(
                json.dumps(asdict(self.config), sort_keys=True).encode("utf-8")
            ).hexdigest(),
            "software": {"platform": __version__, "python": sys.version},
            "description": self.description.to_dict() if self.description else None,
            "stages": [],
            "limitations": (
                [
                    "Read-only assessment; not a vulnerability verdict or standards-conformance test.",
                    "DoIP is unencrypted and does not authenticate the target.",
                    "Evidence records logical UDS exchanges, not complete TCP or DoIP frames.",
                    "A timeout alone does not establish an ECU crash.",
                ]
                if transport == "doip" else [
                    "Read-only assessment; not a vulnerability verdict or standards-conformance test.",
                    "Classic CAN normal, extended and mixed ISO-TP addressing; timing is measured on the host.",
                    "Capture observes the sole receive path, not an independent continuous watchdog.",
                    "A timeout alone does not establish an ECU crash.",
                ]
            ),
            "artifacts": {
                "trace": str(output / "events.jsonl"),
                "json": str(output / "assessment.json"),
                "html": str(output / "assessment.html"),
            },
        }
        stages: list[dict[str, object]] = []
        results: list[FuzzResult] = []
        manager: CampaignManager | None = None
        campaign: Campaign | None = None
        optional_requests: list[tuple[int, int | None, bytes]] = []
        planned_cases: list[FuzzCase] = []
        case_plan: dict[str, object] | None = None
        if not passive:
            optional_requests = _optional_read_requests(self.config)
            planned_cases = self._plan_cases(optional_requests)
            budget = self.config.assessment.max_cases
            case_plan = {
                "case_budget": budget,
                "scheduled_optional_requests": [
                    payload.hex().upper()
                    for _, _, payload in optional_requests[:budget]
                ],
                "omitted_optional_requests": [
                    payload.hex().upper()
                    for _, _, payload in optional_requests[budget:]
                ],
                "recorded_cases": 0,
            }
            summary["case_plan"] = case_plan
            manager = CampaignManager(output / "campaigns")
            campaign = manager.create_campaign(
                CampaignConfig(
                    name=f"read-only-{mode}-{output.name}",
                    target_services=(
                        [0x22]
                        + (
                            [0x19]
                            if self.config.assessment.read_dtc_information
                            else []
                        )
                        + (
                            [0x24]
                            if self.config.assessment.read_scaling_data_by_identifier
                            else []
                        )
                        + ([0x23] if self.config.assessment.read_memory_by_address else [])
                    ),
                    target_sessions=[],
                    max_cases=self.config.assessment.max_cases,
                    timeout_per_case_ms=self.config.protocol.request_timeout_ms,
                    inter_request_delay_ms=0,
                    enable_state_awareness=False,
                    extra={
                        "run_id": output.name,
                        "mode": mode,
                        "simulation": mode == "simulation",
                        "valid_only": self.config.assessment.valid_only,
                        "configuration_sha256": summary["configuration_sha256"],
                        **({"transport": "doip"} if transport == "doip" else {}),
                        "description": self.description.to_dict()
                        if self.description
                        else None,
                    },
                )
            )
            results = campaign.results
            summary["campaign_id"] = campaign.campaign_id
            summary["campaign_artifact"] = str(output / "campaigns" / f"{campaign.campaign_id}.json")
            summary["campaign_events_artifact"] = str(
                output / "campaigns" / f"{campaign.campaign_id}.events.jsonl"
            )
        summary["stages"] = stages
        deadline = time.monotonic() + self.config.assessment.max_duration_s
        with (output / "events.jsonl").open("x", encoding="utf-8") as handle:
            wire: _EvidenceLog | None = None
            client: ECUClient | None = None
            connected = False
            try:
                if manager is not None and campaign is not None:
                    manager.start(campaign)
                if doip is not None:
                    wire = _EvidenceLog(handle, output.name, mode, kind="doip")
                    wire.record("run_started", configuration=asdict(self.config))
                    client = ECUClient(transport=DoipTransportAdapter(
                        doip, timeout_s=self.config.protocol.request_timeout_ms / 1000.0,
                    ))
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise DoipTimeoutError("assessment duration budget exceeded before connection")
                    doip.connect_timeout_s = min(doip.connect_timeout_s, remaining)
                    await client.connect()
                    connected = True
                    wire.record("doip_connected")
                else:
                    if channel is None or connection is None:
                        raise RuntimeError("CAN assessment transport composition failed")
                    raw = (
                        SimulatedEcuTransport(
                            channel, did_values=simulated_dids, dtcs=simulated_dtcs,
                            scenarios=simulated_scenarios, memory_regions=simulated_memory,
                        )
                        if mode == "simulation"
                        else self.transport_factory(connection)
                    )
                    can_wire = _EvidenceTransport(raw, handle, output.name, mode)
                    wire = can_wire
                    wire.record("run_started", configuration=asdict(self.config))
                    if passive:
                        await run_transport_io(can_wire.connect)
                    else:
                        client = ECUClient(transport=IsoTpTransportAdapter(
                            can_wire, channel,
                            p2_s=self.config.protocol.p2_timeout_ms / 1000.0,
                            p2_star_s=self.config.protocol.p2_star_timeout_ms / 1000.0,
                            receive_dispatch=self.receive_dispatch,
                        ))
                        await client.connect()
                    connected = True
                stages.append({"name": "connection", "status": "passed"})
                if passive:
                    if not isinstance(wire, _EvidenceTransport):
                        raise RuntimeError("passive assessment requires CAN transport")
                    wire.stage = "passive_observation"
                    end = min(deadline, time.monotonic() + observe_s)
                    while time.monotonic() < end and not self.cancelled.is_set():
                        remaining = end - time.monotonic()
                        if remaining > 0:
                            await run_transport_io(partial(wire.receive, min(0.05, remaining)))
                    stages.append(
                        {
                            "name": wire.stage,
                            "status": "aborted"
                            if self.cancelled.is_set()
                            else "passed",
                        }
                    )
                    summary["status"] = (
                        "aborted" if self.cancelled.is_set() else "completed"
                    )
                    summary["target_health"] = "not_assessed"
                else:
                    if client is None or manager is None or campaign is None:
                        raise RuntimeError("assessment client/campaign composition failed")
                    await self._assess(
                        wire, client, self.config.protocol.request_timeout_ms / 1000.0,
                        deadline, stages, manager, campaign,
                        summary, planned_cases,
                    )
            except (KeyboardInterrupt, asyncio.CancelledError):
                self.cancelled.set()
                summary["status"] = "aborted"
                stages.append(
                    {"name": wire.stage if wire else "connection", "status": "aborted"}
                )
                if wire:
                    wire.record("cancelled")
            except (PlatformError, OSError, ValueError) as exc:
                summary["status"] = "failed"
                summary["error"] = f"{type(exc).__name__}: {exc}"
                stages.append(
                    {
                        "name": wire.stage if wire else "connection",
                        "status": "failed",
                        "error": str(exc),
                    }
                )
                if wire:
                    wire.record("run_error", error=summary["error"])
            except Exception as exc:
                logger.exception("Assessment harness failed")
                summary["status"] = "failed"
                summary["error"] = f"{type(exc).__name__}: {exc}"
                if wire:
                    wire.record("harness_error", error=summary["error"])
                raise
            finally:
                try:
                    if wire:
                        wire.case_id = None
                        wire.stage = "cleanup"
                        if client is not None:
                            await client.disconnect()
                            if wire.kind == "doip" and connected:
                                wire.record("doip_disconnected")
                        elif isinstance(wire, _EvidenceTransport):
                            await run_transport_io(wire.disconnect)
                    stages.append({"name": "cleanup", "status": "passed"})
                except Exception as exc:
                    logger.exception("Assessment cleanup failed")
                    summary["status"] = "failed"
                    summary["cleanup_error"] = str(exc)
                    stages.append(
                        {"name": "cleanup", "status": "failed", "error": str(exc)}
                    )
                finally:
                    if transport == "can":
                        summary["observed_frames"] = wire.observed_frames if isinstance(wire, _EvidenceTransport) else 0
                    if client is not None and isinstance(client.transport, IsoTpTransportAdapter):
                        dispatcher = client.transport.dispatcher
                        if dispatcher is not None:
                            summary["receive_telemetry"] = dispatcher.snapshot()
                    if transport == "can":
                        summary["can_error_frames"] = wire.error_frames if isinstance(wire, _EvidenceTransport) else 0
                    summary["results"] = [asdict(result) for result in results]
                    if case_plan is not None:
                        case_plan["recorded_cases"] = len(results)
                    summary["finished_at"] = datetime.now(timezone.utc).isoformat()
                    if campaign is not None and manager is not None:
                        status = {
                            "completed": CampaignStatus.COMPLETED,
                            "inconclusive": CampaignStatus.INCONCLUSIVE,
                            "aborted": CampaignStatus.CANCELLED,
                        }.get(str(summary["status"]), CampaignStatus.FAILED)
                        error = summary.get("error") or summary.get("cleanup_error")
                        try:
                            manager.finish(campaign, status, str(error) if error else None)
                            summary["campaign_status"] = campaign.status.value
                            summary["coverage"] = campaign.coverage.to_dict()
                            summary["campaign_sha256"] = sha256(
                                Path(str(summary["campaign_artifact"])).read_bytes()
                            ).hexdigest()
                            summary["campaign_events_sha256"] = sha256(
                                Path(str(summary["campaign_events_artifact"])).read_bytes()
                            ).hexdigest()
                        except OSError as exc:
                            logger.exception("Campaign persistence failed")
                            summary["status"] = "failed"
                            summary["campaign_persistence_error"] = str(exc)
                    handle.flush()
                    with (output / "events.jsonl").open("rb") as trace:
                        digest = sha256()
                        for chunk in iter(lambda: trace.read(65536), b""):
                            digest.update(chunk)
                    summary["trace_sha256"] = digest.hexdigest()
                    self._persist(output, summary)
        return summary

    async def _assess(
        self,
        wire: _EvidenceLog,
        client: ECUClient,
        request_timeout_s: float,
        deadline: float,
        stages: list[dict[str, object]],
        manager: CampaignManager,
        campaign: Campaign,
        summary: dict[str, object],
        planned_cases: list[FuzzCase],
    ) -> None:
        baseline = b"\x22" + self.config.assessment.dids[0].to_bytes(2, "big")

        async def exchange(request: bytes) -> bytes | None:
            remaining = deadline - time.monotonic()
            if self.cancelled.is_set():
                raise asyncio.CancelledError
            if remaining <= 0:
                raise IsoTpTimeoutError("assessment duration budget exceeded")
            if wire.kind == "doip":
                wire.record("uds_tx_attempt", request_hex=request.hex().upper())
            response = await client.exchange(request, min(request_timeout_s, remaining))
            if wire.kind == "doip":
                wire.record("uds_response", response_hex=response.hex().upper() if response else None)
            return response

        wire.stage = "baseline"
        response = await exchange(baseline)
        if response is None or response[0] != 0x62:
            stages.append({"name": "baseline", "status": "inconclusive"})
            stages.extend(
                {"name": name, "status": "blocked"} for name in ("cases", "post_health")
            )
            summary["status"] = "inconclusive"
            summary["target_health"] = "baseline_not_established"
            return
        baseline_decoded = (
            self.description.decode(self.config.assessment.dids[0], response)
            if self.description is not None
            else None
        )
        stages.append(
            {
                "name": "baseline",
                "status": "passed",
                "response_hex": response.hex().upper(),
                "decoded": baseline_decoded,
            }
        )
        wire.record(
            "baseline",
            request_hex=baseline.hex().upper(),
            response_hex=response.hex().upper(),
        )
        wire.stage = "cases"
        deviations = 0
        for case in planned_cases:
            if self.cancelled.is_set() or time.monotonic() >= deadline:
                summary["status"] = (
                    "aborted" if self.cancelled.is_set() else "inconclusive"
                )
                stages.append({"name": "cases", "status": summary["status"]})
                stages.append({"name": "post_health", "status": "blocked"})
                summary["target_health"] = "not_verified"
                return
            did = case.metadata["did"]
            is_valid = case.metadata["expected"] != "nrc_13"
            wire.case_id = case.case_id
            start = time.monotonic()
            response = None
            error = None
            decoded = None
            try:
                response = await exchange(case.payload)
                nrc = (
                    response[2]
                    if response is not None and response[0] == 0x7F
                    else None
                )
                status = "supported" if nrc is None else "rejected"
                if not is_valid and nrc != 0x13:
                    status = "protocol_deviation"
                if (
                    is_valid
                    and response is not None
                    and response[0] == 0x62
                    and self.description
                    and did is not None
                ):
                    decoded = self.description.decode(did, response)
            except (IsoTpTimeoutError, DoipTimeoutError) as exc:
                status, nrc, error = "timeout", None, str(exc)
            except (ProtocolError, FrameFormatError) as exc:
                status, nrc, error = "protocol_error", None, str(exc)
            except DoipError as exc:
                status, nrc, error = "transport_error", None, str(exc)
            except OSError as exc:
                if wire.kind != "doip":
                    raise
                status, nrc, error = "transport_error", None, str(exc)
            result = FuzzResult(
                case_id=case.case_id,
                request_hex=case.payload.hex().upper(),
                response_hex=response.hex().upper() if response is not None else None,
                timing_ms=round((time.monotonic() - start) * 1000, 3),
                classification=status,
                nrc=nrc,
                status=status,
                metadata={
                    **case.metadata,
                    "error": error,
                    "mode": wire.mode,
                    "decoded": decoded,
                },
            )
            manager.record_result(campaign, result)
            wire.record("case_result", result=asdict(result))
            manager.persist(campaign)
            deviations += int(status not in {"supported", "rejected"})
            if status in {"timeout", "protocol_error", "transport_error"}:
                break
        wire.case_id = None
        stages.append(
            {"name": "cases", "status": "inconclusive" if deviations else "passed"}
        )
        if wire.kind == "doip" and not client.transport.is_connected:
            stages.append({"name": "post_health", "status": "blocked"})
            summary["target_health"] = "not_verified"
            summary["status"] = "inconclusive"
            return
        wire.stage = "post_health"
        response = await exchange(baseline)
        healthy = response is not None and response[0] == 0x62
        if healthy and response is not None and self.description is not None:
            self.description.decode(self.config.assessment.dids[0], response)
        stages.append(
            {"name": "post_health", "status": "passed" if healthy else "inconclusive"}
        )
        wire.record(
            "post_health", response_hex=response.hex().upper() if response else None
        )
        summary["target_health"] = "responsive" if healthy else "not_verified"
        summary["status"] = (
            "completed" if healthy and not deviations else "inconclusive"
        )

    @staticmethod
    def _persist(output: Path, summary: dict[str, object]) -> None:
        serialized = json.dumps(summary, indent=2)
        temporary = output / "assessment.json.tmp"
        temporary.write_text(serialized, encoding="utf-8")
        temporary.replace(output / "assessment.json")
        title = "SIMULATION" if summary["simulation"] else "HARDWARE"
        (output / "assessment.html").write_text(
            f'<!doctype html><meta charset="utf-8"><title>{title} UDS assessment</title>'
            f"<h1>{title} UDS assessment</h1><pre>{escape(serialized)}</pre>",
            encoding="utf-8",
        )


def validate_assessment(output: Path) -> dict[str, object]:
    """Validate local artifact consistency without opening a CAN interface."""
    summary = json.loads((output / "assessment.json").read_text(encoding="utf-8"))
    if not isinstance(summary, dict) or summary.get("schema_version") != 1:
        raise ConfigurationError("unsupported assessment summary schema")
    mode = summary.get("mode")
    if mode not in {"simulation", "hardware"} or summary.get("simulation") != (
        mode == "simulation"
    ):
        raise ConfigurationError("inconsistent assessment mode")
    transport = summary.get("transport", "can")
    if transport not in {"can", "doip"} or (
        transport == "doip" and (mode != "hardware" or summary.get("passive"))
    ):
        raise ConfigurationError("inconsistent assessment transport")
    config_hash = sha256(
        json.dumps(summary["configuration"], sort_keys=True).encode("utf-8")
    ).hexdigest()
    if config_hash != summary.get("configuration_sha256"):
        raise ConfigurationError("assessment configuration hash mismatch")
    digest = sha256()
    cases = []
    events = 0
    last_time = -math.inf
    with (output / "events.jsonl").open("rb") as trace:
        for line in trace:
            digest.update(line)
            event = json.loads(line)
            if not isinstance(event, dict) or event.get("schema_version") != 1:
                raise ConfigurationError("unsupported trace event schema")
            if (
                event.get("run_id") != summary.get("run_id")
                or event.get("mode") != mode
                or event.get("simulation") != summary["simulation"]
            ):
                raise ConfigurationError("trace provenance mismatch")
            if transport == "doip" and (
                event.get("transport") != "doip"
                or "frame" in event
                or event.get("event") in {"tx_attempt", "tx", "rx"}
            ):
                raise ConfigurationError("DoIP trace contains invalid transport evidence")
            timestamp = event.get("monotonic_s")
            if (
                isinstance(timestamp, bool)
                or not isinstance(timestamp, (int, float))
                or not math.isfinite(timestamp)
                or timestamp < last_time
            ):
                raise ConfigurationError("invalid or decreasing trace timestamp")
            last_time = timestamp
            if summary.get("passive") and event.get("event") in {"tx_attempt", "tx"}:
                raise ConfigurationError("passive trace contains transmission")
            if event.get("event") == "case_result":
                cases.append(event.get("result"))
            events += 1
    if digest.hexdigest() != summary.get("trace_sha256"):
        raise ConfigurationError("assessment trace hash mismatch")
    if cases != summary.get("results"):
        raise ConfigurationError("trace cases do not match assessment results")
    if "campaign_id" in summary:
        campaign_id = summary["campaign_id"]
        if not isinstance(campaign_id, str) or str(uuid.UUID(campaign_id)) != campaign_id:
            raise ConfigurationError("invalid assessment campaign ID")
        campaign_path = output / "campaigns" / f"{campaign_id}.json"
        campaign_bytes = campaign_path.read_bytes()
        if sha256(campaign_bytes).hexdigest() != summary.get("campaign_sha256"):
            raise ConfigurationError("assessment campaign hash mismatch")
        campaign_data = json.loads(campaign_bytes)
        extra = campaign_data["config"]["extra"]
        expected_status = {
            "completed": "completed", "inconclusive": "inconclusive",
            "aborted": "cancelled", "failed": "failed",
        }.get(str(summary.get("status")))
        if (
            campaign_data["campaign_id"] != campaign_id
            or campaign_data["status"] != expected_status
            or campaign_data["status"] != summary.get("campaign_status")
            or campaign_data["results"] != cases
            or campaign_data["coverage"] != summary.get("coverage")
            or extra["run_id"] != summary["run_id"]
            or extra["mode"] != mode
            or extra["simulation"] != summary["simulation"]
            or extra["configuration_sha256"] != summary["configuration_sha256"]
            or (transport == "doip" and extra.get("transport") != "doip")
        ):
            raise ConfigurationError("campaign does not match assessment evidence")
        if "campaign_events_sha256" in summary:
            event_bytes = (
                output / "campaigns" / f"{campaign_id}.events.jsonl"
            ).read_bytes()
            if sha256(event_bytes).hexdigest() != summary["campaign_events_sha256"]:
                raise ConfigurationError("assessment campaign event hash mismatch")
            event_results = []
            for index, line in enumerate(event_bytes.splitlines(), start=1):
                event = json.loads(line)
                if (
                    not isinstance(event, dict)
                    or event.get("sequence") != index
                    or event.get("event") != "case_result"
                ):
                    raise ConfigurationError("invalid assessment campaign event sequence")
                event_results.append(event.get("result"))
            if event_results != cases:
                raise ConfigurationError("campaign event stream does not match assessment cases")
    return {
        "valid": True,
        "run_id": summary["run_id"],
        "mode": mode,
        **({"transport": "doip"} if transport == "doip" else {}),
        "events": events,
        "cases": len(cases),
        "limitations": "Integrity/consistency check only; not replay equivalence, authenticity, or ECU health.",
    }
