"""Automated Root Cause Analysis (RCA) engine for fuzzing anomalies.

When an anomaly or crash is detected, the RCA engine:
1. Classifies the issue type
2. Identifies the trigger request and mutation chain
3. Attempts test case minimization
4. Generates reproduction steps
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Awaitable


RequestSender = Callable[[bytes], bytes | Awaitable[bytes]]


@dataclass
class RCAFinding:
    """Root cause analysis finding for a single anomaly."""

    finding_id: str
    timestamp: str
    classification: str
    severity: str

    # Trigger information
    trigger_request_hex: str
    trigger_response_hex: str | None
    mutation_chain: list[str]
    parent_seed_hex: str | None

    # Analysis
    issue_description: str
    hypothesis: str
    affected_service: str | None
    affected_session: int | None

    # Minimization
    minimized_request_hex: str | None
    minimization_steps: int

    # Reproduction
    reproduction_steps: list[str]

    # Evidence
    supporting_requests: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


class IssueClassifier:
    """Classify crash/anomaly issues into meaningful categories."""

    _ISSUE_CATEGORIES = {
        "TIMEOUT": ("ECU_HANG_OR_DOS", "HIGH", "ECU stopped responding — potential denial of service or hang"),
        "EXCEPTION": ("TRANSPORT_ERROR", "HIGH", "Transport exception during request — check ECU state"),
        "MALFORMED_RESPONSE": ("PROTOCOL_VIOLATION", "MEDIUM", "ECU returned malformed response — implementation defect"),
        "MALFORMED_NEGATIVE_RESPONSE": ("PROTOCOL_VIOLATION", "MEDIUM", "ECU returned truncated negative response"),
        "UNEXPECTED_POSITIVE_RESPONSE": ("AUTHENTICATION_BYPASS", "CRITICAL", "ECU accepted request that should require authentication"),
        "SLOW_RESPONSE": ("TIMING_ANOMALY", "LOW", "Unusually slow response — potential side-channel or load issue"),
    }

    def classify(self, anomaly_type: str) -> tuple[str, str, str]:
        """Return (category, severity, description) for an anomaly type."""
        return self._ISSUE_CATEGORIES.get(
            anomaly_type,
            ("UNKNOWN_ANOMALY", "MEDIUM", f"Unknown anomaly type: {anomaly_type}")
        )


class CrashMinimizer:
    """Minimize a crashing input to the smallest reproduction case."""

    def __init__(self, sender: RequestSender, max_iterations: int = 50) -> None:
        self._sender = sender
        self._max_iterations = max_iterations

    def minimize(
        self,
        original: bytes,
        verify_fn: Callable[[bytes, bytes | None, Exception | None], bool],
    ) -> tuple[bytes, int]:
        """
        Reduce the payload to its minimal form that still triggers the anomaly.

        Args:
            original: The original crashing payload.
            verify_fn: Function that returns True if the anomaly still occurs.

        Returns:
            (minimized_payload, steps_taken)
        """
        current = original
        steps = 0

        for _ in range(self._max_iterations):
            if len(current) <= 1:
                break

            improved = False

            # Try truncating from the end
            for chop in [len(current) // 2, len(current) - 1]:
                if chop <= 0:
                    continue
                candidate = current[:chop]
                response, _, error = self._send(candidate)
                if verify_fn(candidate, response, error):
                    current = candidate
                    steps += 1
                    improved = True
                    break

            # Try zeroing individual bytes
            if not improved:
                for idx in range(len(current)):
                    candidate = bytearray(current)
                    if candidate[idx] != 0x00:
                        candidate[idx] = 0x00
                        candidate_bytes = bytes(candidate)
                        response, _, error = self._send(candidate_bytes)
                        if verify_fn(candidate_bytes, response, error):
                            current = candidate_bytes
                            steps += 1
                            improved = True
                            break

            if not improved:
                break

        return current, steps

    def _send(self, payload: bytes) -> tuple[bytes | None, float, Exception | None]:
        import asyncio
        import inspect
        from time import perf_counter

        start = perf_counter()
        response = None
        error = None
        try:
            raw = self._sender(payload)
            if inspect.isawaitable(raw):
                try:
                    asyncio.get_running_loop()
                except RuntimeError:
                    raw = asyncio.run(raw)
            response = raw
        except Exception as exc:
            error = exc
        return response, round((perf_counter() - start) * 1000.0, 3), error


class ReproductionStepGenerator:
    """Generate human-readable reproduction steps from a finding."""

    def generate(self, finding: RCAFinding) -> list[str]:
        steps: list[str] = []
        trigger = finding.trigger_request_hex
        service_id = int(trigger[:2], 16) if trigger else 0

        steps.append(f"# Reproduction Steps for {finding.classification}")
        steps.append(f"## Finding ID: {finding.finding_id}")
        steps.append("")
        steps.append("### Prerequisites")
        steps.append("- UDS-capable CAN interface connected to target ECU")
        steps.append(f"- ECU in {'session 0x' + f'{finding.affected_session:02X}' if finding.affected_session else 'appropriate'} diagnostic session")
        steps.append("")
        steps.append("### Steps")
        steps.append(f"1. Establish diagnostic session: `10 {finding.affected_session:02X}`" if finding.affected_session else "1. Ensure ECU is in default session")

        if finding.affected_session and finding.affected_session != 0x01:
            steps.append(f"2. Send DiagnosticSessionControl: `10 {finding.affected_session:02X}`")
            step = 3
        else:
            step = 2

        minimized = finding.minimized_request_hex or trigger
        steps.append(f"{step}. Send triggering request: `{minimized}`")
        step += 1
        steps.append(f"{step}. Observe response: `{finding.trigger_response_hex or 'No response / Timeout'}`")
        steps.append("")
        steps.append("### Expected Behavior")
        steps.append(f"Service 0x{service_id:02X} should return NRC 0x11 (serviceNotSupported) or NRC 0x22 (conditionsNotCorrect).")
        steps.append("")
        steps.append("### Actual Behavior")
        steps.append(finding.issue_description)
        steps.append("")
        steps.append("### Mutation History")
        if finding.mutation_chain:
            steps.append(f"- Parent seed: `{finding.parent_seed_hex or 'N/A'}`")
            steps.append(f"- Mutations applied: {' → '.join(finding.mutation_chain)}")
        else:
            steps.append("- Direct probe (no mutation applied)")

        return steps


class RCAEngine:
    """Automated root cause analysis engine for fuzzing campaigns."""

    def __init__(
        self,
        sender: RequestSender | None = None,
        storage_dir: Path | str | None = None,
        enable_minimization: bool = True,
    ) -> None:
        self._sender = sender
        self._storage = Path(storage_dir) if storage_dir else None
        if self._storage:
            self._storage.mkdir(parents=True, exist_ok=True)
        self._classifier = IssueClassifier()
        self._step_gen = ReproductionStepGenerator()
        self._minimizer = CrashMinimizer(sender) if sender and enable_minimization else None
        self._findings: list[RCAFinding] = []

    def analyze(
        self,
        anomaly_type: str,
        request_hex: str,
        response_hex: str | None,
        mutation_chain: list[str] | None = None,
        parent_seed_hex: str | None = None,
        session_context: int | None = None,
    ) -> RCAFinding:
        """Analyze an anomaly and produce a structured RCA finding."""
        category, severity, description = self._classifier.classify(anomaly_type)

        trigger_bytes = bytes.fromhex(request_hex)
        service_id = trigger_bytes[0] if trigger_bytes else None
        service_hex = f"0x{service_id:02X}" if service_id is not None else None

        # Attempt minimization if enabled
        minimized_hex = None
        min_steps = 0
        if self._minimizer and len(trigger_bytes) > 1 and anomaly_type in ("TIMEOUT", "UNEXPECTED_POSITIVE_RESPONSE"):
            def verify(candidate: bytes, resp: bytes | None, err: Exception | None) -> bool:
                if anomaly_type == "TIMEOUT":
                    return resp is None and err is None
                if anomaly_type == "UNEXPECTED_POSITIVE_RESPONSE":
                    return resp is not None and len(resp) > 0 and resp[0] >= 0x40
                return False

            minimized, min_steps = self._minimizer.minimize(trigger_bytes, verify)
            if minimized != trigger_bytes:
                minimized_hex = minimized.hex().upper()

        finding_id = f"RCA-{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}-{len(self._findings):04d}"
        finding = RCAFinding(
            finding_id=finding_id,
            timestamp=datetime.now(UTC).isoformat(),
            classification=category,
            severity=severity,
            trigger_request_hex=request_hex,
            trigger_response_hex=response_hex,
            mutation_chain=mutation_chain or [],
            parent_seed_hex=parent_seed_hex,
            issue_description=description,
            hypothesis=self._build_hypothesis(category, service_hex),
            affected_service=service_hex,
            affected_session=session_context,
            minimized_request_hex=minimized_hex,
            minimization_steps=min_steps,
            reproduction_steps=[],
        )

        finding.reproduction_steps = self._step_gen.generate(finding)
        self._findings.append(finding)

        if self._storage:
            self._persist(finding)

        return finding

    def get_findings(self) -> list[RCAFinding]:
        return list(self._findings)

    def export_report(self, output_path: Path | str) -> None:
        """Export all RCA findings to a JSON report."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "generated_at": datetime.now(UTC).isoformat(),
            "finding_count": len(self._findings),
            "findings": [self._finding_to_dict(f) for f in self._findings],
        }
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def _persist(self, finding: RCAFinding) -> None:
        if not self._storage:
            return
        path = self._storage / f"{finding.finding_id}.json"
        path.write_text(json.dumps(self._finding_to_dict(finding), indent=2), encoding="utf-8")

    def _finding_to_dict(self, f: RCAFinding) -> dict[str, Any]:
        return {
            "finding_id": f.finding_id,
            "timestamp": f.timestamp,
            "classification": f.classification,
            "severity": f.severity,
            "trigger_request_hex": f.trigger_request_hex,
            "trigger_response_hex": f.trigger_response_hex,
            "mutation_chain": f.mutation_chain,
            "parent_seed_hex": f.parent_seed_hex,
            "issue_description": f.issue_description,
            "hypothesis": f.hypothesis,
            "affected_service": f.affected_service,
            "affected_session": f.affected_session,
            "minimized_request_hex": f.minimized_request_hex,
            "minimization_steps": f.minimization_steps,
            "reproduction_steps": f.reproduction_steps,
        }

    def _build_hypothesis(self, category: str, service_hex: str | None) -> str:
        hypotheses = {
            "ECU_HANG_OR_DOS": (
                f"Service {service_hex} contains an input that causes the ECU to enter a hang state. "
                "Likely causes: infinite loop in NRC handling, blocking I/O wait, or memory corruption."
            ),
            "AUTHENTICATION_BYPASS": (
                f"Service {service_hex} does not properly enforce session/security level prerequisites. "
                "The ECU accepted a request that should require prior SecurityAccess or session elevation."
            ),
            "PROTOCOL_VIOLATION": (
                f"The ECU implementation of service {service_hex} produces non-standard responses. "
                "May indicate incomplete implementation or parsing error."
            ),
            "TRANSPORT_ERROR": (
                "The transport layer encountered an error processing this request. "
                "Could indicate ISO-TP reassembly issue or CAN bus error."
            ),
            "TIMING_ANOMALY": (
                f"Service {service_hex} exhibits abnormal timing for this input. "
                "Possible side-channel leakage or computational bottleneck."
            ),
        }
        return hypotheses.get(category, f"Anomaly in service {service_hex}: further investigation required.")
