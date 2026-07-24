# UDS Security Platform — Future Roadmap

**Date:** 2026-07-23 (updated post v2 evolution)  
**Horizon:** v2.1 → v4.0

---

## v2.1 — Transport & Protocol Foundations (immediate)

### Critical Gaps to Close

| Item | Priority |
|------|----------|
| WAIT flow-control retry in `IsoTpTransport` | P0 |
| ISO-TP extended addressing | P0 |
| `ReadMemoryByAddress` (0x23) + `WriteMemoryByAddress` (0x3D) | P0 |
| HMAC-SHA256 key calculation plugin | P0 |
| Session re-establishment on NRC 0x36 | P0 |
| CI/CD pipeline (GitHub Actions) | P0 |
| N_Cr consecutive frame timeout | P1 |
| TesterPresent background task | P1 |

---

## v2.2 — Performance & Research Depth (next quarter)

| Item | Description |
|------|-------------|
| **Async ISO-TP transport** | 10x+ throughput via asyncio |
| **CAN FD adapter** | 64-byte DLC support |
| **Virtual ECU simulator** | Software ECU for CI/CD |
| **Distributed fuzzing** | N-worker campaign distribution |
| **PDF report export** | WeasyPrint-based |
| **OEM algorithm library** | 5+ common patterns |
| **Grammar-based mutation** | PDU-structure-aware |
| **90% branch coverage gate** | CI enforcement |

---

## v3.0 — Platform-Grade (6–12 months)

- DoIP (ISO 13400-2) Ethernet transport
- J1939 commercial vehicle transport
- Passive CAN sniffing + protocol dissection
- Genetic algorithm / coverage-guided fuzzing
- Web dashboard + REST API
- ISO 21434 TARA export
- UNECE WP.29 compliance mapping
- Machine learning anomaly detector

---

## v4.0 — AI-Assisted Research Platform (12–24 months)

- Autonomous attack graph traversal
- Seed-to-key algorithm reverse engineering (Z3/angr)
- Reinforcement learning mutation selection
- Formal verification of ECU state machine vs ISO 14229-1

---

## Original Short-term Plan (preserved)

### 0-30 Days

1. Security hardening
- Introduce plugin trust policy (trusted roots + optional hash/signature verification).
- Add strict startup mode that requires explicit config presence.

2. Reliability improvements
- Emit structured plugin lifecycle telemetry.
- Add startup verification artifact generation to reporting pipeline.

3. Test quality
- Keep async tests mandatory in CI by validating pytest-asyncio plugin availability.

### 30-60 Days

1. Startup architecture evolution
- Implement `StartupCheckProvider` plugins for module-owned checks.
- Add environment/profile overlay and secret source abstractions to config loader.

2. Runtime health framework
- Add transport, request scheduler, and plugin liveness probes.
- Surface health in GUI status and CLI diagnostics command.

3. Reporting scalability
- Add stream-based report writers for large campaigns.

### 60-90 Days

1. Execution orchestration
- Add integrated run command that executes selected plugins through DI services.
- Add campaign-level pipeline orchestration with resumability checkpoints.

2. Performance engineering
- Profile lock contention and plugin execution latency under synthetic load.
- Optimize high-frequency paths in scheduler and plugin dispatch.

3. UX and operations
- Deepen GUI module integration with live monitor and request console backend services.
- Add operational playbooks and deployment hardening guides.
