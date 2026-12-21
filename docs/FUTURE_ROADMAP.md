# UDS Security Platform — Future Roadmap

## Current in-progress follow-up

- Added an offline synthetic-profile editor, request-plan preview in the GUI and
  CLI, and read-only assessment comparison. Automated tests and a GUI smoke test
  have run; interactive visual validation remains pending.
- Added opt-in SID 0x24 reads, GUI service controls, case-budget omission
  reporting, and corrected the simulated DTC request/response shapes. These
  changes have offline tests but have not been hardware-qualified.
- Added configurable synthetic DID values for offline assessments and the GUI
  simulation runtime; offline tests cover validation and hardware separation.
- Added synthetic DTC status/severity records and mask filtering, case-plan
  details in dashboard exports, and headless GUI/PDF tests, which have run.
- Replaced the Plugin Management placeholder with an inventory and offline
  built-in activation-profile editor. Explicitly allowlisted external plugins
  share the startup registry with the GUI; they run as trusted unsandboxed code.
  Interactive visual validation remains pending.
- Added opt-in synthetic negative, timeout, delay, custom-response and
  request-sequence rules, a JSON rule editor, and multi-request console
  sequences for offline simulation. These are not live ECU models.
- Added an explicitly authorized single-DID DoIP CLI, opt-in UDP discovery, and
  DoIP transport selection in shared CLI/GUI assessments and reports. DoIP
  evidence is logical UDS data, not a TCP packet capture. Loopback tests cover
  the networking path; live interoperability qualification remains pending.
- Added opt-in SID 0x23 assessments with explicit ranges and size limits and
  synthetic memory regions; offline tests do not establish that real memory
  regions are safe to read.
- Added an offline CAN/timing/target-address profile editor that saves a new
  YAML configuration without affecting the current session. Live settings
  changes and interactive visual validation remain pending.
- Replaced the Reporting Dashboard placeholder with bounded JSON source loading
  and JSON/HTML/Markdown/CSV re-export through the shared report engine, plus
  optional PDF export and linked assessment-artifact hash checks. Live assessment
  orchestration and report authenticity remain separate. Interactive visual
  validation remains pending.
- Continued the breaking plugin API migration: removed direct synchronous
  Service Discovery, ECU Fingerprinting and Security Access plugin execution
  and report implementations. Their async paths persist canonical campaigns;
  ECU fingerprint inference and Security Access key/unlock/replay orchestration
  are no longer provided by those registered plugins. The standalone
  SecurityAccess attack engine remains a separate API. DID Enumeration has
  since moved to the canonical async path and dropped legacy resume and
  multithreaded scan options. Routine Control has since moved to the canonical
  async path and dropped its legacy findings/capture reports. UDS Fuzzing now
  also requires async plugin execution; standalone legacy fuzzer classes remain
  separate from the registry.

## Offline roadmap follow-up (2026-11-30)

Implemented and offline-tested since the 2026-10-30 milestone:

- Added ISO-TP extended addressing with paired TX/RX address bytes and a separate
  N_Cr consecutive-frame timeout. Added explicit mixed addressing for 29-bit CAN
  identifiers with paired address bytes. Normal addressing remains the default;
  live protocol qualification remains pending.
- Added a named read-only assessment access profile that can restrict the
  service/DID plan, disable malformed-length reads and cap assessment scope.
- Added opt-in, allowlist-gated ReadDTCInformation (0x19) queries limited to
  read-only subfunctions 0x01, 0x02, 0x07 and 0x0A. Query 0x07 includes
  severity and status masks and remains subject to the case budget.
- Added simulation-only campaign continuation guarded by the exact persisted
  case-plan digest, caller-confirmed simulator restoration and a persisted
  in-flight marker. Ambiguous in-flight requests are refused rather than replayed.
- Added simulation-only byte-chunk minimization and explicit per-trial restoration
  callbacks. Existing sequence minimization remains bounded and evidence-backed.
- Added append-only campaign result JSONL journals, compact in-progress snapshots,
  final compatibility snapshots, and recovery of journaled results.
- Added a GUI read-only assessment tab that uses the shared runtime, with explicit
  hardware authorization and cancellation/draining behavior.
- Added profile-level case and duration ceilings so ECU-specific read-only
  policies can narrow the global assessment budget.
- Added a GUI plugin launcher that only executes async built-ins against the
  simulated ECU, with bounded plans, cancellation and isolated output folders.
- Added a GUI single-request UDS console against the virtual ECU, including
  bounded single-frame input and positive/negative response display.
- Added an explicitly started PCAN passive monitor with bounded display and
  receive-queue drop reporting; hardware qualification remains outstanding.
- Added a read-only GUI JSON report viewer with a 5 MiB input limit; viewing does
  not validate report integrity.
- Added an optional transport-level N_Bs flow-control timeout, capped by the
  existing overall send deadline.
- Exposed optional N_Bs and N_Cr millisecond settings in YAML for assessments
  and GUI simulation, with validation before connecting.
- Added bounded DoIP generic-header encoding and incremental stream framing,
  plus routing-activation request/response and diagnostic message and
  acknowledgement payload codecs. The later separate TCP/UDP path is
  summarized in the current follow-up above.
- Added GitHub Actions CI for Windows and Ubuntu, linting and offline tests.
- Replaced the Windows host-clock-dependent STmin test with deterministic clock
  advancement; this verifies the required delay without a timing race.

Still pending or requiring separate design/qualification:

- Independently supervised PCAN/ECU qualification, independent anomaly
  confirmation and sustained real-bench timing tests.
- Additional ISO-TP timers/modes and broader transport qualification.
- DoIP TLS, IPv6, packet-level capture and broader interoperability support.
- Further ECU-specific service/state response profiles and safe service coverage;
  assessment supports SID 0x22 and opt-in SID 0x19 / 0x23 / 0x24 reads.
- The registry requires async attack entrypoints for every registered plugin.
  Standalone legacy fuzzer classes and the low-level Security Access engine
  remain separate APIs, not registered synchronous plugin paths.
- The passive GUI monitor requires hardware qualification; request console and
  plugin execution remain simulation-only in the GUI.
- Any state-changing read-recovery, security unlock, reset or autonomous
  attack-graph behavior; these are not implied by this offline milestone.

## CANopen/CASIC comparison: foundation milestone (2026-10-30)

Session/monitoring/replay/native-plugin follow-up:

- Corrected session echo validation, P2* 10 ms scaling, negotiated transaction
  timers, configured session inactivity, default-session TesterPresent behavior
  and explicit close/keepalive failures.
- Added opt-in sole-reader receive dispatch with bounded diagnostic delivery,
  failure/overflow reporting and traffic telemetry; wired into assessments through
  `--receive-dispatch` with serialized cross-thread trace writes.
- Added caller-owned, approved read-only periodic health probes with bounded
  history/check counts and separate rejection/communication-failure outcomes.
  This is shared software monitoring, not independent hardware crash confirmation.
- Added ordered canonical replay with source provenance and exact hardware
  request approval, plus bounded sequence reduction with an explicit failure
  oracle, repeated initial/final confirmation and persisted partial trials.
- All registered attack plugins now have native async canonical-plan entrypoints.
  Specialized legacy report/inference/resume APIs remain synchronous. Async
  SecurityAccess requires an explicit seed-only or explicit-request scope; no
  automatic key/unlock/replay is inferred.
- Canonical campaigns stop on NRC 0x36/0x37 without lockout-reset recovery.
- No live qualification, exact ECU-state continuation, byte-level minimization,
  GUI wiring or full retirement of legacy execution APIs is implied.

Fuzzing plugin follow-up:

- Migrated `uds_fuzzing.attack` service, subfunction, payload and sequence modes
  to a shared `AsyncCampaignRunner` and canonical per-case campaign persistence.
- Added loop-native plugin/registry entrypoints with explicit connected-client
  injection; no connected-client cross-loop bridge or nested retries.
- Preserved generator configuration, corpus format and report filenames, with
  versioned reports exposing status, mode, sender provenance and coverage.
- Added hardware authorization/service-allowlist preflight without opening
  hardware during development. Assessment read-only gates are unchanged.
- Cancellation preserves partial records and propagates after draining I/O.
  Timeout/transport/protocol faults are not reported as confirmed crashes.
- Standalone legacy fuzzer execution loops, richer state/access profiles and
  continuous independent monitoring remain separate work.

Async client/campaign follow-up:

- Added an explicitly injected transaction-backed async adapter, with serialized
  off-event-loop I/O and cancellation that drains active operations before close.
- Read-only assessments now execute through `ECUClient.exchange()` and persist
  canonical campaign lifecycle/results after each case, with terminal
  completed/inconclusive/failed/cancelled outcomes.
- NRCs remain raw campaign observations; legacy client response parsing remains
  available. Transaction-backed calls send once without nested automatic retries.
- Scheduler shutdown notifies queued/active callers, and partial evidence survives
  cancellation and cleanup failures.
- Campaign coverage distinguishes DIDs from subfunctions and restores all recorded
  dimensions and response counts. Campaign artifacts are hash/consistency checked.
- This is offline-validated integration, not live qualification, full consolidation
  of both legacy engines/plugins, or exact stateful campaign continuation.

ODX/PDX follow-up:

- Added optional strict `odxtools` import, explicit variant/service selection,
  offline metadata preview and read-profile generation.
- Fully constant single-DID reads now supply assessment DIDs and response decoding;
  simulation generates clearly synthetic values from the response definitions.
- Communication parameters remain inspectable metadata, not automatically applied
  hardware settings. The supplied 60-service SCIS subset has none.
- ECU access-policy profiles, dynamic request generation and broader protocol
  qualification remain separate work.

Implemented:

- Explicit simulation/hardware read-only assessment and PCAN passive observation.
- Bounded ISO-TP WAIT handling, updated block parameters, receive block flow
  control, malformed-frame checks and bounded unrelated traffic buffering.
- Serialized send-once UDS transactions with SID/DID correlation, bounded pending
  responses and suppression-aware silence.
- A deterministic frame-level read-only simulated ECU and CLI integration tests.
- Baseline/case/post-health stages, explicit cancellation/failure outcomes,
  streamed wire evidence, JSON/HTML reports and offline hash/consistency checks.
- Explicit adapter injection for the legacy ECU client; no automatic mock fallback.

This is the initial vertical slice, not completion of the full comparative plan.
The following list is historical (2026-10-30); completed offline items are
summarized at the top. Remaining work includes:

1. Retire standalone legacy execution loops and unify specialized plugin
   reports/inference on the native async plans now available for all built-ins.
2. Qualify shared dispatch/health monitoring on independently supervised hardware;
   add ECU profiles and independent anomaly confirmation beyond communication probes.
3. Qualify session/TesterPresent timing under sustained load and additional
   ISO-TP timers/addressing modes.
4. Add ECU access/response profiles, deeper service/state coverage and optional
   ODX/PDX import. Keep state-changing tests separately authorized and allowlisted.
5. Add exact ECU-state continuation and trial-environment restoration, byte-level
   minimization and streaming persistence beyond bounded ordered sequence replay.
6. Connect the GUI to the same runtime; add CI gates and independently supervised
   PCAN qualification. No live hardware validation is implied by offline tests.

The older roadmap below is retained for context, not a verified inventory. In
particular, NRC 0x36 must not trigger automatic lockout-reset/session cycling,
and packet counts or heuristic coverage scores do not establish conformance.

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
