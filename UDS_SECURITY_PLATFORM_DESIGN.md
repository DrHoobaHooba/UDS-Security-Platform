# UDS-Security-Platform Design Document

Date: 2026-07-22
Source baseline analyzed: CANOpen-Security-Platform (full repository)

## 1) Executive Summary

This document defines a new project, UDS-Security-Platform, that delivers security testing capabilities equivalent in intent and depth to the existing CANopen platform, but for UDS (ISO-14229) over ISO-TP (ISO-15765-2).

Design principle:
- Reuse orchestration, result modeling, monitoring, and test campaign patterns.
- Replace protocol semantics, discovery logic, and payload mutation logic with UDS/ISO-TP-specific components.
- Introduce a first-class plugin architecture to remove fuzzer coupling and simplify expansion.

## 2) What Was Analyzed in CANOpen-Security-Platform

Primary architecture and implementation references:
- Orchestrator with stage-driven execution and resilient error handling.
- Unified TestResults dataclass and report payload builder.
- Modular discovery, fuzzing, monitoring, and OD scanning layers.
- Event classification model: fuzz_input_sent vs device_anomaly_detected.
- JSON + HTML reporting with per-stage normalized result schemas.
- CLI command decomposition by operation type.
- Unit tests showing expected contracts and report schema stability.

Representative files reviewed:
- canopen_security_platform/orchestrator/run_full_security_suite.py
- canopen_security_platform/discovery/*
- canopen_security_platform/fuzzing/*
- canopen_security_platform/monitoring/oracle.py
- canopen_security_platform/monitoring/event_handlers.py
- canopen_security_platform/hal/bus_pcan.py
- canopen_security_platform/utils/*
- tests/*

## 3) Reusable Architecture Patterns

### 3.1 Stage-Oriented Orchestrator

Directly reusable pattern:
- Deterministic stage pipeline with optional stage toggles from config.
- Per-stage isolation and continuation-on-failure behavior.
- Centralized state object for progressive aggregation of outcomes.
- Common helper methods:
  - event normalization
  - stage result normalization
  - unified report payload build

Apply to UDS:
- Keep the stage model, but redefine stage content around ISO-TP transport setup, ECU session lifecycle, and UDS service families.

### 3.2 Unified Results Contract

Directly reusable pattern:
- Single TestResults-like aggregate object.
- Separate buckets for:
  - discovery/inventory
  - per-fuzzer results
  - monitoring events
  - warnings/errors
  - completed/failed stages

Apply to UDS:
- Preserve structure while replacing node concepts with ECU endpoints and addressing modes (physical/functional, 11-bit/29-bit).

### 3.3 Event Classification Model

Directly reusable pattern:
- Distinguish expected malicious inputs from actual DUT anomalies.
- Prevent expected fuzz inputs from inflating issue metrics.

Apply to UDS:
- Keep classifications and add UDS-specific anomaly categories:
  - unexpected positive response
  - NRC instability
  - session drop
  - timing contract violation
  - reset/unresponsiveness

### 3.4 Config-Driven Campaign Execution

Directly reusable pattern:
- Central YAML profile controls stage enablement, strategy sets, iteration counts, safety limits, and reporting options.

Apply to UDS:
- Keep profile model, add UDS-specific keys:
  - addressing
  - ISO-TP timings (STmin/BS)
  - session/security level scopes
  - service whitelist/blacklist

### 3.5 Monitoring + Alert Rules

Directly reusable pattern:
- Rule-based oracle with event callbacks and severity tagging.
- Export of condensed telemetry and triggered alerts.

Apply to UDS:
- Rules should evaluate UDS events (service, SID, sub-function, NRC, P2/P2* timing, session state transitions).

## 4) Reusable Utility Code

## 4.1 Reuse With Minimal Change

- Logging utilities
  - central logger configuration and module-level log controls.
- Generic CAN bus wrapper concepts
  - open/close lifecycle
  - retry/recovery and statistics
  - send/recv abstraction
- Result/report serializers
  - JSON export pattern
  - HTML report assembly pattern (but improve modularity)
- Oracle scaffolding
  - AlertRule model
  - event persistence and summary/report export

## 4.2 Reuse With Refactor

- Frame utility model
  - keep message-to-dict converters and ID formatting helpers
  - replace COB-ID and SDO-specific parsers with ISO-TP/UDS parsers
- Event handlers
  - keep async queue processing pattern
  - replace CANopen callbacks with transport/session event publishers

## 4.3 Do Not Reuse As-Is

- Object dictionary tooling (EDS/XDD/XDC loader, hidden OD scanner, runtime OD)
  - not applicable to UDS architecture.
- CANopen discovery semantics (passive heartbeat/LSS/SDO-probe)
  - must be replaced with ECU endpoint discovery and capability probing.

## 5) Protocol-Specific Components That Must Be Replaced

### 5.1 Discovery Layer

Replace CANopen discovery modules with:
- ECU endpoint discovery:
  - physical and functional request scanning
  - 11-bit and 29-bit arbitration patterns
  - request/response ID pair detection
- UDS service capability probing:
  - supported SID map (with care around intrusive services)
  - supported sessions and transition graph
  - NRC behavior profiling

### 5.2 Data Model Layer

Replace object dictionary concepts with UDS target model:
- ECU descriptor:
  - tx/rx identifiers
  - addressing mode
  - protocol timers
  - supported sessions/services/security levels
- DID and routine metadata store:
  - discovered DIDs and access behavior
  - routine IDs and control flow behavior

### 5.3 Fuzzing Engines

Replace SDO/PDO/NMT/LSS/EMCY/SYNC-specific fuzzers with UDS families:
- Session and state fuzzing (0x10)
- Security access fuzzing (0x27)
- DID read/write fuzzing (0x22/0x2E)
- Routine control fuzzing (0x31)
- IO control fuzzing (0x2F)
- Communication control fuzzing (0x28)
- Download/upload path fuzzing (0x34/0x35/0x36/0x37)
- Tester present and timing fuzzing (0x3E + transport timing)
- ECU reset and recovery fuzzing (0x11)
- Negative response and error-path mutation fuzzing

### 5.4 Monitoring Signals

Replace CANopen EMCY/heartbeat semantics with UDS signals:
- response timing (P2/P2*) deviations
- excessive NRC frequency and distribution shifts
- session loss and unexpected resets
- transport-level errors and fragmentation anomalies

## 6) Recommended Package Structure

Proposed project layout:

uds_security_platform/
- __init__.py
- cli/
  - main.py
  - commands/
    - discover.py
    - profile.py
    - campaign.py
    - report.py
- core/
  - orchestrator.py
  - stage_registry.py
  - campaign_context.py
  - models.py
  - config.py
- transport/
  - can_bus.py
  - isotp_stack.py
  - addressing.py
  - frame_codec.py
- uds/
  - client.py
  - service_codec.py
  - session_manager.py
  - security_access.py
  - response_parser.py
  - nrc_catalog.py
- discovery/
  - endpoint_scanner.py
  - service_probe.py
  - session_probe.py
  - did_probe.py
- attacks/
  - base.py
  - registry.py
  - planners.py
  - executors/
    - session_fuzzer.py
    - security_access_fuzzer.py
    - did_fuzzer.py
    - routine_fuzzer.py
    - transfer_fuzzer.py
    - timing_fuzzer.py
    - transport_fuzzer.py
    - state_machine_fuzzer.py
- monitoring/
  - oracle.py
  - event_bus.py
  - detectors.py
  - health_monitor.py
- reporting/
  - schema.py
  - json_reporter.py
  - html_reporter.py
  - timeline_builder.py
  - severity_scoring.py
- plugins/
  - interfaces.py
  - loader.py
  - builtin/
- safety/
  - limits.py
  - kill_switch.py
  - policy.py
- utils/
  - logging_utils.py
  - time_utils.py
  - retry.py
  - serialization.py

## 7) Attack Framework Design

### 7.1 Core Concepts

- TargetProfile
  - describes one ECU target and discovered protocol behavior.
- AttackPlan
  - ordered set of attack stages with dependencies and risk levels.
- AttackPlugin
  - encapsulates one attack family (e.g., security access).
- AttackExecutionResult
  - normalized per-strategy output with event classifications.

### 7.2 Attack Lifecycle

1. Precondition check
- transport ready, ECU reachable, required session/security level available.

2. Setup
- enter session, initialize timing and keep-alive policy.

3. Strategy execution
- mutate service requests, sequence, or timing.
- collect all transport + UDS responses.

4. Classification
- fuzz_input_sent for expected malformed requests.
- device_anomaly_detected for protocol-safety regressions.

5. Recovery and teardown
- attempt benign session reset and liveness verification.

### 7.3 Strategy Taxonomy (UDS)

Equivalent capability mapping from CANopen families:
- Protocol field mutation
  - SID/sub-function/length/format errors.
- State machine attacks
  - illegal session transitions, reset/session race conditions.
- Timing attacks
  - P2/P2* boundary and jitter abuse.
- Resource exhaustion
  - high-rate functional and physical request floods.
- Cross-service interactions
  - interleaved RoutineControl + SecurityAccess + TransferData sequences.
- Boundary attacks
  - DID/routine IDs at limits, malformed segmented payloads.

### 7.4 Safety Envelope

Mandatory controls:
- max requests/sec
- max campaign runtime
- max consecutive anomalies before halt
- service deny-list for destructive paths by default
- emergency stop integration

## 8) Reporting Architecture

### 8.1 Data Contract

Top-level report schema should include:
- metadata
  - tool version, timestamp, target definitions, transport config
- campaign
  - stages, durations, completion/failure status
- discovery
  - endpoints, supported services/sessions, capability map
- attacks
  - per-plugin and per-strategy statistics
- monitoring
  - classified event stream and alert summaries
- findings
  - severity-ranked issues with reproducibility metadata
- raw excerpts
  - optional sampled request/response traces

### 8.2 Views

- JSON (machine-readable)
  - canonical schema for CI pipelines and longitudinal analysis.
- HTML (human-readable)
  - executive summary + technical drill-down + timeline.
- Optional CSV extracts
  - quick slicing of findings and timing metrics.

### 8.3 Severity and Evidence

Each finding should capture:
- condition observed
- expected vs actual behavior
- evidence references (request/response IDs, timestamps)
- confidence score
- reproduction steps (deterministic seed and config)

## 9) Plugin Architecture

### 9.1 Why Plugins

Current CANopen code has implicit fuzzer contracts repeated across files. UDS platform should formalize extension points to avoid duplicated execution boilerplate.

### 9.2 Plugin Types

- DiscoveryPlugin
  - contributes discovery probes and endpoint intelligence.
- AttackPlugin
  - contributes one or more strategies and optional prerequisites.
- DetectorPlugin
  - contributes anomaly detectors and alert rules.
- ReporterPlugin
  - contributes custom output renderers or sink integrations.

### 9.3 Plugin Contract (Conceptual)

Each plugin declares:
- id, name, version, compatible_api_version
- capabilities list
- dependencies on other plugin IDs or required campaign artifacts
- configuration schema fragment
- hooks:
  - validate(context)
  - setup(context)
  - execute(context)
  - teardown(context)

### 9.4 Plugin Runtime Model

- Registry loads built-in plugins first, then external plugins.
- Dependency resolver creates an execution DAG.
- Orchestrator executes in topological order.
- Plugin output is normalized into shared result schema.
- Failures are isolated per plugin unless marked blocking.

### 9.5 Packaging and Distribution

- Internal plugins packaged under plugins/builtin.
- External plugins discoverable via Python entry points.
- Signature/hash verification optional for controlled environments.

## 10) Equivalent Capability Matrix

CANopen Capability -> UDS Equivalent

- Passive node discovery -> endpoint and response ID discovery
- Active SDO probing -> service/session/security capability probing
- Hidden OD scan -> hidden DID/routine/service behavior probing
- SDO fuzzing -> DID/Routine/SecurityAccess request mutation fuzzing
- PDO/NMT/SYNC timing interactions -> session/keepalive/timing/state interactions
- EMCY monitoring -> NRC/error/timing/anomaly monitoring
- Unified report generation -> same pattern with UDS semantics

## 11) Key Design Improvements Over Current Baseline

1. Explicit plugin API
- Removes repeated per-fuzzer orchestration code.

2. Dedicated reporting package
- Current baseline embeds HTML generation in orchestrator; UDS should separate rendering concerns.

3. Strong schema versioning
- Versioned JSON schema for compatibility across releases.

4. Better transport abstraction
- First-class ISO-TP handling and transport diagnostics.

5. Deterministic campaigns
- Seeded mutation engine and replay artifacts by design.

## 12) Dependency-Ordered Implementation Roadmap

Phase 0: Foundation Decisions
- Finalize transport stack choice and target hardware matrix.
- Define safety policy defaults and prohibited services list.
- Freeze top-level report schema v1.

Dependencies: none.

Phase 1: Core Framework
- Implement core models, config loader, logging, and orchestrator skeleton.
- Add stage registry and campaign context lifecycle.
- Add result schema validators.

Dependencies: Phase 0.

Phase 2: Transport Layer
- Implement CAN bus abstraction + ISO-TP stack + addressing model.
- Add transport diagnostics and retry/timeouts.
- Validate with loopback/simulator tests.

Dependencies: Phase 1.

Phase 3: UDS Client Core
- Implement service codec and response parser.
- Implement session manager and basic keep-alive (TesterPresent).
- Implement NRC catalog and standardized error mapping.

Dependencies: Phase 2.

Phase 4: Discovery Subsystem
- Endpoint scanner (physical/functional).
- Service and session probing.
- Initial target profile generation.

Dependencies: Phase 3.

Phase 5: Monitoring and Oracle
- Event bus and classified event model.
- Rule engine and detectors for timing/session/NRC anomalies.
- Persistent telemetry export.

Dependencies: Phase 3 (and integrated with Phase 4 outputs).

Phase 6: Attack Framework Kernel
- Plugin interfaces, registry, and dependency resolver.
- Attack plan execution engine.
- Shared mutation primitives and deterministic seed handling.

Dependencies: Phases 1, 3, 5.

Phase 7: Initial Attack Plugins (MVP Set)
- session_fuzzer
- security_access_fuzzer
- did_fuzzer
- timing_fuzzer
- transport_fuzzer

Dependencies: Phase 6 plus discovery/target profiles from Phase 4.

Phase 8: Reporting Stack
- JSON reporter (schema v1).
- HTML reporter with executive + technical sections.
- Finding severity scoring and evidence linking.

Dependencies: Phases 1, 5, 7.

Phase 9: CLI and User Workflows
- discover command
- campaign run command
- profile inspect/export command
- report rendering command

Dependencies: Phases 4, 7, 8.

Phase 10: Extended Attack Plugins
- routine_fuzzer
- transfer_fuzzer
- state_machine_fuzzer
- cross_service_fuzzer

Dependencies: Phase 7 stability and additional UDS client support.

Phase 11: Test Hardening and CI
- Unit tests per module.
- Contract tests for plugin API.
- Integration tests with simulated ECU.
- Regression baseline reports.

Dependencies: all prior phases.

Phase 12: Pilot Validation
- Run controlled lab campaigns on representative ECUs.
- Tune safety limits and anomaly detectors.
- Freeze v1.0 config profiles.

Dependencies: Phase 11.

## 13) Suggested Initial Milestones (Practical)

Milestone A (2-3 weeks)
- Core + transport + minimal UDS client + endpoint discovery.

Milestone B (2-3 weeks)
- Plugin kernel + first 3 attack plugins + oracle.

Milestone C (2 weeks)
- Reporting + CLI + integration tests + replay support.

Milestone D (ongoing)
- Advanced plugins, compliance profiles, and longitudinal analytics.

## 14) Risks and Mitigations

Risk: Protocol misuse can trigger destructive ECU behavior.
- Mitigation: strict default deny-list, bounded rates, emergency stop.

Risk: Timing-sensitive false positives.
- Mitigation: baseline calibration runs and confidence scoring.

Risk: Plugin quality drift.
- Mitigation: plugin contract tests and schema validation gates.

Risk: Hardware/driver variability.
- Mitigation: transport diagnostics, adapter abstraction, capability flags.

## 15) Acceptance Criteria for v1

- Can discover and profile UDS endpoints over ISO-TP.
- Can execute at least 5 core UDS attack plugins with deterministic replay.
- Produces schema-valid JSON and readable HTML reports.
- Separates expected fuzz inputs from actual anomalies.
- Supports configurable safety limits and campaign abort policies.
- Achieves stable automated test coverage for orchestrator, plugins, and reporting.
