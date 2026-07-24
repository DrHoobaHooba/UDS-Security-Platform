# UDS Security Platform v2 — Architecture

**Date:** 2026-07-23  
**Version:** 2.0  
**Status:** Implemented

---

## 1. Module Map

```
src/uds_security_platform/
│
├── attacks/                     # Attack modules
│   ├── base.py                  # BaseAttack ABC
│   ├── ecu_fingerprinting.py    # ECU fingerprinting
│   ├── fuzzing.py               # Legacy fuzzer (compatibility)
│   ├── programming.py           # ★ NEW: RequestDownload/TransferData security
│   ├── routine_control.py       # RoutineControl attack
│   └── security_access.py       # SecurityAccess orchestration
│
├── analysis/                    # ★ NEW: Analytical engines
│   ├── __init__.py
│   └── rca.py                   # Root Cause Analysis engine
│
├── benchmarks/                  # ★ NEW: Performance benchmarks
│   ├── __init__.py
│   └── fuzzing_benchmark.py     # Mutation/coverage/throughput benchmarks
│
├── client/                      # ECU communication clients
│   ├── ecu_client.py
│   ├── request_scheduler.py
│   ├── security_manager.py
│   ├── session_manager.py
│   └── transport_adapter.py
│
├── config/                      # Configuration management
│   ├── loader.py
│   ├── logging.py
│   └── models.py
│
├── core/                        # Shared domain models
│   ├── exceptions.py
│   ├── lifecycle.py
│   ├── models.py                # TargetDescriptor, CampaignContext
│   └── types.py
│
├── discovery/                   # ★ EXPANDED: ECU reconnaissance
│   ├── interfaces.py            # DiscoveryServiceInterface ABC
│   └── recon.py                 # ★ NEW: DIDEnumerator, RoutineEnumerator, ECURecon
│
├── fuzzing/                     # ★ NEW: Professional fuzzing framework
│   ├── __init__.py
│   ├── campaign.py              # Campaign lifecycle + persistence
│   ├── coverage.py              # Protocol coverage tracking
│   ├── crash_detector.py        # Multi-detector anomaly detection
│   ├── fuzzers.py               # 9 specialized fuzzer classes
│   └── mutation.py              # Adaptive mutation engine (13 strategies)
│
├── gui/                         # Shell architecture (Phase 1)
│   ├── app.py, shell.py, tabs.py, ...
│
├── monitoring/                  # Monitoring interfaces (stub)
│   └── interfaces.py
│
├── plugins/                     # Plugin framework
│   ├── base.py, interfaces.py, registry.py
│   ├── did_enumeration.py
│   ├── ecu_fingerprinting.py
│   ├── routine_control.py
│   ├── security_access.py
│   ├── service_discovery.py
│   └── uds_fuzzing.py
│
├── protocol/                    # UDS protocol layer
│   ├── base.py
│   └── uds/
│       ├── base.py              # UDSRequest / UDSResponse
│       ├── constants.py         # UDSServiceId, NRC enums
│       ├── exceptions.py
│       ├── interfaces.py
│       ├── registry.py
│       ├── request.py
│       ├── response.py
│       ├── services/
│       └── session.py
│
├── reporting/                   # Reporting engine
│   ├── base.py
│   ├── engine.py                # Multi-format report engine
│   ├── ecu_fingerprint_reporter.py
│   ├── professional.py          # ★ NEW: Executive summary + CVSS HTML
│   ├── risk.py                  # ★ NEW: CVSSv31Score + SecurityFinding
│   └── schema.py
│
├── security/                    # ★ NEW: SecurityAccess research framework
│   ├── __init__.py
│   ├── assessment_report.py     # SA assessment HTML/MD/JSON reports
│   └── seed_analysis.py         # LCG/counter/entropy/timing/replay analysis
│
├── state/                       # ★ NEW: ECU state modeling
│   ├── __init__.py
│   ├── discovery.py             # Session/security level discovery
│   └── model.py                 # ECUStateGraph, SessionNode, TransitionEdge
│
├── transport/                   # Transport layer
│   ├── base.py
│   ├── can/
│   ├── channel_manager.py
│   ├── connection_manager.py
│   ├── exceptions.py
│   ├── frame_logger.py
│   ├── isotp/
│   │   ├── channel.py
│   │   ├── interfaces.py
│   │   └── transport.py         # ISO-TP segmentation/reassembly
│   ├── models.py
│   ├── receiver.py
│   └── transmitter.py
│
└── utils/                       # Shared utilities
```

---

## 2. Key Design Patterns

### 2.1 Strategy Pattern — Mutation Engine
```
MutationEngine
  └── List[MutationStrategy]   ← pluggable, weighted, adaptive
        ├── BitFlipStrategy
        ├── MagicByteStrategy   ← UDS/automotive-aware
        ├── BoundaryValueStrategy
        ├── ServiceIdMutationStrategy  ← protocol-aware
        └── ... (13 total)
```

### 2.2 Campaign Lifecycle State Machine
```
PENDING → RUNNING → PAUSED → RUNNING → COMPLETED
                            ↓
                          FAILED / CANCELLED
```
Persistence: JSON files in configurable storage directory.  
Checkpointing: Every N cases, automatically saves progress.

### 2.3 Layered Detection — CrashDetector
```
CrashDetector
  ├── TimeoutDetector            (configurable threshold)
  ├── ExceptionCrashDetector
  ├── MalformedResponseDetector
  ├── TimingAnomalyDetector
  └── UnexpectedPositiveResponseDetector  (CRITICAL severity)
```
Each detector is independently registerable. CrashDetector returns all anomalies found.

### 2.4 Security Analysis Pipeline
```
seeds[] + timings[] 
  → EntropyAnalyzer      → shannon entropy, per-position entropy
  → LCGDetector          → counter/LCG parameter recovery
  → ReplayDetector       → duplicate seed detection
  → TimingAnalyzer       → CV classification (counter/algorithm/rng)
  → TimestampDetector    → Unix timestamp embedding check
  → SeedPatternAnalyzer  → Aggregate → SeedAnalysisResult
  → SecurityAccessAssessmentReporter → HTML / JSON / Markdown
```

### 2.5 ECU State Graph Construction
```
ECUStateDiscovery
  ├── SessionDiscovery       → probes 0x01–0x7F with 0x10
  ├── discover_transitions() → builds confirmed transition edges
  ├── SecurityLevelDiscovery → probes 0x27 odd subfunctions
  └── ServiceAvailabilityMapper → maps services per session
  → ECUStateGraph.attack_surface()
```

---

## 3. Data Flow for a Complete Assessment Campaign

```
1. ECURecon.run()
   └── Discovers sessions, DIDs, routines, security levels
   └── Produces ECUCapabilityMap

2. ECUStateDiscovery.build_state_graph()
   └── Maps transitions, privileges, service availability
   └── Produces ECUStateGraph

3. SeedPatternAnalyzer.analyze() [for each security level]
   └── Detects weak RNG patterns
   └── Produces SeedAnalysisResult

4. CampaignManager.create_campaign()
   └── StateAwareFuzzer + SecurityAccessFuzzer + ProgrammingFuzzer
   └── CrashDetector running on each result
   └── ProtocolCoverage tracking
   └── Checkpointing every 500 cases

5. RCAEngine.analyze() [for each anomaly]
   └── CrashMinimizer reduces inputs
   └── ReproductionStepGenerator produces steps
   └── RCAFinding persisted to disk

6. ProfessionalReportGenerator.generate()
   └── SecurityFinding[] with CVSSv31Score
   └── Coverage metrics
   └── HTML + JSON + Markdown output
```

---

## 4. Maturity Score Comparison (v1 vs v2)

| Dimension | v1 Score | v2 Score | Delta |
|-----------|----------|----------|-------|
| Transport | 2.25 | 2.5 | +0.25 |
| Discovery | 1.90 | 3.5 | +1.6 |
| Fuzzing | 1.64 | 4.0 | +2.36 |
| SecurityAccess | 2.50 | 4.0 | +1.5 |
| Programming Security | 1.00 | 3.5 | +2.5 |
| Protocol Robustness | 1.38 | 3.5 | +2.12 |
| Reporting | 2.25 | 4.0 | +1.75 |
| QA & Testing | 1.88 | 3.5 | +1.62 |
| Architecture | 2.63 | 4.0 | +1.37 |
| **Overall** | **1.89** | **3.61** | **+1.72** |

> Platform evolved from **Level 2 (Managed)** to **Level 3–4 (Defined/Quantified)** in one iteration.

---

## 5. New Module Count

| Module | Files Added | Key Classes |
|--------|-------------|-------------|
| `fuzzing/` | 5 | `MutationEngine`, `Campaign`, `CampaignManager`, 9 fuzzers, `CrashDetector`, `ProtocolCoverage` |
| `security/` | 3 | `SeedPatternAnalyzer`, `LCGDetector`, `SecurityAccessAssessmentReporter` |
| `state/` | 3 | `ECUStateGraph`, `ECUStateDiscovery`, `SessionDiscovery` |
| `analysis/` | 2 | `RCAEngine`, `CrashMinimizer` |
| `discovery/` | 1 (expanded) | `DIDEnumerator`, `RoutineEnumerator`, `ECURecon` |
| `reporting/` | 2 (expanded) | `CVSSv31Score`, `SecurityFinding`, `ProfessionalReportGenerator` |
| `attacks/` | 1 | `ProgrammingSecurityAssessor` |
| `benchmarks/` | 2 | `MutationEngineBenchmark`, `FuzzerThroughputBenchmark` |
| **Tests** | **5** | **113 new tests** |
| **Docs** | **5** | architecture_review, technical_debt, maturity_assessment, gap_analysis, v2_architecture |
