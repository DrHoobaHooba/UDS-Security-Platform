# UDS Security Platform v2 — Gap Analysis

**Date:** 2026-07-23  
**Baseline:** Platform v1 (pre-evolution)  
**Target:** Platform v2 (post-evolution)

---

## 1. Scope

This document identifies remaining gaps between the evolved UDS Security Platform v2 and:
- Commercial automotive diagnostic tools (ETAS INCA, Vector CANalyzer/CANoe)
- Open-source automotive security research frameworks (CanCat, CANToolz, Caring Caribou)
- Modern penetration testing frameworks (Metasploit, Burp Suite)
- ISO/SAE standards compliance (ISO 14229-1:2020, ISO 15765-2:2016, ISO 21434)

---

## 2. What Was Implemented (v1 → v2 Delta)

| Feature | v1 | v2 |
|---------|-----|-----|
| Mutation engine strategies | 5 basic | 13 strategies + adaptive weighting |
| Campaign management | Single-shot `fuzz()` | Persistent campaigns, pause/resume, replay |
| State-aware fuzzing | None | `StateContext`, session establishment, TesterPresent |
| Coverage tracking | None | `ProtocolCoverage` with 5 dimensions + scoring |
| Crash/anomaly detection | 1 detector (exception) | 5 detectors (timeout, malformed, timing, unexpected-positive) |
| SecurityAccess analysis | Basic Shannon entropy | LCG detection, counter detection, timing classification, replay detection, timestamp detection |
| SecurityAccess reporting | None | HTML/JSON/Markdown with risk factors + recommendations |
| Discovery | Stub only | `DIDEnumerator`, `RoutineEnumerator`, `ECURecon`, capability map |
| ECU state modeling | None | `ECUStateGraph`, `SessionNode`, `TransitionEdge`, `ECUStateDiscovery` |
| Programming security | None | `ProgrammingSecurityAssessor` with 30+ test cases |
| Root cause analysis | None | `RCAEngine`, `CrashMinimizer`, `ReproductionStepGenerator` |
| CVSS scoring | None | `CVSSv31Score` with all base metrics + 6 pre-built profiles |
| Professional reporting | Basic HTML/JSON | Executive summary, risk framework, CVSS integration, professional CSS |
| Architecture review | None | `architecture_review.md`, `technical_debt.md`, `maturity_assessment.md` |
| Test suite | ~258 tests | +113 tests = 371 total |
| Performance benchmarks | None | `MutationEngineBenchmark`, `CoverageBenchmark`, `FuzzerThroughputBenchmark` |

---

## 3. Remaining Gaps vs. Commercial Tools

### 3.1 Transport Layer Gaps

| Gap | Priority | Effort | Notes |
|-----|----------|--------|-------|
| **Async ISO-TP transport** | P0 | L | Required for high-throughput fuzzing (>100 msgs/sec) |
| **CAN FD support (64-byte DLC)** | P0 | L | Mandatory for post-2018 automotive platforms |
| **ISO-TP extended addressing** | P0 | M | Required for ~60% of production ECUs |
| **WAIT flow-control retry** | P0 | S | Causes false failures on compliant ECUs today |
| **DoIP transport (ISO 13400)** | P1 | XL | Ethernet-based diagnostics now widespread |
| **J1939 transport** | P2 | XL | Commercial vehicle / heavy duty requirement |
| **K-Line / ISO 9141-2** | P3 | L | Legacy ECUs in classic/vintage vehicles |

### 3.2 Protocol Coverage Gaps

| Gap | Priority | Notes |
|-----|----------|-------|
| `ReadMemoryByAddress` (0x23) implementation | P0 | Critical for memory forensics |
| `WriteMemoryByAddress` (0x3D) implementation | P0 | Required for flashing research |
| `InputOutputControlByIdentifier` (0x2F) | P0 | Actuator testing capability |
| `DynamicallyDefineDataIdentifier` (0x2C) | P1 | Dynamic DID construction |
| `ControlDTCSetting` (0x85) | P1 | DTC manipulation |
| `ResponseOnEvent` (0x86) | P2 | Event-driven protocol coverage |
| OBD-II Mode 0x01–0x09 | P2 | Standard emissions diagnostics |
| OEM-reserved service range (0x83–0xBE) | P1 | Probing without validation rejection |

### 3.3 Fuzzing Gaps

| Gap | Priority | Notes |
|-----|----------|-------|
| **Distributed execution** | P0 | Multi-instance campaign coordination |
| **Async / parallel case execution** | P0 | Current: 1 req/RTT; target: 10–100x throughput |
| **Grammar-based fuzzing** | P1 | Protocol-aware structure mutation |
| **Genetic algorithm mutation** | P1 | Evolutionary search for crash inputs |
| **Taint tracking** | P2 | Identify which input bytes influence behavior |
| **Snapshot fuzzing** | P3 | In-process snapshot + restore for speed |

### 3.4 SecurityAccess Gaps

| Gap | Priority | Notes |
|-----|----------|-------|
| **OEM algorithm library** | P0 | Common OEM algorithms (Volkswagen, BMW, Bosch patterns) |
| **HMAC-based key plugin** | P0 | Reference HMAC-SHA256 plugin |
| **Brute-force scheduler** | P1 | Systematic key-space enumeration with rate limiting |
| **Side-channel analysis** | P1 | Differential timing analysis (requires µs-precision timing) |
| **Session re-establishment on NRC 0x36** | P1 | Currently aborts on exceeded attempts |

### 3.5 Testing & Quality Gaps

| Gap | Priority | Notes |
|-----|----------|-------|
| **Virtual ECU simulator** | P0 | Full software ECU for CI/CD testing |
| **Hardware-in-the-loop test harness** | P1 | Automated test execution against real ECU |
| **CI/CD pipeline (GitHub Actions)** | P0 | Missing `.github/workflows/` |
| **Code coverage enforcement (>90%)** | P1 | Target: 90%+ branch coverage |
| **Mutation testing (mutmut/cosmic-ray)** | P2 | Test suite quality measurement |

### 3.6 Reporting Gaps

| Gap | Priority | Notes |
|-----|----------|-------|
| **PDF export** | P1 | Required for formal security assessments |
| **AUTOSAR-specific finding categories** | P1 | SecOC bypass, key management |
| **ISO 21434 compliance mapping** | P1 | Map findings to TARA risk items |
| **CVSS Temporal/Environmental metrics** | P2 | Full CVSS scoring (currently base only) |

---

## 4. Gaps vs. Research Frameworks

### vs. Caring Caribou (systematic UDS scanner)
- **Gap**: Caring Caribou's `uds` module covers the full service scan with hex dump output; v2 covers similar ground but lacks interactive REPL mode
- **Gap**: No live CAN bus sniffing / passive monitoring mode

### vs. CanCat (Python CAN research tool)
- **Gap**: No passive frame capture with protocol dissection
- **Gap**: No USB-CAN bridge auto-detection

### vs. CANToolz (modular pipeline)
- **Gap**: No pipeline/plugin chaining for CAN message transformation
- **Gap**: No fuzzing-at-CAN-layer (below ISO-TP)

---

## 5. Compliance Gaps

| Standard | Status | Gap |
|----------|--------|-----|
| ISO 14229-1:2020 | Partial | Missing 0x23, 0x2C, 0x2F, 0x3D, 0x85, 0x86, 0x87 |
| ISO 15765-2:2016 | Partial | Missing CAN FD, extended addressing, WAIT FC |
| ISO 21434:2021 | None | No TARA / threat modeling integration |
| SAE J1979 | None | No OBD-II Mode 01–09 support |
| AUTOSAR Diagnostic | None | No NM, DCM, DEM service awareness |

---

## 6. Priority Remediation Roadmap

### Immediate (v2.1 — next sprint)
1. Fix WAIT flow-control (S effort, P0)
2. Add CI/CD pipeline (S effort, P0)
3. Add `ReadMemoryByAddress` (M effort, P0)
4. Add HMAC key plugin (S effort, P0)
5. Add session re-establishment on NRC 0x36 (S effort, P1)

### Short-term (v2.2 — next quarter)
1. Async ISO-TP transport
2. ISO-TP extended addressing
3. Virtual ECU simulator for CI
4. PDF report export
5. OEM algorithm library (at least 3 common patterns)

### Medium-term (v3.0 — next year)
1. CAN FD support
2. DoIP (ISO 13400) transport
3. Distributed fuzzing execution
4. Grammar-based fuzzing
5. ISO 21434 compliance mapping
