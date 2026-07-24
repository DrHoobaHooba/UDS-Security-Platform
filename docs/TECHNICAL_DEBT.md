# UDS Security Platform — Technical Debt Register

**Date:** 2026-07-23  
**Classification:** Internal Engineering Document

---

## Overview

This register catalogs all identified technical debt items across the platform. Each item is scored by **effort** (S/M/L/XL) and **impact** (1–5, where 5 is highest). Items are ordered by priority score (impact × inverse effort).

---

## Debt Category: Transport

| ID | Description | Effort | Impact | Priority |
|----|-------------|--------|--------|----------|
| TD-T-01 | `IsoTpTransport` is fully synchronous — `time.sleep()` blocks the GIL and prevents concurrent fuzzing | L | 5 | **Critical** |
| TD-T-02 | WAIT flow-control frame raises exception instead of retrying — causes false failures on compliant ECUs | M | 5 | **Critical** |
| TD-T-03 | No extended addressing support (ISO 15765-2 §9.8) — cannot test most modern production ECUs | L | 5 | **Critical** |
| TD-T-04 | `_pending` deque grows unbounded — memory leak under high frame load | S | 4 | High |
| TD-T-05 | STmin 0xF1–0xF9 (100–900 µs) rounded to 1ms — violates spec and may cause frame rejection | S | 3 | Medium |
| TD-T-06 | No CAN FD support — excludes entire generation of automotive platforms | XL | 4 | High |
| TD-T-07 | Single global `RLock` serializes ALL channels on shared transport — N×slowdown under multi-channel | M | 4 | High |
| TD-T-08 | No loopback/simulator transport — cannot unit-test without real hardware | M | 5 | High |
| TD-T-09 | First-frame limited to 0x0FFF (4095) bytes — spec supports escape sequence for longer messages | M | 3 | Medium |
| TD-T-10 | No N_Cr (consecutive frame) timeout — hangs indefinitely if CF is never received | S | 4 | High |

---

## Debt Category: Protocol / UDS

| ID | Description | Effort | Impact | Priority |
|----|-------------|--------|--------|----------|
| TD-U-01 | Service ID validation `0x10–0x3E` rejects OEM reserved range (0x83–0xBE) and NRC-adjacent values | S | 5 | **Critical** |
| TD-U-02 | `ReadMemoryByAddress` (0x23), `WriteMemoryByAddress` (0x3D), `IOCBI` (0x2F) not implemented | M | 4 | High |
| TD-U-03 | `UDSResponse.from_bytes()` raises on NRC instead of returning — forces callers into exception-driven flow | S | 4 | High |
| TD-U-04 | No service PDU builders/parsers (RDBI DID list, RoutineControl result parsing, etc.) | L | 3 | Medium |
| TD-U-05 | TesterPresent keep-alive not automatic — long campaigns will lose session | M | 5 | **Critical** |
| TD-U-06 | No OBD-II Mode 0x01–0x09 support | L | 2 | Low |
| TD-U-07 | `DiagnosticSessionControl` response parsing does not extract P2/P2* timing parameters | S | 3 | Medium |

---

## Debt Category: Fuzzing

| ID | Description | Effort | Impact | Priority |
|----|-------------|--------|--------|----------|
| TD-F-01 | No ECU state machine integration — fuzzer does not set up sessions before testing session-gated services | M | 5 | **Critical** |
| TD-F-02 | No campaign persistence — campaign progress lost on process crash/restart | M | 5 | **Critical** |
| TD-F-03 | No pause/resume — long campaigns cannot be safely interrupted | M | 4 | High |
| TD-F-04 | No protocol coverage measurement — cannot know what percentage of service space has been tested | L | 5 | **Critical** |
| TD-F-05 | No ISO-TP layer fuzzing — transport fragmentation attacks not possible | M | 5 | **Critical** |
| TD-F-06 | Magic value set too small (`{0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF}`) — missing protocol-specific values | S | 4 | High |
| TD-F-07 | `MutationEngine` cannot be extended without modifying source — not truly pluggable | S | 3 | Medium |
| TD-F-08 | All fuzz cases execute serially — throughput limited to one request per RTT | L | 4 | High |
| TD-F-09 | No test case minimization after crash — reproduced bugs may have unnecessary bytes | L | 3 | Medium |
| TD-F-10 | Corpus seeded only from `supported` responses — misses interesting conditional responses | S | 3 | Medium |

---

## Debt Category: SecurityAccess

| ID | Description | Effort | Impact | Priority |
|----|-------------|--------|--------|----------|
| TD-SA-01 | Entropy analysis does not compute inter-seed correlations or difference series | M | 5 | **Critical** |
| TD-SA-02 | No LCG pattern detection — linear congruential generators are common in weak ECU implementations | M | 5 | **Critical** |
| TD-SA-03 | No timing jitter analysis — hardware RNG and software counter have distinct timing signatures | M | 4 | High |
| TD-SA-04 | No seed replay detection — does not check if ECU reissues identical seeds across sessions | S | 5 | **Critical** |
| TD-SA-05 | Key plugin XOR mask is hardcoded bytes — cannot represent multi-step algorithms (HMAC, AES-based) | M | 4 | High |
| TD-SA-06 | No session re-establishment on NRC 0x36 (ExceededNumberOfAttempts) | S | 4 | High |
| TD-SA-07 | `analyze_patterns()` returns raw dict — not typed, not extensible | S | 2 | Low |

---

## Debt Category: Discovery

| ID | Description | Effort | Impact | Priority |
|----|-------------|--------|--------|----------|
| TD-D-01 | `discovery/` module is entirely a stub — no implementation | L | 5 | **Critical** |
| TD-D-02 | DID enumeration in plugin is complete but not integrated into discovery pipeline | M | 4 | High |
| TD-D-03 | No routine ID enumeration | M | 4 | High |
| TD-D-04 | No memory address scanning | L | 3 | Medium |
| TD-D-05 | No service dependency mapping (which services require which session/security level) | M | 4 | High |
| TD-D-06 | No attack surface graph construction from discovery results | L | 4 | High |

---

## Debt Category: Reporting

| ID | Description | Effort | Impact | Priority |
|----|-------------|--------|--------|----------|
| TD-R-01 | No CVSS v3.1 score calculation | M | 5 | **Critical** |
| TD-R-02 | No risk rating framework | S | 5 | **Critical** |
| TD-R-03 | HTML report has no CSS styling — not professional-grade | S | 3 | Medium |
| TD-R-04 | No executive summary generation | M | 4 | High |
| TD-R-05 | PDF export is a stub — not implemented | XL | 4 | High |
| TD-R-06 | No packet evidence / annotated hex dump in findings | M | 3 | Medium |
| TD-R-07 | No AUTOSAR/automotive-specific finding categories | M | 2 | Low |
| TD-R-08 | `ReportDocument` is `TypedDict` — no schema validation | S | 2 | Low |

---

## Debt Category: Testing

| ID | Description | Effort | Impact | Priority |
|----|-------------|--------|--------|----------|
| TD-QA-01 | No mock ECU framework — cannot test protocol behavior without hardware | L | 5 | **Critical** |
| TD-QA-02 | Fuzzing tests test infrastructure, not correctness of generated cases | M | 4 | High |
| TD-QA-03 | No integration tests for full campaign flow | M | 5 | **Critical** |
| TD-QA-04 | No CI/CD pipeline configuration | S | 3 | Medium |
| TD-QA-05 | Test coverage below 90% in new modules | ongoing | 4 | High |

---

## Debt Category: Architecture

| ID | Description | Effort | Impact | Priority |
|----|-------------|--------|--------|----------|
| TD-A-01 | `_run_awaitable_blocking()` duplicated in multiple plugins | S | 2 | Low |
| TD-A-02 | No event bus / observer pattern — components cannot subscribe to platform events | L | 3 | Medium |
| TD-A-03 | `RequestSender` is a raw callable typedef with no contract interface | S | 3 | Medium |
| TD-A-04 | No dependency injection container — wiring is manual and verbose | L | 2 | Low |
| TD-A-05 | Monitoring module is a stub | L | 3 | Medium |

---

## Resolved Items

*(None at time of this review)*

---

## Debt Scoring Matrix

| Score | Meaning |
|-------|---------|
| **Critical** | Blocks professional use; resolve in v2.0 |
| **High** | Significant limitation; resolve in v2.1 |
| **Medium** | Quality/maintainability concern; resolve in v2.2 |
| **Low** | Nice-to-have; address when convenient |
