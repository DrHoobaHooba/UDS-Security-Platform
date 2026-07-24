# Technical Debt Report

Date: 2026-07-23

## Critical Debt

1. Dynamic plugin trust boundary
- Risk: Arbitrary code execution via dynamic file/module loading.
- Priority: P0
- Proposed owner: Plugin framework

## High Debt

1. Startup check extensibility architecture
- Debt: Checks are centralized in startup manager and not module-pluggable.
- Priority: P1

2. Lifecycle observability for plugin teardown failures
- Debt: Teardown exceptions are suppressed without structured emission.
- Priority: P1

3. Runtime health beyond startup
- Debt: No continuous health probes for transport, request pipeline, or reporting output pressure.
- Priority: P1

## Medium Debt

1. Configuration schema enforcement depth
- Debt: Type coercion exists, but semantic constraints need richer schema rules.
- Priority: P2

2. Concurrency scalability profiling
- Debt: Locking is correctness-oriented; contention behavior is not profiled.
- Priority: P2

3. GUI interaction test depth
- Debt: Architecture tests exist but event-driven widget behavior lacks deeper automation.
- Priority: P2

## Low Debt

1. Startup report artifact standardization
- Debt: Startup verification data is returned but not consistently persisted as an artifact.
- Priority: P3

2. Dependency key typing in DI container
- Debt: String service ids can drift over time without typed constants.
- Priority: P3

## Debt Burn-Down Sequence

1. Implement plugin trust policy and block unsafe dynamic loads in default mode.
2. Add pluggable startup check providers.
3. Add lifecycle telemetry/events and teardown failure warnings.
4. Add runtime health probes and reporting backpressure guards.
5. Expand schema-level config validation and GUI integration test depth.
