# Architecture (Phase 1)

This document describes the initial dependency boundaries for the UDS-Security-Platform scaffold.

## Layers

- `core`: shared types, exceptions, lifecycle contracts
- `config`: application and logging configuration models/loaders
- `transport`: CAN and ISO-TP abstractions
- `protocol`: UDS protocol abstractions and service contracts
- `discovery`: endpoint scanning and capability probing contracts
- `attacks`: attack plan and execution contracts
- `monitoring`: runtime telemetry and anomaly event contracts
- `plugins`: extensibility contracts and plugin lifecycle
- `reporting`: report schema and renderer interfaces
- `gui`: UI-facing controller and view-model interfaces
- `cli`: command-line entry and orchestration shell

## Dependency rules

- `core` has no internal dependencies on higher layers.
- `config` may depend on `core`.
- `transport` may depend on `core`.
- `protocol` may depend on `core` and `transport` interfaces.
- `discovery` may depend on `core`, `transport`, and `protocol` interfaces.
- `attacks` may depend on `core`, `protocol`, `transport`, and `monitoring` interfaces.
- `monitoring` may depend on `core`.
- `plugins` may depend on `core`, `config`, `protocol`, `transport`, `reporting` interfaces.
- `reporting` may depend on `core`.
- `gui` may depend on `core`, `config`, and facades/interfaces from other layers.
- `cli` may depend on all public interfaces and composition roots.
