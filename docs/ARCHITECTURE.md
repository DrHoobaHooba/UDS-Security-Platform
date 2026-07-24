# Architecture

This document describes the integration architecture for the UDS-Security-Platform, including startup orchestration, dependency injection, plugin registration, and runtime module boundaries.

Documentation navigation: see docs/INDEX.md.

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

## Integration Components

- `integration.container.ServiceContainer`: dependency injection container for singleton/transient services.
- `integration.plugin_registration`: built-in plugin registration with dependency validation.
- `integration.startup.StartupManager`: startup workflow coordinator.
- `config.loader.ConfigLoader`: typed config load/dump and default config generation.

## Startup Workflow

1. CLI receives command and config path.
2. Startup manager ensures a default config exists.
3. Config loader reads and maps YAML into typed `AppConfig`.
4. Service container is built with core services and config views.
5. Plugin registry is created and built-in plugins are registered based on `plugins.enabled`.
6. Startup checks validate transport/protocol values, plugin registration status, and report directory accessibility.
7. Runtime command proceeds only when all startup checks pass.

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
- `integration` may depend on `core`, `config`, and `plugins`.
- `cli` may depend on all public interfaces and composition roots, and should route startup through `integration`.

## Updated Architecture Diagram

```mermaid
flowchart TD
	CLI[CLI Main] --> SM[StartupManager]
	SM --> CL[ConfigLoader]
	CL --> CFG[AppConfig]

	SM --> DI[ServiceContainer]
	SM --> PR[PluginRegistration]
	PR --> REG[PluginRegistry]

	REG --> P1[ServiceDiscovery Plugin]
	REG --> P2[DIDEnumeration Plugin]
	REG --> P3[SecurityAccess Plugin]
	REG --> P4[UDSFuzzing Plugin]
	REG --> P5[RoutineControl Plugin]
	REG --> P6[ECUFingerprinting Plugin]

	SM --> SC[Startup Checks]
	SC -->|pass| RUN[Runtime Commands]
	SC -->|fail| ERR[ConfigurationError]

	RUN --> GUI[GUI Shell]
	RUN --> ATT[Attack Execution]
	ATT --> REP[Reporting Engine]
```
