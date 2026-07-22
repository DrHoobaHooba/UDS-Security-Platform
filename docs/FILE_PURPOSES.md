# File Purposes and Future Responsibilities (Phase 1)

This document explains each generated file in the Phase 1 scaffold.

## Root files

- [pyproject.toml](../pyproject.toml)
  - Purpose: Declares build system, package metadata, dependencies, src layout, and test config.
  - Future responsibilities: versioning policy, optional extras expansion, lint/type/tool integration, release script entrypoints.

- [requirements.txt](../requirements.txt)
  - Purpose: Minimal runtime dependency list for local installation.
  - Future responsibilities: synchronized lock strategy, environment-specific constraints, reproducible pinning policy.

- [README.md](../README.md)
  - Purpose: Project overview, scope, install commands, and entry point references.
  - Future responsibilities: usage tutorials, command examples, architecture references, contribution and security policy links.

- [UDS_SECURITY_PLATFORM_DESIGN.md](../UDS_SECURITY_PLATFORM_DESIGN.md)
  - Purpose: Design baseline derived from CANopen analysis.
  - Future responsibilities: living architecture decisions and roadmap updates.

## Config folder

- [config/defaults.yaml](../config/defaults.yaml)
  - Purpose: Default application-level runtime settings.
  - Future responsibilities: profile defaults for environments, safe fuzzing limits, protocol tuning defaults.

- [config/logging.yaml](../config/logging.yaml)
  - Purpose: External logging policy scaffold.
  - Future responsibilities: multi-handler routing (file/json/console), per-module verbosity and redaction controls.

## Docs folder

- [docs/ARCHITECTURE.md](ARCHITECTURE.md)
  - Purpose: Layer definitions and dependency boundaries.
  - Future responsibilities: diagrams, integration flows, lifecycle interactions.

- [docs/DEPENDENCIES.md](DEPENDENCIES.md)
  - Purpose: Explicit dependency map between modules.
  - Future responsibilities: enforceable architecture constraints and rule evolution.

- [docs/CONFIGURATION.md](CONFIGURATION.md)
  - Purpose: Configuration management intent and planned expansion.
  - Future responsibilities: complete key reference, precedence rules, validation behavior.

- [docs/PLUGINS.md](PLUGINS.md)
  - Purpose: Plugin model overview and lifecycle outline.
  - Future responsibilities: plugin SDK details, compatibility policy, packaging and distribution guidance.

- [docs/FOLDER_TREE.md](FOLDER_TREE.md)
  - Purpose: Static snapshot of generated scaffold tree.
  - Future responsibilities: kept current as modules are added/renamed.

- [docs/FILE_PURPOSES.md](FILE_PURPOSES.md)
  - Purpose: Per-file purpose/responsibility index for the scaffold.
  - Future responsibilities: keep synchronized with project growth.

## Package root

- [src/uds_security_platform/__init__.py](../src/uds_security_platform/__init__.py)
  - Purpose: Top-level package marker and version metadata.
  - Future responsibilities: curated public API exports.

## CLI

- [src/uds_security_platform/cli/__init__.py](../src/uds_security_platform/cli/__init__.py)
  - Purpose: CLI package marker.
  - Future responsibilities: command module exports.

- [src/uds_security_platform/cli/main.py](../src/uds_security_platform/cli/main.py)
  - Purpose: CLI parser and process entrypoint scaffold.
  - Future responsibilities: command dispatch, config/bootstrap wiring, runtime error-to-exit-code mapping.

## Core

- [src/uds_security_platform/core/__init__.py](../src/uds_security_platform/core/__init__.py)
  - Purpose: Core public exports.
  - Future responsibilities: stable internal API surface management.

- [src/uds_security_platform/core/types.py](../src/uds_security_platform/core/types.py)
  - Purpose: Shared state enums.
  - Future responsibilities: common typed constants and lifecycle vocabulary.

- [src/uds_security_platform/core/exceptions.py](../src/uds_security_platform/core/exceptions.py)
  - Purpose: Domain-specific exception hierarchy.
  - Future responsibilities: richer error taxonomy and context payload patterns.

- [src/uds_security_platform/core/lifecycle.py](../src/uds_security_platform/core/lifecycle.py)
  - Purpose: Lifecycle abstract contract.
  - Future responsibilities: orchestration-safe startup/shutdown patterns and component health semantics.

- [src/uds_security_platform/core/models.py](../src/uds_security_platform/core/models.py)
  - Purpose: Shared typed models for targets, campaign context, and plugin results.
  - Future responsibilities: canonical cross-layer DTOs and schema-versioned execution data contracts.

## Discovery

- [src/uds_security_platform/discovery/__init__.py](../src/uds_security_platform/discovery/__init__.py)
  - Purpose: Discovery package export surface.
  - Future responsibilities: discovery facade exports and submodule registration.

- [src/uds_security_platform/discovery/interfaces.py](../src/uds_security_platform/discovery/interfaces.py)
  - Purpose: Discovery service contract for endpoint scanning.
  - Future responsibilities: service/session/DID probing interfaces and profile enrichment contracts.

## Attacks

- [src/uds_security_platform/attacks/__init__.py](../src/uds_security_platform/attacks/__init__.py)
  - Purpose: Attack package export surface.
  - Future responsibilities: attack planner/executor facade exports.

- [src/uds_security_platform/attacks/base.py](../src/uds_security_platform/attacks/base.py)
  - Purpose: Attack plan datamodel and executor interface.
  - Future responsibilities: dependency-aware plan graphs, replayability metadata, and execution policies.

## Monitoring

- [src/uds_security_platform/monitoring/__init__.py](../src/uds_security_platform/monitoring/__init__.py)
  - Purpose: Monitoring package export surface.
  - Future responsibilities: detector pipeline and event store exports.

- [src/uds_security_platform/monitoring/interfaces.py](../src/uds_security_platform/monitoring/interfaces.py)
  - Purpose: Monitoring event and monitor contracts.
  - Future responsibilities: anomaly detector interfaces, event classification taxonomy, and snapshot/query patterns.

## Config package

- [src/uds_security_platform/config/__init__.py](../src/uds_security_platform/config/__init__.py)
  - Purpose: Config package exports.
  - Future responsibilities: model/loader facade stability.

- [src/uds_security_platform/config/models.py](../src/uds_security_platform/config/models.py)
  - Purpose: Typed configuration dataclasses for all top-level sections.
  - Future responsibilities: validation decorators, schema evolution, migration utilities.

- [src/uds_security_platform/config/loader.py](../src/uds_security_platform/config/loader.py)
  - Purpose: YAML loader/dumper scaffold for app config.
  - Future responsibilities: layered merge strategy (defaults/env/CLI/secrets), strict validation and diagnostics.

- [src/uds_security_platform/config/logging.py](../src/uds_security_platform/config/logging.py)
  - Purpose: Conversion of typed logging settings into dictConfig payload.
  - Future responsibilities: formatter selection, structured logging support, sink routing logic.

## Transport

- [src/uds_security_platform/transport/__init__.py](../src/uds_security_platform/transport/__init__.py)
  - Purpose: Transport package exports.
  - Future responsibilities: adapter discovery and unified transport facade exposure.

- [src/uds_security_platform/transport/base.py](../src/uds_security_platform/transport/base.py)
  - Purpose: Transport frame model and transport interface contract.
  - Future responsibilities: stats/telemetry hooks, retry/backoff contracts, capability flags.

- [src/uds_security_platform/transport/can/__init__.py](../src/uds_security_platform/transport/can/__init__.py)
  - Purpose: CAN adapter package placeholder.
  - Future responsibilities: concrete python-can adapter implementation and configuration mapping.

- [src/uds_security_platform/transport/isotp/__init__.py](../src/uds_security_platform/transport/isotp/__init__.py)
  - Purpose: ISO-TP package marker and interface export.
  - Future responsibilities: concrete channel adapters and segmentation policy components.

- [src/uds_security_platform/transport/isotp/interfaces.py](../src/uds_security_platform/transport/isotp/interfaces.py)
  - Purpose: ISO-TP channel contract (payload send/receive).
  - Future responsibilities: block-size/flow-control negotiation contracts and timing profile integration.

## Protocol

- [src/uds_security_platform/protocol/__init__.py](../src/uds_security_platform/protocol/__init__.py)
  - Purpose: Protocol package exports.
  - Future responsibilities: protocol family registration and codec facade.

- [src/uds_security_platform/protocol/base.py](../src/uds_security_platform/protocol/base.py)
  - Purpose: Generic protocol message, codec, and session interfaces.
  - Future responsibilities: richer request/response typing and stateful session policies.

- [src/uds_security_platform/protocol/uds/__init__.py](../src/uds_security_platform/protocol/uds/__init__.py)
  - Purpose: UDS protocol package marker and exports.
  - Future responsibilities: UDS service catalog export and response normalization helpers.

- [src/uds_security_platform/protocol/uds/interfaces.py](../src/uds_security_platform/protocol/uds/interfaces.py)
  - Purpose: UDS client and response contract definitions.
  - Future responsibilities: service helper interfaces (session, security, DID, routine), NRC/pending-response policies.

## Plugins

- [src/uds_security_platform/plugins/__init__.py](../src/uds_security_platform/plugins/__init__.py)
  - Purpose: Plugin package exports.
  - Future responsibilities: plugin API versioning surface.

- [src/uds_security_platform/plugins/base.py](../src/uds_security_platform/plugins/base.py)
  - Purpose: Common plugin metadata/context and lifecycle contract.
  - Future responsibilities: dependency declarations, capability metadata, resource-scoped contexts.

- [src/uds_security_platform/plugins/interfaces.py](../src/uds_security_platform/plugins/interfaces.py)
  - Purpose: Specialized plugin roles (discovery/attack/reporter).
  - Future responsibilities: detector and policy plugin interfaces, stronger typed payload contracts.

- [src/uds_security_platform/plugins/registry.py](../src/uds_security_platform/plugins/registry.py)
  - Purpose: In-memory plugin registration skeleton.
  - Future responsibilities: dependency DAG resolution, conflict detection, deterministic execution order.

## Reporting

- [src/uds_security_platform/reporting/__init__.py](../src/uds_security_platform/reporting/__init__.py)
  - Purpose: Reporting package exports.
  - Future responsibilities: renderer discovery and multi-format registry.

- [src/uds_security_platform/reporting/base.py](../src/uds_security_platform/reporting/base.py)
  - Purpose: Report artifact model and reporter interface.
  - Future responsibilities: streaming emitters, artifact metadata and attachments.

- [src/uds_security_platform/reporting/schema.py](../src/uds_security_platform/reporting/schema.py)
  - Purpose: Typed dict report shape seed.
  - Future responsibilities: full schema versioning and compatibility guarantees.

## GUI

- [src/uds_security_platform/gui/__init__.py](../src/uds_security_platform/gui/__init__.py)
  - Purpose: GUI package exports.
  - Future responsibilities: view-controller package composition.

- [src/uds_security_platform/gui/base.py](../src/uds_security_platform/gui/base.py)
  - Purpose: GUI controller and view-model interfaces.
  - Future responsibilities: state synchronization contracts, command/action interfaces.

## Utils

- [src/uds_security_platform/utils/__init__.py](../src/uds_security_platform/utils/__init__.py)
  - Purpose: Utilities package marker.
  - Future responsibilities: controlled utility exports.

- [src/uds_security_platform/utils/logging.py](../src/uds_security_platform/utils/logging.py)
  - Purpose: logging config application and logger retrieval wrappers.
  - Future responsibilities: context-aware logging helpers, request correlation IDs.

## Tests

- [tests/__init__.py](../tests/__init__.py)
  - Purpose: Test package marker.
  - Future responsibilities: none beyond package structure.

- [tests/conftest.py](../tests/conftest.py)
  - Purpose: Shared pytest fixtures.
  - Future responsibilities: common mocks, transport/protocol fixtures, test resource setup.

- [tests/unit/__init__.py](../tests/unit/__init__.py)
  - Purpose: Unit test package marker.
  - Future responsibilities: grouping for unit-test scope.

- [tests/unit/test_imports.py](../tests/unit/test_imports.py)
  - Purpose: Basic import sanity checks for scaffold contracts.
  - Future responsibilities: smoke tests for public APIs and module boundary integrity.
