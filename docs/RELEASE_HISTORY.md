# Release History

This file is the canonical release/change timeline for UDS Security Platform.

## Unreleased

### Planned

- Introduce plugin load trust policy and stricter dynamic plugin loading controls.
- Extend startup checks through pluggable check providers.
- Add runtime health monitoring and richer lifecycle telemetry.
- Expand GUI feature tabs from shell placeholders to fully integrated workflows.

## 0.1.0 - 2026-07-23

### Summary

Initial integrated platform release with startup orchestration, plugin framework expansion, attack modules, reporting engine, and GUI shell foundations.

### Added

- Integration layer:
  - `ServiceContainer` for dependency injection.
  - `StartupManager` for startup orchestration and readiness checks.
  - Built-in plugin registration flow.
- Plugin framework enhancements:
  - Dynamic loading from modules/files.
  - Metadata compatibility and dependency validation.
  - Isolated execution wrappers for attack, discovery, reporter, decoder, and security algorithm plugins.
- Implemented attack plugins:
  - `service_discovery.attack`
  - `did_enumeration.attack`
  - `security_access.attack`
  - `uds_fuzzing.attack`
  - `routine_control.attack`
  - `ecu_fingerprinting.attack`
- Reporting subsystem:
  - Generic report engine for JSON/HTML/Markdown.
  - CSV exports for findings, timeline, request_response_logs, and statistics.
  - PDF exporter extension interface.
- GUI foundation:
  - Dark-themed desktop shell.
  - MVVM-style controller/viewmodels.
  - Extensible tab registry and navigation shell.
- Documentation set:
  - Architecture, configuration, plugins, dependencies, integration report, review report, technical debt report, roadmap, use cases, and docs index.

### Changed

- CLI command flow now includes:
  - `init-config`
  - `startup-check`
  - `gui` (with startup bootstrap verification before launch)
- Configuration loader now performs deep-merge against defaults and strict boolean parsing for key flags.

### Fixed

- Async test execution environment drift by adding `pytest-asyncio` and enabling pytest asyncio auto mode.
- Configuration boolean parsing correctness for string values.
- Thread-safety safeguards in container and plugin registry shared state access.

### Validation baseline

- Full test suite baseline at this release point: `258 passed`.

---

## Notes for maintainers

- Use this document instead of phase summary files for ongoing release tracking.
- Keep sections in reverse chronological order.
- Record only externally meaningful changes (features, behavior, compatibility, security, quality).
