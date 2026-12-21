# File Purposes

This document summarizes the most important files for development and operations.

## Entry points

- README.md
  - Project overview, setup, commands, and examples.
- pyproject.toml
  - Packaging metadata, optional dev dependencies, pytest configuration, CLI script entrypoint.
- src/uds_security_platform/cli/main.py
  - Main CLI parser and command dispatch for init-config, startup-check, and gui.

## Startup and integration

- src/uds_security_platform/integration/startup.py
  - Startup orchestration: config generation, typed load, DI build, plugin registration, startup checks.
- src/uds_security_platform/integration/container.py
  - Dependency injection container implementation.
- src/uds_security_platform/integration/plugin_registration.py
  - Built-in plugin map and registration flow.

## Configuration

- config/defaults.yaml
  - Baseline runtime configuration values.
- src/uds_security_platform/config/models.py
  - Typed configuration dataclasses.
- src/uds_security_platform/config/loader.py
  - YAML load/dump, deep merge, type mapping, boolean validation.

## Plugins and attacks

- src/uds_security_platform/plugins/registry.py
  - Dynamic load and isolated execution wrappers.
- src/uds_security_platform/plugins/service_discovery.py
  - UDS service/subfunction discovery plugin.
- src/uds_security_platform/plugins/did_enumeration.py
  - DID enumeration plugin.
- src/uds_security_platform/plugins/security_access.py
  - SecurityAccess plugin wrapper.
- src/uds_security_platform/plugins/uds_fuzzing.py
  - Generic UDS fuzzing plugin wrapper.
- src/uds_security_platform/plugins/routine_control.py
  - RoutineControl testing plugin wrapper.
- src/uds_security_platform/plugins/ecu_fingerprinting.py
  - ECU fingerprinting plugin wrapper.

## Reporting

- src/uds_security_platform/reporting/engine.py
  - Multi-format reporting engine (JSON/HTML/Markdown/CSV with optional PDF).
- src/uds_security_platform/reporting/pdf.py
  - Optional ReportLab PDF renderer for normalized reports.
- src/uds_security_platform/reporting/schema.py
  - Report document schema sections and typed records.
- src/uds_security_platform/reporting/ecu_fingerprint_reporter.py
  - ECU fingerprint reporting integration with the generic report engine.

## GUI

- src/uds_security_platform/gui/app.py
  - GUI bootstrap.
- src/uds_security_platform/gui/shell.py
  - Desktop shell composition and navigation layout.
- src/uds_security_platform/gui/tabs.py
  - Extensible tab definitions and registry.
- src/uds_security_platform/gui/theme.py
  - Dark theme style setup.

## Primary docs

- docs/INDEX.md
  - Central documentation navigation entrypoint.
- docs/RELEASE_HISTORY.md
  - Canonical release and change timeline.
- docs/ARCHITECTURE.md
  - Current architecture description and startup diagram.
- docs/CONFIGURATION.md
  - Config key and loader behavior details.
- docs/PLUGINS.md
  - Plugin model, built-ins, and execution lifecycle.
- docs/INTEGRATION_REPORT.md
  - Integration implementation summary.
- docs/CODE_REVIEW_REPORT.md
  - Code quality/security/performance review findings.
- docs/TECHNICAL_DEBT_REPORT.md
  - Prioritized technical debt inventory.
- docs/FUTURE_ROADMAP.md
  - Implementation roadmap.

## Tests

- tests/unit/test_integration_startup.py
  - Startup, DI, and plugin registration tests.
- tests/unit/test_reporting_engine.py
  - Reporting engine output and extension tests.
- tests/unit/test_gui_shell_architecture.py
  - GUI shell navigation and tab architecture tests.
- tests/unit/test_plugin_framework.py
  - Plugin dynamic loading, validation, and isolation tests.
- tests/unit/test_imports.py
  - Basic import and package-surface smoke tests.
