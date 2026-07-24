# UDS Security Platform

A modular UDS (ISO-14229) security testing platform for CAN and ISO-TP workflows.

The project now includes integrated startup orchestration, dependency injection, built-in attack plugin registration, multi-format reporting, and a desktop GUI shell.

## Implemented capabilities

- Integrated startup workflow with configuration generation, validation, and dependency composition.
- Dependency injection container for core runtime services.
- Built-in plugin registration with compatibility and dependency checks.
- Attack plugins:
  - Service discovery
  - DID enumeration
  - SecurityAccess framework
  - UDS fuzzing framework
  - RoutineControl testing
  - ECU fingerprinting
- Centralized reporting engine supporting JSON, HTML, Markdown, and CSV outputs.
- GUI shell with dark theme and extensible module tabs.

## Project layout

- src/uds_security_platform/core: shared models, exceptions, lifecycle contracts.
- src/uds_security_platform/config: typed config models and YAML loader.
- src/uds_security_platform/integration: startup manager, DI container, plugin registration.
- src/uds_security_platform/plugins: plugin contracts, registry, and built-in plugin implementations.
- src/uds_security_platform/attacks: attack engine implementations.
- src/uds_security_platform/reporting: report schema, reporting engine, reporters.
- src/uds_security_platform/gui: desktop shell, controller/viewmodels, theme, tabs.
- src/uds_security_platform/cli: command-line entrypoint.

## Installation

1. Install runtime dependencies:

```bash
pip install -r requirements.txt
```

2. Install project in editable mode:

```bash
pip install -e .
```

3. Install development dependencies (recommended for running all tests):

```bash
pip install -e .[dev]
```

## CLI commands

The CLI entrypoint is uds-sec.

- Initialize default config:

```bash
uds-sec init-config --config config/defaults.yaml
```

- Run startup checks (configuration + plugin + reporting readiness):

```bash
uds-sec startup-check --config config/defaults.yaml
```

- Launch GUI shell (runs startup checks first):

```bash
uds-sec gui --config config/defaults.yaml
```

## Example use case: run startup and execute a plugin programmatically

```python
from pathlib import Path

from uds_security_platform.integration.startup import StartupManager
from uds_security_platform.plugins.base import PluginContext

manager = StartupManager()
state = manager.bootstrap(Path("config/defaults.yaml"))

registry = state.container.resolve("plugin_registry")

def request_sender(payload: bytes) -> bytes:
    # Replace with real transport/protocol stack integration
    return b"\x7F" + payload[:1] + b"\x11"

context = PluginContext(values={"request_sender": request_sender, "output_dir": "reports"})
result = registry.execute_attack("service_discovery.attack", context)

print(result.success, result.error)
```

## Reporting outputs

Reporting components can generate:

- JSON report artifacts
- HTML report artifacts
- Markdown report artifacts
- CSV exports for findings, timeline, request/response logs, and statistics

## Test status

The current full-suite baseline is tracked through project test runs and review reports in docs.

Run tests:

```bash
pytest
```

## Documentation

- docs/INDEX.md: central documentation index and navigation.
- docs/RELEASE_HISTORY.md: canonical release timeline and notable changes.
- docs/ARCHITECTURE.md: module boundaries and startup architecture diagram.
- docs/CONFIGURATION.md: configuration model and command usage.
- docs/PLUGINS.md: plugin interfaces, built-in plugins, registration flow.
- docs/USE_CASES.md: practical setup and usage examples.
- docs/INTEGRATION_REPORT.md: integration milestone summary.
- docs/CODE_REVIEW_REPORT.md: quality, security, maintainability, and performance assessment.
- docs/TECHNICAL_DEBT_REPORT.md: prioritized debt backlog.
- docs/FUTURE_ROADMAP.md: phased roadmap.
