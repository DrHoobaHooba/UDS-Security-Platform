# UDS-Security-Platform (Phase 1 Scaffold)

This repository contains the Phase 1 project scaffold for a modular UDS security testing platform over ISO-TP.

## Scope of this phase

- Python project with src-based layout
- Layered package structure
- Base interfaces and abstract classes
- Configuration management skeleton
- Logging configuration skeleton
- Reporting, plugin, transport, protocol, and GUI module boundaries
- Test scaffolding and documentation stubs

No business logic is implemented in this phase.

## Quick start

1. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

2. Install editable package:

   ```bash
   pip install -e .
   ```

3. Run placeholder tests:

   ```bash
   pytest
   ```

## Entry point

- CLI command: `uds-sec`
- Module entry: `uds_security_platform.cli.main:main`
