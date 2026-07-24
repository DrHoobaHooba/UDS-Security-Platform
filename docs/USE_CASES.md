# Example Use Cases

This document provides practical usage examples for operators and developers.

## 1) First-time setup and startup validation

1. Generate default configuration:

```bash
uds-sec init-config --config config/defaults.yaml
```

2. Validate startup readiness:

```bash
uds-sec startup-check --config config/defaults.yaml
```

This verifies config load, plugin registration, protocol/transport checks, and report output path readiness.

## 2) Launch desktop GUI shell

```bash
uds-sec gui --config config/defaults.yaml
```

The shell includes navigation tabs for plugin management, transport configuration, live CAN monitor, UDS request console, attack launcher, results viewer, and reporting dashboard.

## 3) Run a plugin from Python

```python
from pathlib import Path

from uds_security_platform.integration.startup import StartupManager
from uds_security_platform.plugins.base import PluginContext

manager = StartupManager()
state = manager.bootstrap(Path("config/defaults.yaml"))
registry = state.container.resolve("plugin_registry")

# Example test sender; replace with transport/protocol-backed sender.
def request_sender(payload: bytes) -> bytes:
    return b"\x7F" + payload[:1] + b"\x11"

ctx = PluginContext(values={"request_sender": request_sender, "output_dir": "reports"})
result = registry.execute_attack("service_discovery.attack", ctx)

print(result.success)
print(result.error)
```

## 4) Restrict plugins through config

In config/defaults.yaml:

```yaml
plugins:
  enabled:
    - "service_discovery.attack"
    - "ecu_fingerprinting.attack"
```

Only listed built-in plugin IDs are registered by startup.

## 5) Generate reporting artifacts

Reporting engine supports:

- json
- html
- markdown
- csv

CSV exports include findings, timeline, request_response_logs, and statistics sections when present.

## 6) Full test run

```bash
pytest
```

Use this to validate platform behavior after changes.
