# Plugin Architecture

The platform provides a registry-driven plugin system with lifecycle isolation and compatibility validation.

## Core plugin modules

- src/uds_security_platform/plugins/base.py
	- BasePlugin
	- PluginMetadata
	- PluginContext
- src/uds_security_platform/plugins/interfaces.py
	- DiscoveryPlugin
	- AttackPlugin
	- ReporterPlugin
	- DecodingPlugin
	- SecurityAccessAlgorithmPlugin
- src/uds_security_platform/plugins/registry.py
	- dynamic loading from module or file
	- type-safe retrieval and typed execution wrappers
	- metadata and dependency checks
	- isolated execution and normalized PluginExecutionResult

## Built-in registered attack plugins

Configured in src/uds_security_platform/integration/plugin_registration.py:

- service_discovery.attack
- did_enumeration.attack
- security_access.attack
- uds_fuzzing.attack
- routine_control.attack
- ecu_fingerprinting.attack

## Registration flow

1. Startup creates PluginRegistry.
2. register_builtin_plugins reads plugins.enabled from config.
3. Unknown plugin ids are rejected.
4. Metadata compatibility and dependency rules are validated.

## Execution flow

1. Plugin validate(context)
2. Plugin setup(context)
3. Plugin operation execution
4. Plugin teardown(context)

Execution failures are captured in PluginExecutionResult and do not crash the process.

## Programmatic example

```python
from uds_security_platform.integration.startup import StartupManager
from uds_security_platform.plugins.base import PluginContext

manager = StartupManager()
state = manager.bootstrap("config/defaults.yaml")

registry = state.container.resolve("plugin_registry")

def request_sender(payload: bytes) -> bytes:
		return b"\x7F" + payload[:1] + b"\x11"

ctx = PluginContext(values={"request_sender": request_sender, "output_dir": "reports"})
result = registry.execute_attack("did_enumeration.attack", ctx)
print(result.success)
```
