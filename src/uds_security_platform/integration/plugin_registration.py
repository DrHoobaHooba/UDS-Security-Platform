"""Built-in plugin registration helpers for integration startup."""

from __future__ import annotations

from collections.abc import Callable

from uds_security_platform.core.exceptions import PluginError
from uds_security_platform.plugins import (
    DIDEnumerationAttackPlugin,
    ECUFingerprintingAttackPlugin,
    RoutineControlAttackPlugin,
    SecurityAccessAttackPlugin,
    ServiceDiscoveryAttackPlugin,
    UDSFuzzingAttackPlugin,
)
from uds_security_platform.plugins.registry import PluginRegistry

PluginFactory = Callable[[], object]


BUILTIN_PLUGIN_FACTORIES: dict[str, PluginFactory] = {
    "service_discovery.attack": ServiceDiscoveryAttackPlugin,
    "did_enumeration.attack": DIDEnumerationAttackPlugin,
    "security_access.attack": SecurityAccessAttackPlugin,
    "uds_fuzzing.attack": UDSFuzzingAttackPlugin,
    "routine_control.attack": RoutineControlAttackPlugin,
    "ecu_fingerprinting.attack": ECUFingerprintingAttackPlugin,
}


def register_builtin_plugins(
    registry: PluginRegistry,
    enabled_plugin_ids: list[str] | None = None,
) -> list[str]:
    """Register built-in plugins, optionally filtered by enabled ids."""

    target_ids = enabled_plugin_ids or sorted(BUILTIN_PLUGIN_FACTORIES.keys())
    missing = [plugin_id for plugin_id in target_ids if plugin_id not in BUILTIN_PLUGIN_FACTORIES]
    if missing:
        raise PluginError(f"Unknown plugin ids in configuration: {', '.join(sorted(missing))}")

    for plugin_id in target_ids:
        plugin = BUILTIN_PLUGIN_FACTORIES[plugin_id]()
        registry.register(plugin)

    dependency_errors = registry.validate_all_dependencies()
    if dependency_errors:
        items = [f"{plugin_id}: {', '.join(errors)}" for plugin_id, errors in sorted(dependency_errors.items())]
        raise PluginError(f"Plugin dependency validation failed: {'; '.join(items)}")

    return registry.list_ids()
