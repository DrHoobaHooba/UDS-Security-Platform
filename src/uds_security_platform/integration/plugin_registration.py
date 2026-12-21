"""Built-in plugin registration helpers for integration startup."""

from __future__ import annotations

from collections.abc import Callable
from importlib.metadata import entry_points

from uds_security_platform.core.exceptions import PluginError
from uds_security_platform.plugins import (
    DIDEnumerationAttackPlugin,
    ECUFingerprintingAttackPlugin,
    RoutineControlAttackPlugin,
    SecurityAccessAttackPlugin,
    ServiceDiscoveryAttackPlugin,
    UDSFuzzingAttackPlugin,
)
from uds_security_platform.plugins.base import BasePlugin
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


def register_external_plugins(
    registry: PluginRegistry, *, enabled: bool, names: list[str],
) -> list[str]:
    """Load explicitly allowed installed entry points as trusted Python code."""
    if not isinstance(enabled, bool):
        raise PluginError("plugins.allow_external must be boolean")
    if (
        not isinstance(names, list)
        or len(names) > 64
        or any(not isinstance(name, str) or not name or name != name.strip() for name in names)
        or len(set(names)) != len(names)
    ):
        raise PluginError("external entry point names must be unique nonempty strings")
    if not enabled:
        return []
    if not names:
        raise PluginError("external plugin loading requires an explicit entry point allowlist")
    available = entry_points(group="uds_security_platform.plugins")
    selected = []
    for name in names:
        matches = [item for item in available if item.name == name]
        if len(matches) != 1:
            raise PluginError(f"external entry point {name!r} must resolve to exactly one package")
        selected.append(matches[0])
    loaded: list[str] = []
    for item in selected:
        factory = item.load()
        if not callable(factory):
            raise PluginError(f"external entry point {item.name!r} must be a plugin factory")
        plugin = factory()
        if not isinstance(plugin, BasePlugin):
            raise PluginError(f"external entry point {item.name!r} did not create a plugin")
        plugin_id = plugin.metadata.plugin_id
        if plugin_id in BUILTIN_PLUGIN_FACTORIES or registry.get(plugin_id) is not None:
            raise PluginError(f"external plugin ID already registered: {plugin_id}")
        registry.register(plugin)
        loaded.append(plugin_id)
    return loaded
