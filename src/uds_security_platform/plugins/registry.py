"""Plugin framework registry with dynamic loading and isolated execution."""

from __future__ import annotations

import importlib
import importlib.util
from dataclasses import dataclass, field
from pathlib import Path
from threading import RLock
from typing import Any, TypeVar

from uds_security_platform.core.exceptions import PluginError
from uds_security_platform.core.models import PluginResult
from uds_security_platform.plugins.base import BasePlugin, PluginContext
from uds_security_platform.plugins.interfaces import (
    AttackPlugin,
    DecodingPlugin,
    DiscoveryPlugin,
    ReporterPlugin,
    SecurityAccessAlgorithmPlugin,
)

TPlugin = TypeVar("TPlugin", bound=BasePlugin)


@dataclass(slots=True)
class PluginExecutionResult:
    """Normalized result for isolated plugin execution."""

    plugin_id: str
    success: bool
    output: Any = None
    error: str | None = None


@dataclass(slots=True)
class PluginRegistry:
    """Central plugin framework manager.

    Capabilities:
    - Dynamic plugin loading (module or file path)
    - Version compatibility checks
    - Plugin dependency validation
    - Failure isolation during plugin execution
    """

    platform_version: str = "1.0.0"
    platform_api_version: str = "1.0.0"
    _plugins: dict[str, BasePlugin] = field(default_factory=dict)
    _lock: RLock = field(default_factory=RLock)

    def register(self, plugin: BasePlugin, validate: bool = True) -> None:
        """Register plugin instance and optionally validate metadata/dependencies."""
        plugin_id = plugin.metadata.plugin_id
        if not plugin_id:
            raise PluginError("Plugin metadata plugin_id is required")

        with self._lock:
            if validate:
                self._validate_metadata(plugin)
                dependency_errors = self._validate_plugin_dependencies(plugin)
                if dependency_errors:
                    raise PluginError(
                        f"Dependency validation failed for {plugin_id}: {'; '.join(dependency_errors)}"
                    )

            self._plugins[plugin_id] = plugin

    def load_from_module(self, entrypoint: str, init_kwargs: dict[str, Any] | None = None) -> BasePlugin:
        """Dynamically load plugin from module entrypoint.

        Args:
            entrypoint: "package.module:ClassName" or "package.module.ClassName".
            init_kwargs: Optional constructor arguments.
        """
        module_name, class_name = self._parse_entrypoint(entrypoint)
        module = importlib.import_module(module_name)

        if not hasattr(module, class_name):
            raise PluginError(f"Class {class_name} not found in module {module_name}")

        cls = getattr(module, class_name)
        plugin = self._instantiate_plugin(cls, init_kwargs)
        self.register(plugin)
        return plugin

    def load_from_file(
        self,
        file_path: str,
        class_name: str,
        init_kwargs: dict[str, Any] | None = None,
    ) -> BasePlugin:
        """Dynamically load plugin from Python file path."""
        path = Path(file_path)
        if not path.exists():
            raise PluginError(f"Plugin file does not exist: {file_path}")

        module_name = f"dynamic_plugin_{path.stem}"
        spec = importlib.util.spec_from_file_location(module_name, str(path))
        if spec is None or spec.loader is None:
            raise PluginError(f"Failed to load module spec from file: {file_path}")

        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        if not hasattr(module, class_name):
            raise PluginError(f"Class {class_name} not found in file {file_path}")

        cls = getattr(module, class_name)
        plugin = self._instantiate_plugin(cls, init_kwargs)
        self.register(plugin)
        return plugin

    def get(self, plugin_id: str) -> BasePlugin | None:
        """Retrieve a registered plugin by identifier."""
        with self._lock:
            return self._plugins.get(plugin_id)

    def get_typed(self, plugin_id: str, plugin_type: type[TPlugin]) -> TPlugin | None:
        """Retrieve plugin and ensure it matches a requested plugin interface."""
        with self._lock:
            plugin = self._plugins.get(plugin_id)
        if plugin is None:
            return None
        if not isinstance(plugin, plugin_type):
            raise PluginError(
                f"Plugin {plugin_id} is type {type(plugin).__name__}, expected {plugin_type.__name__}"
            )
        return plugin

    def list_ids(self) -> list[str]:
        """List registered plugin identifiers."""
        with self._lock:
            return sorted(self._plugins.keys())

    def list_by_type(self, plugin_type: type[TPlugin]) -> list[TPlugin]:
        """List registered plugins by interface type."""
        with self._lock:
            return [plugin for plugin in self._plugins.values() if isinstance(plugin, plugin_type)]

    def validate_all_dependencies(self) -> dict[str, list[str]]:
        """Validate dependency constraints across all registered plugins."""
        errors: dict[str, list[str]] = {}
        with self._lock:
            for plugin_id, plugin in self._plugins.items():
                plugin_errors = self._validate_plugin_dependencies(plugin)
                if plugin_errors:
                    errors[plugin_id] = plugin_errors
        return errors

    async def execute_attack_async(
        self, plugin_id: str, context: PluginContext,
    ) -> PluginExecutionResult:
        """Execute a loop-native plugin without moving client objects across loops.

        The plugin's async entrypoint owns lifecycle and cancellation cleanup.
        Cancellation propagates; ordinary failures retain the normalized envelope.
        """
        plugin = self.get(plugin_id)
        if plugin is None:
            return PluginExecutionResult(plugin_id=plugin_id, success=False, error="Plugin not found")
        if not isinstance(plugin, AttackPlugin):
            raise PluginError(
                f"Plugin {plugin_id} is type {type(plugin).__name__}, expected AttackPlugin"
            )
        try:
            output = await plugin.execute_async(context)
            return PluginExecutionResult(plugin_id=plugin_id, success=output.success, output=output)
        except Exception as exc:
            return PluginExecutionResult(
                plugin_id=plugin_id, success=False, error=f"{type(exc).__name__}: {exc}",
            )

    def execute_discovery(self, plugin_id: str, context: PluginContext) -> PluginExecutionResult:
        """Execute discovery plugin with failure isolation."""
        plugin = self.get_typed(plugin_id, DiscoveryPlugin)
        if plugin is None:
            return PluginExecutionResult(plugin_id=plugin_id, success=False, error="Plugin not found")

        return self._execute_isolated(plugin_id, plugin, context, lambda p: p.discover(context))

    def execute_reporter(self, plugin_id: str, context: PluginContext) -> PluginExecutionResult:
        """Execute reporter plugin with failure isolation."""
        plugin = self.get_typed(plugin_id, ReporterPlugin)
        if plugin is None:
            return PluginExecutionResult(plugin_id=plugin_id, success=False, error="Plugin not found")

        return self._execute_isolated(plugin_id, plugin, context, lambda p: p.render(context))

    def execute_decoder(self, plugin_id: str, payload: bytes, context: PluginContext) -> PluginExecutionResult:
        """Execute decoding plugin with failure isolation."""
        plugin = self.get_typed(plugin_id, DecodingPlugin)
        if plugin is None:
            return PluginExecutionResult(plugin_id=plugin_id, success=False, error="Plugin not found")

        return self._execute_isolated(plugin_id, plugin, context, lambda p: p.decode(payload, context))

    def execute_security_algorithm(
        self,
        plugin_id: str,
        seed: bytes,
        security_level: int,
        context: PluginContext,
    ) -> PluginExecutionResult:
        """Execute SecurityAccess algorithm plugin with failure isolation."""
        plugin = self.get_typed(plugin_id, SecurityAccessAlgorithmPlugin)
        if plugin is None:
            return PluginExecutionResult(plugin_id=plugin_id, success=False, error="Plugin not found")

        return self._execute_isolated(
            plugin_id,
            plugin,
            context,
            lambda p: p.calculate_key(seed, security_level, context),
        )

    def _execute_isolated(
        self,
        plugin_id: str,
        plugin: BasePlugin,
        context: PluginContext,
        operation: Any,
    ) -> PluginExecutionResult:
        """Run plugin lifecycle with robust failure isolation."""
        setup_done = False
        try:
            plugin.validate(context)
            plugin.setup(context)
            setup_done = True
            output = operation(plugin)

            if isinstance(output, PluginResult):
                return PluginExecutionResult(plugin_id=plugin_id, success=output.success, output=output)
            return PluginExecutionResult(plugin_id=plugin_id, success=True, output=output)
        except Exception as exc:
            return PluginExecutionResult(plugin_id=plugin_id, success=False, error=f"{type(exc).__name__}: {exc}")
        finally:
            if setup_done:
                try:
                    plugin.teardown(context)
                except Exception:
                    # Teardown errors are isolated and intentionally suppressed.
                    pass

    def _validate_metadata(self, plugin: BasePlugin) -> None:
        metadata = plugin.metadata

        if not self._is_version_compatible(metadata.api_version, self.platform_api_version):
            raise PluginError(
                f"Plugin {metadata.plugin_id} api_version={metadata.api_version} "
                f"is incompatible with platform_api_version={self.platform_api_version}"
            )

        if metadata.min_platform_version and self._compare_versions(
            self.platform_version,
            metadata.min_platform_version,
        ) < 0:
            raise PluginError(
                f"Plugin {metadata.plugin_id} requires platform>={metadata.min_platform_version}, "
                f"current={self.platform_version}"
            )

    def _validate_plugin_dependencies(self, plugin: BasePlugin) -> list[str]:
        errors: list[str] = []
        for dependency_id, constraint in plugin.metadata.plugin_dependencies.items():
            dependency = self._plugins.get(dependency_id)
            if dependency is None:
                errors.append(f"missing dependency {dependency_id}")
                continue

            if constraint and not self._matches_constraint(dependency.metadata.version, constraint):
                errors.append(
                    f"dependency {dependency_id} version {dependency.metadata.version} does not satisfy {constraint}"
                )

        return errors

    @staticmethod
    def _parse_entrypoint(entrypoint: str) -> tuple[str, str]:
        if ":" in entrypoint:
            module_name, class_name = entrypoint.split(":", 1)
            return module_name, class_name

        if "." in entrypoint:
            module_name, class_name = entrypoint.rsplit(".", 1)
            return module_name, class_name

        raise PluginError(f"Invalid plugin entrypoint: {entrypoint}")

    @staticmethod
    def _instantiate_plugin(cls: type[Any], init_kwargs: dict[str, Any] | None) -> BasePlugin:
        kwargs = init_kwargs or {}
        instance = cls(**kwargs)
        if not isinstance(instance, BasePlugin):
            raise PluginError(f"Loaded class {cls.__name__} is not a BasePlugin")
        return instance

    @staticmethod
    def _parse_version(value: str) -> tuple[int, int, int]:
        parts = value.split(".")
        if len(parts) < 3:
            parts = parts + ["0"] * (3 - len(parts))
        try:
            major = int(parts[0])
            minor = int(parts[1])
            patch = int(parts[2])
            return major, minor, patch
        except Exception as exc:
            raise PluginError(f"Invalid semantic version '{value}'") from exc

    @classmethod
    def _compare_versions(cls, left: str, right: str) -> int:
        a = cls._parse_version(left)
        b = cls._parse_version(right)
        if a < b:
            return -1
        if a > b:
            return 1
        return 0

    @classmethod
    def _is_version_compatible(cls, plugin_api_version: str, platform_api_version: str) -> bool:
        plugin_major, _, _ = cls._parse_version(plugin_api_version)
        platform_major, _, _ = cls._parse_version(platform_api_version)
        return plugin_major == platform_major

    @classmethod
    def _matches_constraint(cls, version: str, constraint: str) -> bool:
        if not constraint:
            return True

        if constraint.startswith(">="):
            return cls._compare_versions(version, constraint[2:]) >= 0
        if constraint.startswith("<="):
            return cls._compare_versions(version, constraint[2:]) <= 0
        if constraint.startswith(">"):
            return cls._compare_versions(version, constraint[1:]) > 0
        if constraint.startswith("<"):
            return cls._compare_versions(version, constraint[1:]) < 0
        if constraint.startswith("=="):
            return cls._compare_versions(version, constraint[2:]) == 0

        # Fallback exact match
        return cls._compare_versions(version, constraint) == 0
