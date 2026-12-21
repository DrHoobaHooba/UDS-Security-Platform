"""Startup workflow orchestration with checks and dependency composition."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from uds_security_platform.config.loader import ConfigLoader
from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import ConfigurationError, PlatformError
from uds_security_platform.plugins.registry import PluginRegistry

from .container import ServiceContainer
from .plugin_registration import register_builtin_plugins, register_external_plugins


@dataclass(slots=True)
class StartupCheckResult:
    """Single startup check result record."""

    name: str
    ok: bool
    detail: str


@dataclass(slots=True)
class StartupState:
    """Holds startup outputs needed by runtime orchestration."""

    config_path: Path
    config: AppConfig
    container: ServiceContainer
    checks: list[StartupCheckResult]


class StartupManager:
    """Coordinates config loading, DI setup, plugin registration, and checks."""

    def __init__(self, config_loader: ConfigLoader | None = None) -> None:
        self._loader = config_loader or ConfigLoader()

    def generate_default_config(self, config_path: Path, overwrite: bool = False) -> None:
        """Create a default configuration file on disk."""

        self._loader.ensure_default_config(Path(config_path), overwrite=overwrite)

    def bootstrap(self, config_path: Path) -> StartupState:
        """Execute full startup workflow and return resolved runtime state."""

        path = Path(config_path)
        self._loader.ensure_default_config(path)

        config = self._loader.load_app_config(path)
        container = self._build_container(config)
        checks = self.run_startup_checks(config=config, container=container)

        failing = [item for item in checks if not item.ok]
        if failing:
            details = "; ".join(f"{item.name}: {item.detail}" for item in failing)
            raise ConfigurationError(f"Startup checks failed: {details}")

        return StartupState(config_path=path, config=config, container=container, checks=checks)

    def run_startup_checks(self, config: AppConfig, container: ServiceContainer) -> list[StartupCheckResult]:
        """Run startup checks and return all results."""

        checks: list[StartupCheckResult] = []

        checks.append(self._check_positive_int("transport.bitrate", config.transport.bitrate))
        checks.append(self._check_positive_int("protocol.request_timeout_ms", config.protocol.request_timeout_ms))
        checks.append(self._check_positive_int("protocol.p2_timeout_ms", config.protocol.p2_timeout_ms))
        checks.append(self._check_positive_int("protocol.p2_star_timeout_ms", config.protocol.p2_star_timeout_ms))

        checks.append(
            StartupCheckResult(
                name="transport.channel",
                ok=bool(config.transport.channel.strip()),
                detail="ok" if config.transport.channel.strip() else "must not be empty",
            )
        )

        checks.append(
            StartupCheckResult(
                name="container.plugin_registry",
                ok=container.has("plugin_registry"),
                detail="ok" if container.has("plugin_registry") else "plugin registry not registered",
            )
        )

        try:
            plugin_registry = container.resolve("plugin_registry")
            plugin_count = len(plugin_registry.list_ids())
            checks.append(
                StartupCheckResult(
                    name="plugins.registration",
                    ok=plugin_count > 0,
                    detail=f"{plugin_count} plugins registered" if plugin_count > 0 else "no plugins registered",
                )
            )
        except PlatformError as exc:
            checks.append(StartupCheckResult(name="plugins.registration", ok=False, detail=str(exc)))

        reporting_dir = Path(config.reporting.output_dir)
        try:
            reporting_dir.mkdir(parents=True, exist_ok=True)
            checks.append(
                StartupCheckResult(
                    name="reporting.output_dir",
                    ok=True,
                    detail=str(reporting_dir),
                )
            )
        except Exception as exc:
            checks.append(
                StartupCheckResult(
                    name="reporting.output_dir",
                    ok=False,
                    detail=f"cannot create output directory: {exc}",
                )
            )

        return checks

    def _build_container(self, config: AppConfig) -> ServiceContainer:
        container = ServiceContainer()
        container.register_instance("config", config)
        container.register_instance("config_dict", asdict(config))

        plugin_registry = PluginRegistry()
        register_builtin_plugins(plugin_registry, enabled_plugin_ids=list(config.plugins.enabled))
        register_external_plugins(
            plugin_registry,
            enabled=config.plugins.allow_external,
            names=config.plugins.external_entry_points,
        )

        container.register_instance("plugin_registry", plugin_registry)
        container.register_instance("startup_manager", self)
        return container

    @staticmethod
    def _check_positive_int(name: str, value: int) -> StartupCheckResult:
        return StartupCheckResult(
            name=name,
            ok=value > 0,
            detail="ok" if value > 0 else "must be > 0",
        )

    @staticmethod
    def verify_startup_workflow(state: StartupState) -> dict[str, Any]:
        """Build a verification summary for startup diagnostics and reporting."""

        return {
            "config_path": str(state.config_path),
            "services_registered": state.container.list_services(),
            "checks": [
                {"name": item.name, "ok": item.ok, "detail": item.detail}
                for item in state.checks
            ],
            "all_checks_passed": all(item.ok for item in state.checks),
        }
