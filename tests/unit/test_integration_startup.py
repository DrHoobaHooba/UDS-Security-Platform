"""Unit tests for dependency injection and startup integration workflow."""

from __future__ import annotations

from pathlib import Path

import pytest

from uds_security_platform.config.loader import ConfigLoader
from uds_security_platform.config.models import AppConfig, PluginConfig, ReportingConfig, TransportConfig
from uds_security_platform.core.exceptions import ConfigurationError, PluginError
from uds_security_platform.integration import (
    ServiceContainer,
    StartupManager,
    register_builtin_plugins,
)
from uds_security_platform.integration.container import DependencyResolutionError
from uds_security_platform.plugins.registry import PluginRegistry


class RootService:
    def __init__(self, value: int) -> None:
        self.value = value


class DerivedService:
    def __init__(self, root: RootService) -> None:
        self.root = root


def test_service_container_resolves_singleton_and_transient() -> None:
    """Container should support singleton and transient service lifetimes."""

    container = ServiceContainer()
    container.register_factory("root", lambda _c: RootService(7), singleton=True)
    container.register_factory("derived", lambda c: DerivedService(c.resolve("root")), singleton=False)

    first = container.resolve("derived")
    second = container.resolve("derived")

    assert first is not second
    assert first.root is second.root
    assert first.root.value == 7


def test_service_container_reports_missing_dependency() -> None:
    """Missing registrations should raise dependency resolution errors."""

    container = ServiceContainer()
    with pytest.raises(DependencyResolutionError, match="Service not registered"):
        container.resolve("missing")


def test_builtin_plugin_registration_subset() -> None:
    """Built-in registration should honor enabled plugin filters."""

    registry = PluginRegistry()
    registered = register_builtin_plugins(
        registry,
        enabled_plugin_ids=["service_discovery.attack", "ecu_fingerprinting.attack"],
    )

    assert registered == ["ecu_fingerprinting.attack", "service_discovery.attack"]


def test_builtin_plugin_registration_rejects_unknown_ids() -> None:
    """Unknown plugin ids in config should fail early."""

    registry = PluginRegistry()
    with pytest.raises(PluginError, match="Unknown plugin ids"):
        register_builtin_plugins(registry, enabled_plugin_ids=["unknown.plugin"])


def test_startup_bootstrap_generates_default_and_verifies(tmp_path: Path) -> None:
    """Startup should generate default config, build container, and pass checks."""

    config_path = tmp_path / "defaults.yaml"
    manager = StartupManager()
    state = manager.bootstrap(config_path)

    assert config_path.exists()
    assert state.container.has("plugin_registry")
    summary = StartupManager.verify_startup_workflow(state)
    assert summary["all_checks_passed"] is True
    assert "plugin_registry" in summary["services_registered"]


def test_startup_bootstrap_respects_enabled_plugins_and_checks(tmp_path: Path) -> None:
    """Startup should register only enabled plugins and run checks."""

    loader = ConfigLoader()
    config = AppConfig(
        plugins=PluginConfig(enabled=["service_discovery.attack"]),
        reporting=ReportingConfig(output_dir=str(tmp_path / "reports")),
    )
    config_path = tmp_path / "custom.yaml"
    loader.dump_app_config(config, config_path)

    manager = StartupManager(config_loader=loader)
    state = manager.bootstrap(config_path)

    registry = state.container.resolve("plugin_registry")
    assert registry.list_ids() == ["service_discovery.attack"]
    assert all(item.ok for item in state.checks)


def test_startup_bootstrap_fails_on_invalid_transport_config(tmp_path: Path) -> None:
    """Startup checks should reject invalid transport bitrates."""

    loader = ConfigLoader()
    config = AppConfig(
        transport=TransportConfig(can_interface="pcan", channel="PCAN_USBBUS1", bitrate=0),
        reporting=ReportingConfig(output_dir=str(tmp_path / "reports")),
    )
    config_path = tmp_path / "bad.yaml"
    loader.dump_app_config(config, config_path)

    manager = StartupManager(config_loader=loader)
    with pytest.raises(ConfigurationError, match="transport.bitrate"):
        manager.bootstrap(config_path)
