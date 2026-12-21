"""Unit tests for dependency injection and startup integration workflow."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from uds_security_platform.config.loader import ConfigLoader
from uds_security_platform.config.models import (
    AppConfig,
    PluginConfig,
    ReportingConfig,
    TransportConfig,
)
from uds_security_platform.core.exceptions import ConfigurationError, PluginError
from uds_security_platform.integration import (
    ServiceContainer,
    StartupManager,
    register_builtin_plugins,
)
from uds_security_platform.integration.container import DependencyResolutionError
from uds_security_platform.integration.plugin_registration import (
    register_external_plugins,
)
from uds_security_platform.plugins.registry import PluginRegistry
from uds_security_platform.plugins.service_discovery import ServiceDiscoveryAttackPlugin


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


def test_external_plugins_are_allowlisted_and_disabled_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    plugin = ServiceDiscoveryAttackPlugin()
    plugin.metadata = replace(plugin.metadata, plugin_id="custom.discovery")
    entry = Mock(name="entry")
    entry.name = "custom"
    entry.load.return_value = lambda: plugin
    other = Mock(name="other")
    other.name = "other"
    discover = Mock(return_value=[entry, other])
    monkeypatch.setattr("uds_security_platform.integration.plugin_registration.entry_points", discover)
    registry = PluginRegistry()
    assert register_external_plugins(registry, enabled=False, names=["custom"]) == []
    discover.assert_not_called()
    assert register_external_plugins(registry, enabled=True, names=["custom"]) == ["custom.discovery"]
    assert registry.get("custom.discovery") is plugin
    other.load.assert_not_called()


def test_external_plugin_entry_point_ambiguity_fails_before_loading(monkeypatch: pytest.MonkeyPatch) -> None:
    first, second = Mock(), Mock()
    first.name = second.name = "custom"
    monkeypatch.setattr(
        "uds_security_platform.integration.plugin_registration.entry_points",
        Mock(return_value=[first, second]),
    )
    with pytest.raises(PluginError, match="exactly one"):
        register_external_plugins(PluginRegistry(), enabled=True, names=["custom"])
    first.load.assert_not_called()
    second.load.assert_not_called()


def test_startup_registers_configured_external_plugin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    plugin = ServiceDiscoveryAttackPlugin()
    plugin.metadata = replace(plugin.metadata, plugin_id="custom.discovery")
    entry = Mock()
    entry.name = "custom"
    entry.load.return_value = lambda: plugin
    monkeypatch.setattr(
        "uds_security_platform.integration.plugin_registration.entry_points",
        Mock(return_value=[entry]),
    )
    config = AppConfig(
        plugins=PluginConfig(allow_external=True, external_entry_points=["custom"]),
        reporting=ReportingConfig(output_dir=str(tmp_path / "reports")),
    )
    path = tmp_path / "config.yaml"
    ConfigLoader().dump_app_config(config, path)
    state = StartupManager().bootstrap(path)
    assert state.container.resolve("plugin_registry").get("custom.discovery") is plugin


def test_external_plugin_cannot_replace_builtin(monkeypatch: pytest.MonkeyPatch) -> None:
    entry = Mock()
    entry.name = "duplicate"
    entry.load.return_value = ServiceDiscoveryAttackPlugin
    monkeypatch.setattr(
        "uds_security_platform.integration.plugin_registration.entry_points",
        Mock(return_value=[entry]),
    )
    registry = PluginRegistry()
    register_builtin_plugins(registry)
    with pytest.raises(PluginError, match="already registered"):
        register_external_plugins(registry, enabled=True, names=["duplicate"])


def test_external_plugin_cannot_use_disabled_builtin_id(monkeypatch: pytest.MonkeyPatch) -> None:
    entry = Mock()
    entry.name = "duplicate"
    entry.load.return_value = ServiceDiscoveryAttackPlugin
    monkeypatch.setattr(
        "uds_security_platform.integration.plugin_registration.entry_points",
        Mock(return_value=[entry]),
    )
    registry = PluginRegistry()
    register_builtin_plugins(registry, enabled_plugin_ids=["did_enumeration.attack"])
    with pytest.raises(PluginError, match="already registered"):
        register_external_plugins(registry, enabled=True, names=["duplicate"])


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
