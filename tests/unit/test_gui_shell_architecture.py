"""Unit tests for GUI shell architecture and navigation state."""

from __future__ import annotations

from unittest.mock import Mock

import pytest

from uds_security_platform.config.models import AppConfig
from uds_security_platform.gui import tabs
from uds_security_platform.gui.controller import AppShellController
from uds_security_platform.gui.tabs import (
    TabDefinition,
    TabRegistry,
    create_default_tab_registry,
)
from uds_security_platform.plugins.registry import PluginRegistry


def test_default_tab_registry_contains_required_sections() -> None:
    """Default registry should include all required platform sections."""
    registry = create_default_tab_registry()
    tab_ids = [item.tab_id for item in registry.list_ordered()]

    assert "plugin_management" in tab_ids
    assert "transport_configuration" in tab_ids
    assert "simulation_profile" in tab_ids
    assert "live_can_monitor" in tab_ids
    assert "uds_request_console" in tab_ids
    assert "attack_launcher" in tab_ids
    assert "results_viewer" in tab_ids
    assert "reporting_dashboard" in tab_ids


def test_results_viewer_factory_uses_configured_view(monkeypatch: pytest.MonkeyPatch) -> None:
    config = AppConfig()
    view = Mock()
    monkeypatch.setattr(tabs, "ResultsTab", view)
    definition = next(
        tab for tab in create_default_tab_registry(config).list_ordered()
        if tab.tab_id == "results_viewer"
    )
    parent = Mock()
    assert definition.factory(parent) is view.return_value
    view.assert_called_once_with(parent, config)


def test_plugin_management_factory_uses_configured_view(monkeypatch: pytest.MonkeyPatch) -> None:
    config = AppConfig()
    view = Mock()
    monkeypatch.setattr(tabs, "PluginManagementTab", view)
    definition = next(
        tab for tab in create_default_tab_registry(config).list_ordered()
        if tab.tab_id == "plugin_management"
    )
    parent = Mock()
    assert definition.factory(parent) is view.return_value
    view.assert_called_once_with(parent, config)


def test_plugin_tabs_share_startup_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    config = AppConfig()
    shared = PluginRegistry()
    management, launcher = Mock(), Mock()
    monkeypatch.setattr(tabs, "PluginManagementTab", management)
    monkeypatch.setattr(tabs, "PluginLauncherTab", launcher)
    definitions = {tab.tab_id: tab for tab in create_default_tab_registry(config, shared).list_ordered()}
    parent = Mock()
    definitions["plugin_management"].factory(parent)
    definitions["attack_launcher"].factory(parent)
    management.assert_called_once_with(parent, config, shared)
    launcher.assert_called_once_with(parent, config, shared)


def test_transport_configuration_factory_uses_configured_view(monkeypatch: pytest.MonkeyPatch) -> None:
    config = AppConfig()
    view = Mock()
    monkeypatch.setattr(tabs, "TransportConfigurationTab", view)
    definition = next(
        tab for tab in create_default_tab_registry(config).list_ordered()
        if tab.tab_id == "transport_configuration"
    )
    parent = Mock()
    assert definition.factory(parent) is view.return_value
    view.assert_called_once_with(parent, config)


def test_reporting_dashboard_factory_uses_configured_view(monkeypatch: pytest.MonkeyPatch) -> None:
    config = AppConfig()
    view = Mock()
    monkeypatch.setattr(tabs, "ReportingDashboardTab", view)
    definition = next(
        tab for tab in create_default_tab_registry(config).list_ordered()
        if tab.tab_id == "reporting_dashboard"
    )
    parent = Mock()
    assert definition.factory(parent) is view.return_value
    view.assert_called_once_with(parent, config)


def test_tab_registry_orders_items_by_order_then_title() -> None:
    """Registry ordering should be deterministic for extensibility."""
    registry = TabRegistry()
    registry.register(TabDefinition("b", "B", 20, lambda parent: parent))
    registry.register(TabDefinition("a2", "A2", 10, lambda parent: parent))
    registry.register(TabDefinition("a1", "A1", 10, lambda parent: parent))

    ordered_ids = [item.tab_id for item in registry.list_ordered()]
    assert ordered_ids == ["a1", "a2", "b"]


def test_controller_updates_selected_tab_and_status() -> None:
    """Controller should project selected tab and status text changes."""
    registry = create_default_tab_registry()
    controller = AppShellController(tab_registry=registry)

    first_vm = controller.build_shell_view_model()
    assert first_vm.selected_tab_id == "plugin_management"

    controller.set_selected_tab("attack_launcher")
    second_vm = controller.build_shell_view_model()

    assert second_vm.selected_tab_id == "attack_launcher"
    assert second_vm.status == "Viewing: Attack Launcher"


def test_controller_ignores_unknown_tab_selection() -> None:
    """Unknown tab selections should not mutate selected state."""
    registry = create_default_tab_registry()
    controller = AppShellController(tab_registry=registry)

    before = controller.build_shell_view_model()
    controller.set_selected_tab("not_real")
    after = controller.build_shell_view_model()

    assert after.selected_tab_id == before.selected_tab_id
