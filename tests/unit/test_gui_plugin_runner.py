"""Offline tests for the GUI's simulation-only plugin execution service."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import PluginError
from uds_security_platform.gui.plugin_management_tab import (
    build_plugin_activation_profile,
)
from uds_security_platform.gui.plugin_runner import SimulationPluginRunner
from uds_security_platform.plugins.registry import PluginRegistry
from uds_security_platform.plugins.service_discovery import ServiceDiscoveryAttackPlugin


def test_gui_plugin_inventory_reflects_config_and_dependency_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = AppConfig()
    config.plugins.enabled = ["did_enumeration.attack"]
    runner = SimulationPluginRunner(config)
    plugin = runner.registry.get("did_enumeration.attack")
    assert plugin is not None
    monkeypatch.setattr(
        PluginRegistry, "validate_all_dependencies",
        lambda self: {"did_enumeration.attack": ["missing dependency example"]},
    )

    inventory = runner.list_inventory()

    assert len(inventory) == 1
    item = inventory[0]
    assert item.plugin_id == "did_enumeration.attack"
    assert item.version == plugin.metadata.version
    assert item.capabilities == tuple(plugin.metadata.capabilities)
    assert item.simulation_launchable
    assert item.dependency_errors == ("missing dependency example",)


@pytest.mark.asyncio
async def test_gui_uses_shared_registry_for_allowlisted_external_plugin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = AppConfig()
    config.reporting.output_dir = str(tmp_path)
    plugin = ServiceDiscoveryAttackPlugin()
    plugin.metadata = replace(plugin.metadata, plugin_id="custom.discovery")
    plugin.config.service_ids = [0x22]
    registry = PluginRegistry()
    registry.register(plugin)
    discover = Mock(side_effect=AssertionError("shared registry must not reload plugins"))
    monkeypatch.setattr("uds_security_platform.integration.plugin_registration.entry_points", discover)
    runner = SimulationPluginRunner(config, registry)
    assert runner.is_external("custom.discovery")
    assert "custom.discovery" in runner.list_plugin_ids()
    result = await runner.execute("custom.discovery", max_cases=2)
    assert result.success
    discover.assert_not_called()


def test_activation_profile_is_offline_and_accepts_only_known_nonempty_plugins() -> None:
    config = AppConfig()
    config.plugins.enabled = ["did_enumeration.attack"]
    available = {"did_enumeration.attack", "service_discovery.attack"}

    profile = build_plugin_activation_profile(
        config, available, {"service_discovery.attack"},
    )
    assert profile.plugins.enabled == ["service_discovery.attack"]
    assert config.plugins.enabled == ["did_enumeration.attack"]

    all_enabled = build_plugin_activation_profile(config, available, available)
    assert all_enabled.plugins.enabled == []

    with pytest.raises(ValueError, match="at least one"):
        build_plugin_activation_profile(config, available, set())
    with pytest.raises(ValueError, match="unknown built-in"):
        build_plugin_activation_profile(config, available, {"external.plugin"})


@pytest.mark.asyncio
async def test_gui_plugin_runner_executes_builtin_did_plugin_in_simulation(
    tmp_path: Path,
) -> None:
    config = AppConfig()
    config.reporting.output_dir = str(tmp_path)
    runner = SimulationPluginRunner(config)
    assert "did_enumeration.attack" in runner.list_plugin_ids()

    result = await runner.execute("did_enumeration.attack", max_cases=32)

    assert result.success
    assert result.output is not None
    assert result.output.success
    report = result.output.data["report"]
    assert report["mode"] == "simulation"
    artifacts = result.output.data["artifacts"]
    assert Path(artifacts["campaign"]).exists()
    assert Path(artifacts["campaign_events"]).exists()
    assert Path(artifacts["decoded"]).exists()


@pytest.mark.asyncio
async def test_gui_plugin_runner_rejects_unregistered_plugin_before_output(
    tmp_path: Path,
) -> None:
    config = AppConfig()
    config.reporting.output_dir = str(tmp_path)
    runner = SimulationPluginRunner(config)

    with pytest.raises(PluginError, match="Unknown or unsupported"):
        await runner.execute("missing.attack")

    assert list(tmp_path.iterdir()) == []
