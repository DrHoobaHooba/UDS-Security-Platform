"""Offline tests for synthetic-profile editing."""

from pathlib import Path

import pytest

from uds_security_platform.config.loader import ConfigLoader
from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import ConfigurationError
from uds_security_platform.gui.simulation_profile_tab import build_simulation_profile


def test_synthetic_profile_is_independent_and_saves_without_overwriting(tmp_path: Path) -> None:
    config = AppConfig()
    dids = {"F190": "AABB"}
    dtcs: list[dict[str, str | int]] = [{"code": "010203", "status": 1, "severity": 32}]
    updated = build_simulation_profile(config, dids, dtcs)
    dids["F190"] = "FF"
    dtcs[0]["status"] = 2
    assert updated.simulation.did_values == {"F190": "AABB"}
    assert updated.simulation.dtcs[0]["status"] == 1
    assert config.simulation.did_values is None
    assert config.simulation.dtcs == []
    path = tmp_path / "synthetic.yaml"
    ConfigLoader().dump_app_config(updated, path, overwrite=False)
    loaded = ConfigLoader().load_app_config(path)
    assert loaded.simulation == updated.simulation
    with pytest.raises(FileExistsError):
        ConfigLoader().dump_app_config(config, path, overwrite=False)


def test_synthetic_profile_rejects_invalid_values_and_odx_conflict() -> None:
    config = AppConfig()
    with pytest.raises(ConfigurationError):
        build_simulation_profile(config, {"F190": "0"}, [])
    config.description.file = "example.odx"
    with pytest.raises(ConfigurationError, match="ODX"):
        build_simulation_profile(config, {"F190": "00"}, [])
    assert build_simulation_profile(config, None, []).simulation.did_values is None


def test_scenario_editor_validates_and_copies_rules() -> None:
    config = AppConfig()
    rules = [{"request": "22F190", "action": "negative", "nrc": 34}]
    updated = build_simulation_profile(config, None, [], rules)
    rules[0]["nrc"] = 49
    assert updated.simulation.scenarios[0]["nrc"] == 34
    assert config.simulation.scenarios == []
    with pytest.raises(ConfigurationError):
        build_simulation_profile(config, None, [], [{"request": "22F190", "action": "invalid"}])
