"""Unit tests for configuration loader parsing and validation behavior."""

from __future__ import annotations

from pathlib import Path

import pytest

from uds_security_platform.config.loader import ConfigLoader
from uds_security_platform.core.exceptions import ConfigurationError


def test_load_app_config_parses_string_booleans(tmp_path: Path) -> None:
    """Boolean fields should parse from common string representations."""
    config_file = tmp_path / "config.yaml"
    config_file.write_text(
        "\n".join(
            [
                "logging:",
                "  json: 'false'",
                "gui:",
                "  enabled: 'true'",
            ]
        ),
        encoding="utf-8",
    )

    loader = ConfigLoader()
    config = loader.load_app_config(config_file)

    assert config.logging.json is False
    assert config.gui.enabled is True


def test_load_app_config_rejects_invalid_boolean_value(tmp_path: Path) -> None:
    """Invalid boolean values should fail with explicit config errors."""
    config_file = tmp_path / "config.yaml"
    config_file.write_text(
        "\n".join(
            [
                "logging:",
                "  json: 'not-a-bool'",
            ]
        ),
        encoding="utf-8",
    )

    loader = ConfigLoader()
    with pytest.raises(ConfigurationError, match="logging.json"):
        loader.load_app_config(config_file)
