"""Configuration loader contracts and placeholder implementation."""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from typing import Any

import yaml

from uds_security_platform.core.exceptions import ConfigurationError

from .models import AppConfig


class ConfigLoader:
    """Loads and serializes application configuration documents.

    This Phase 1 loader only provides basic shape handling and does not yet
    implement profile overlay, environment substitution, or secret stores.
    """

    def load_yaml(self, path: Path) -> dict:
        """Load a raw YAML dictionary from disk."""
        if not path.exists():
            raise ConfigurationError(f"Configuration file not found: {path}")

        with path.open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
        if not isinstance(data, dict):
            raise ConfigurationError("Configuration root must be a mapping")
        return data

    def load_app_config(self, path: Path) -> AppConfig:
        """Load a typed AppConfig from YAML.

        Future versions will perform robust mapping and validation across all
        nested sections.
        """
        data = self.load_yaml(path)
        merged = self._deep_merge(asdict(AppConfig()), data)
        return self._from_dict(merged)

    def ensure_default_config(self, path: Path, overwrite: bool = False) -> None:
        """Generate default config file if it does not exist."""

        if path.exists() and not overwrite:
            return

        path.parent.mkdir(parents=True, exist_ok=True)
        self.dump_app_config(AppConfig(), path)

    def dump_app_config(self, config: AppConfig, path: Path) -> None:
        """Persist an AppConfig to YAML."""
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as handle:
            yaml.safe_dump(asdict(config), handle, sort_keys=False)

    @staticmethod
    def _deep_merge(base: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
        merged = dict(base)
        for key, value in incoming.items():
            current = merged.get(key)
            if isinstance(current, dict) and isinstance(value, dict):
                merged[key] = ConfigLoader._deep_merge(current, value)
            else:
                merged[key] = value
        return merged

    @staticmethod
    def _from_dict(data: dict[str, Any]) -> AppConfig:
        app = AppConfig()

        application = data.get("application", {})
        app.application.name = str(application.get("name", app.application.name))
        app.application.environment = str(application.get("environment", app.application.environment))

        logging = data.get("logging", {})
        app.logging.level = str(logging.get("level", app.logging.level))
        app.logging.json = ConfigLoader._parse_bool(logging.get("json", app.logging.json), "logging.json")
        app.logging.log_file = str(logging.get("log_file", app.logging.log_file))

        transport = data.get("transport", {})
        app.transport.can_interface = str(transport.get("can_interface", app.transport.can_interface))
        app.transport.channel = str(transport.get("channel", app.transport.channel))
        app.transport.bitrate = int(transport.get("bitrate", app.transport.bitrate))

        protocol = data.get("protocol", {})
        app.protocol.request_timeout_ms = int(protocol.get("request_timeout_ms", app.protocol.request_timeout_ms))
        app.protocol.p2_timeout_ms = int(protocol.get("p2_timeout_ms", app.protocol.p2_timeout_ms))
        app.protocol.p2_star_timeout_ms = int(protocol.get("p2_star_timeout_ms", app.protocol.p2_star_timeout_ms))

        plugins = data.get("plugins", {})
        enabled = plugins.get("enabled", app.plugins.enabled)
        if not isinstance(enabled, list):
            raise ConfigurationError("plugins.enabled must be a list")
        app.plugins.enabled = [str(item) for item in enabled]

        reporting = data.get("reporting", {})
        app.reporting.output_dir = str(reporting.get("output_dir", app.reporting.output_dir))
        formats = reporting.get("formats", app.reporting.formats)
        if not isinstance(formats, list):
            raise ConfigurationError("reporting.formats must be a list")
        app.reporting.formats = [str(item) for item in formats]

        gui = data.get("gui", {})
        app.gui.enabled = ConfigLoader._parse_bool(gui.get("enabled", app.gui.enabled), "gui.enabled")

        return app

    @staticmethod
    def _parse_bool(value: Any, field_name: str) -> bool:
        if isinstance(value, bool):
            return value

        if isinstance(value, str):
            lowered = value.strip().lower()
            if lowered in {"true", "1", "yes", "on"}:
                return True
            if lowered in {"false", "0", "no", "off"}:
                return False

        if isinstance(value, int) and value in (0, 1):
            return bool(value)

        raise ConfigurationError(f"{field_name} must be a boolean value")
