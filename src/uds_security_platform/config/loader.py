"""Configuration loader contracts and placeholder implementation."""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

import yaml

from .models import AppConfig


class ConfigLoader:
    """Loads and serializes application configuration documents.

    This Phase 1 loader only provides basic shape handling and does not yet
    implement profile overlay, environment substitution, or secret stores.
    """

    def load_yaml(self, path: Path) -> dict:
        """Load a raw YAML dictionary from disk."""
        with path.open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
        return data

    def load_app_config(self, path: Path) -> AppConfig:
        """Load a typed AppConfig from YAML.

        Future versions will perform robust mapping and validation across all
        nested sections.
        """
        _ = self.load_yaml(path)
        return AppConfig()

    def dump_app_config(self, config: AppConfig, path: Path) -> None:
        """Persist an AppConfig to YAML."""
        with path.open("w", encoding="utf-8") as handle:
            yaml.safe_dump(asdict(config), handle, sort_keys=False)
