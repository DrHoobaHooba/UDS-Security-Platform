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

    def load_app_config(
        self,
        path: Path,
        *,
        description_path: Path | None = None,
        variant: str | None = None,
        services: list[str] | None = None,
    ) -> AppConfig:
        """Load a typed AppConfig from YAML.

        Future versions will perform robust mapping and validation across all
        nested sections.
        """
        data = self.load_yaml(path)
        merged = self._deep_merge(asdict(AppConfig()), data)
        app = self._from_dict(merged)
        if description_path is not None:
            app.description.file = str(description_path.resolve())
            app.description.variant = variant
            app.description.services = services or []
        else:
            if variant is not None:
                app.description.variant = variant
            if services is not None:
                app.description.services = services
            if app.description.file is not None:
                source = Path(app.description.file)
                app.description.file = str(
                    (path.parent / source).resolve()
                    if not source.is_absolute()
                    else source.resolve()
                )
        if app.description.file is None:
            if app.description.variant or app.description.services:
                raise ConfigurationError(
                    "description variant/services require an ODX/PDX file"
                )
            return app
        from uds_security_platform.protocol.uds.description import load_description

        description = load_description(
            Path(app.description.file),
            variant=app.description.variant,
            services=app.description.services,
        )
        app.description.variant = description.variant
        imported = [service.did for service in description.services]
        if "dids" not in data.get("assessment", {}):
            app.assessment.dids = imported
        elif missing := set(app.assessment.dids) - set(imported):
            raise ConfigurationError(
                f"explicit assessment.dids are not in selected ODX services: {sorted(missing)}"
            )
        return app

    def ensure_default_config(self, path: Path, overwrite: bool = False) -> None:
        """Generate default config file if it does not exist."""

        if path.exists() and not overwrite:
            return

        path.parent.mkdir(parents=True, exist_ok=True)
        self.dump_app_config(AppConfig(), path)

    def dump_app_config(
        self, config: AppConfig, path: Path, *, overwrite: bool = True
    ) -> None:
        """Persist an AppConfig to YAML."""
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w" if overwrite else "x", encoding="utf-8") as handle:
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
        app.application.environment = str(
            application.get("environment", app.application.environment)
        )

        logging = data.get("logging", {})
        app.logging.level = str(logging.get("level", app.logging.level))
        app.logging.json = ConfigLoader._parse_bool(
            logging.get("json", app.logging.json), "logging.json"
        )
        app.logging.log_file = str(logging.get("log_file", app.logging.log_file))

        transport = data.get("transport", {})
        app.transport.can_interface = str(
            transport.get("can_interface", app.transport.can_interface)
        )
        app.transport.channel = str(transport.get("channel", app.transport.channel))
        app.transport.bitrate = int(transport.get("bitrate", app.transport.bitrate))

        doip = data.get("doip", {})
        if not isinstance(doip, dict):
            raise ConfigurationError("doip must be a mapping")
        host = doip.get("host")
        if host is not None and (not isinstance(host, str) or not host.strip()):
            raise ConfigurationError("doip.host must be a numeric IPv4 address or null")
        app.doip.host = host
        for field in ("port", "tester_address", "target_address", "version"):
            value = doip.get(field, getattr(app.doip, field))
            if (
                (value is None and field in {"port", "version"})
                or (value is not None and (isinstance(value, bool) or not isinstance(value, int)))
            ):
                raise ConfigurationError(f"doip.{field} must be an integer or null")
            setattr(app.doip, field, value)

        protocol = data.get("protocol", {})
        app.protocol.request_timeout_ms = int(
            protocol.get("request_timeout_ms", app.protocol.request_timeout_ms)
        )
        app.protocol.p2_timeout_ms = int(
            protocol.get("p2_timeout_ms", app.protocol.p2_timeout_ms)
        )
        app.protocol.p2_star_timeout_ms = int(
            protocol.get("p2_star_timeout_ms", app.protocol.p2_star_timeout_ms)
        )
        app.protocol.n_bs_timeout_ms = protocol.get("n_bs_timeout_ms")
        app.protocol.n_cr_timeout_ms = protocol.get("n_cr_timeout_ms")
        app.protocol.isotp_timeouts_s()

        plugins = data.get("plugins", {})
        enabled = plugins.get("enabled", app.plugins.enabled)
        if not isinstance(enabled, list):
            raise ConfigurationError("plugins.enabled must be a list")
        app.plugins.enabled = [str(item) for item in enabled]
        app.plugins.allow_external = ConfigLoader._parse_bool(
            plugins.get("allow_external", False), "plugins.allow_external"
        )
        external = plugins.get("external_entry_points", [])
        if (
            not isinstance(external, list)
            or len(external) > 64
            or any(not isinstance(item, str) or not item or item != item.strip() for item in external)
            or len(set(external)) != len(external)
        ):
            raise ConfigurationError("plugins.external_entry_points must contain unique nonempty names")
        app.plugins.external_entry_points = external

        reporting = data.get("reporting", {})
        app.reporting.output_dir = str(
            reporting.get("output_dir", app.reporting.output_dir)
        )
        formats = reporting.get("formats", app.reporting.formats)
        if not isinstance(formats, list):
            raise ConfigurationError("reporting.formats must be a list")
        app.reporting.formats = [str(item) for item in formats]

        gui = data.get("gui", {})
        app.gui.enabled = ConfigLoader._parse_bool(
            gui.get("enabled", app.gui.enabled), "gui.enabled"
        )

        assessment = data.get("assessment", {})
        if not isinstance(assessment, dict):
            raise ConfigurationError("assessment must be a mapping")
        for field in ("tx_id", "rx_id", "max_cases", "max_duration_s"):
            value = assessment.get(field, getattr(app.assessment, field))
            if value is None and field in ("tx_id", "rx_id"):
                continue
            if isinstance(value, bool) or not isinstance(value, int):
                raise ConfigurationError(f"assessment.{field} must be an integer")
            setattr(app.assessment, field, value)
        for field in ("tx_address", "rx_address"):
            value = assessment.get(field)
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFF
            ):
                raise ConfigurationError(f"assessment.{field} must be a byte value or null")
            setattr(app.assessment, field, value)
        if (app.assessment.tx_address is None) != (app.assessment.rx_address is None):
            raise ConfigurationError("assessment.tx_address and rx_address must be configured together")
        app.assessment.is_extended_id = ConfigLoader._parse_bool(
            assessment.get("is_extended_id", False), "assessment.is_extended_id"
        )
        addressing_mode = assessment.get("addressing_mode")
        if addressing_mode is None:
            addressing_mode = (
                "extended" if app.assessment.tx_address is not None else "normal"
            )
        if addressing_mode not in ("normal", "extended", "mixed"):
            raise ConfigurationError(
                "assessment.addressing_mode must be normal, extended, or mixed"
            )
        if addressing_mode == "normal" and app.assessment.tx_address is not None:
            raise ConfigurationError(
                "normal assessment addressing cannot use address bytes"
            )
        if addressing_mode in ("extended", "mixed") and app.assessment.tx_address is None:
            raise ConfigurationError(
                f"{addressing_mode} assessment addressing requires paired address bytes"
            )
        if addressing_mode == "mixed" and not app.assessment.is_extended_id:
            raise ConfigurationError(
                "mixed assessment addressing requires 29-bit CAN identifiers"
            )
        app.assessment.addressing_mode = addressing_mode
        dids = assessment.get("dids", app.assessment.dids)
        if not isinstance(dids, list) or not 1 <= len(dids) <= 256:
            raise ConfigurationError("assessment.dids must contain 1..256 identifiers")
        if any(
            isinstance(did, bool) or not isinstance(did, int) or not 0 <= did <= 0xFFFF
            for did in dids
        ):
            raise ConfigurationError(
                "assessment.dids entries must be integers in 0..65535"
            )
        app.assessment.dids = dids
        app.assessment.valid_only = ConfigLoader._parse_bool(
            assessment.get("valid_only", False), "assessment.valid_only"
        )
        app.assessment.read_dtc_information = ConfigLoader._parse_bool(
            assessment.get("read_dtc_information", False),
            "assessment.read_dtc_information",
        )
        app.assessment.read_scaling_data_by_identifier = ConfigLoader._parse_bool(
            assessment.get("read_scaling_data_by_identifier", False),
            "assessment.read_scaling_data_by_identifier",
        )
        app.assessment.read_memory_by_address = ConfigLoader._parse_bool(
            assessment.get("read_memory_by_address", False),
            "assessment.read_memory_by_address",
        )
        app.assessment.memory_reads = assessment.get("memory_reads", [])
        app.assessment.decoded_memory_reads()
        if not 1 <= app.assessment.max_cases <= 256:
            raise ConfigurationError("assessment.max_cases must be in 1..256")
        if not 1 <= app.assessment.max_duration_s <= 300:
            raise ConfigurationError("assessment.max_duration_s must be in 1..300")

        simulation = data.get("simulation", {})
        if not isinstance(simulation, dict):
            raise ConfigurationError("simulation must be a mapping")
        app.simulation.did_values = simulation.get("did_values")
        app.simulation.decoded_did_values()
        app.simulation.dtcs = simulation.get("dtcs", [])
        app.simulation.decoded_dtcs()
        app.simulation.scenarios = simulation.get("scenarios", [])
        app.simulation.decoded_scenarios()
        app.simulation.memory_regions = simulation.get("memory_regions", [])
        app.simulation.decoded_memory_regions()

        description = data.get("description", {})
        if not isinstance(description, dict):
            raise ConfigurationError("description must be a mapping")
        for field in ("file", "variant"):
            value = description.get(field)
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise ConfigurationError(
                    f"description.{field} must be a non-empty string or null"
                )
            setattr(app.description, field, value)
        selected = description.get("services", [])
        if not isinstance(selected, list) or any(
            not isinstance(name, str) or not name.strip() for name in selected
        ):
            raise ConfigurationError(
                "description.services must be a list of service names"
            )
        app.description.services = selected

        profile = data.get("access_profile", {})
        if not isinstance(profile, dict):
            raise ConfigurationError("access_profile must be a mapping")
        name = profile.get("name", app.access_profile.name)
        if not isinstance(name, str) or not name.strip():
            raise ConfigurationError("access_profile.name must be a non-empty string")
        app.access_profile.name = name.strip()
        services = profile.get(
            "allowed_service_ids", app.access_profile.allowed_service_ids
        )
        if not isinstance(services, list) or not services:
            raise ConfigurationError("access_profile.allowed_service_ids must be a non-empty list")
        if any(
            isinstance(sid, bool) or not isinstance(sid, int) or not 0 <= sid <= 0xBF
            for sid in services
        ):
            raise ConfigurationError("access_profile service IDs must be integers in 0..191")
        app.access_profile.allowed_service_ids = list(dict.fromkeys(services))
        dids = profile.get("allowed_dids", app.access_profile.allowed_dids)
        if dids is not None and (
            not isinstance(dids, list) or any(
                isinstance(did, bool) or not isinstance(did, int) or not 0 <= did <= 0xFFFF
                for did in dids
            )
        ):
            raise ConfigurationError("access_profile.allowed_dids must be 16-bit integers or null")
        app.access_profile.allowed_dids = None if dids is None else list(dict.fromkeys(dids))
        app.access_profile.allowed_memory_ranges = profile.get("allowed_memory_ranges", [])
        app.access_profile.max_memory_read_bytes = profile.get("max_memory_read_bytes", 0)
        app.access_profile.decoded_memory_ranges()
        app.access_profile.allow_malformed_reads = ConfigLoader._parse_bool(
            profile.get("allow_malformed_reads", app.access_profile.allow_malformed_reads),
            "access_profile.allow_malformed_reads",
        )
        for field, upper_bound in (("max_cases", 256), ("max_duration_s", 300)):
            value = profile.get(field, getattr(app.access_profile, field))
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= upper_bound:
                raise ConfigurationError(
                    f"access_profile.{field} must be in 1..{upper_bound}"
                )
            setattr(app.access_profile, field, value)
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
