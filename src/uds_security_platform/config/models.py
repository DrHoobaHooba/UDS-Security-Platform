"""Typed configuration models for application startup and composition."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from uds_security_platform.core.exceptions import ConfigurationError


@dataclass(slots=True)
class ApplicationConfig:
    """Application identity and environment settings."""

    name: str = "uds-security-platform"
    environment: str = "development"


@dataclass(slots=True)
class LoggingConfig:
    """Runtime logging settings and output targets."""

    level: str = "INFO"
    json: bool = False
    log_file: str = "logs/uds_security_platform.log"


@dataclass(slots=True)
class TransportConfig:
    """Transport settings for CAN and ISO-TP integration."""

    can_interface: str = "pcan"
    channel: str = "PCAN_USBBUS1"
    bitrate: int = 500000


@dataclass(slots=True)
class ProtocolConfig:
    """Protocol timing defaults and request behavior settings."""

    request_timeout_ms: int = 1500
    p2_timeout_ms: int = 50
    p2_star_timeout_ms: int = 5000
    n_bs_timeout_ms: int | None = None
    n_cr_timeout_ms: int | None = None

    def isotp_timeouts_s(self) -> tuple[float | None, float | None]:
        """Validate optional ISO-TP timers and convert milliseconds to seconds."""
        converted: list[float | None] = []
        for field_name in ("n_bs_timeout_ms", "n_cr_timeout_ms"):
            value = getattr(self, field_name)
            if value is None:
                converted.append(None)
                continue
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ConfigurationError(f"protocol.{field_name} must be a positive integer or null")
            try:
                converted.append(value / 1000.0)
            except OverflowError as exc:
                raise ConfigurationError(f"protocol.{field_name} is too large") from exc
        return converted[0], converted[1]


@dataclass(slots=True)
class PluginConfig:
    """Plugin activation settings."""

    enabled: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ReportingConfig:
    """Reporting output formats and destination paths."""

    output_dir: str = "reports"
    formats: list[str] = field(default_factory=lambda: ["json", "html", "markdown", "csv"])


@dataclass(slots=True)
class GuiConfig:
    """GUI runtime toggle and related future controls."""

    enabled: bool = False


@dataclass(slots=True)
class AssessmentConfig:
    """Bounded, read-only assessment target and execution limits."""

    tx_id: int | None = None
    rx_id: int | None = None
    is_extended_id: bool = False
    dids: list[int] = field(default_factory=lambda: [0xF190])
    max_cases: int = 16
    max_duration_s: int = 30
    valid_only: bool = False
    read_dtc_information: bool = False
    tx_address: int | None = None
    rx_address: int | None = None
    addressing_mode: Literal["normal", "extended", "mixed"] | None = None


@dataclass(slots=True)
class DescriptionConfig:
    """Optional read-service dictionary; file paths resolve relative to the YAML."""

    file: str | None = None
    variant: str | None = None
    services: list[str] = field(default_factory=list)


@dataclass(slots=True)
class AccessProfileConfig:
    """Explicit read-only assessment policy; never grants state-changing services."""

    name: str = "read-only"
    allowed_service_ids: list[int] = field(default_factory=lambda: [0x22])
    allowed_dids: list[int] | None = None
    allow_malformed_reads: bool = True
    max_cases: int = 256
    max_duration_s: int = 300


@dataclass(slots=True)
class AppConfig:
    """Top-level application configuration aggregate."""

    application: ApplicationConfig = field(default_factory=ApplicationConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    transport: TransportConfig = field(default_factory=TransportConfig)
    protocol: ProtocolConfig = field(default_factory=ProtocolConfig)
    plugins: PluginConfig = field(default_factory=PluginConfig)
    reporting: ReportingConfig = field(default_factory=ReportingConfig)
    gui: GuiConfig = field(default_factory=GuiConfig)
    assessment: AssessmentConfig = field(default_factory=AssessmentConfig)
    description: DescriptionConfig = field(default_factory=DescriptionConfig)
    access_profile: AccessProfileConfig = field(default_factory=AccessProfileConfig)
