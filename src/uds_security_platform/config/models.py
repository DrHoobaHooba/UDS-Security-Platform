"""Typed configuration models for application startup and composition."""

from __future__ import annotations

from dataclasses import dataclass, field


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
class AppConfig:
    """Top-level application configuration aggregate."""

    application: ApplicationConfig = field(default_factory=ApplicationConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    transport: TransportConfig = field(default_factory=TransportConfig)
    protocol: ProtocolConfig = field(default_factory=ProtocolConfig)
    plugins: PluginConfig = field(default_factory=PluginConfig)
    reporting: ReportingConfig = field(default_factory=ReportingConfig)
    gui: GuiConfig = field(default_factory=GuiConfig)
