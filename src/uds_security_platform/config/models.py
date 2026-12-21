"""Typed configuration models for application startup and composition."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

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
    allow_external: bool = False
    external_entry_points: list[str] = field(default_factory=list)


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
class SimulationScenario:
    request: bytes
    after: tuple[bytes, ...]
    occurrence: int | None
    action: str
    response: bytes | None
    delay_ms: int


@dataclass(slots=True)
class SimulationConfig:
    """Synthetic read responses, never applied to a hardware transport."""

    did_values: dict[str, str] | None = None
    dtcs: list[dict[str, str | int]] = field(default_factory=list)
    scenarios: list[dict[str, Any]] = field(default_factory=list)

    def decoded_scenarios(self) -> list[SimulationScenario]:
        if not isinstance(self.scenarios, list) or len(self.scenarios) > 64:
            raise ConfigurationError("simulation.scenarios must contain at most 64 rules")

        def hex_bytes(value: object, field_name: str, maximum: int) -> bytes:
            if (
                not isinstance(value, str) or not 2 <= len(value) <= maximum * 2
                or len(value) % 2
                or any(c not in "0123456789abcdefABCDEF" for c in value)
            ):
                raise ConfigurationError(f"{field_name} must be nonempty hexadecimal bytes")
            return bytes.fromhex(value)

        result = []
        for rule in self.scenarios:
            if not isinstance(rule, dict) or set(rule) - {
                "request", "after", "occurrence", "action", "nrc", "response", "delay_ms",
            }:
                raise ConfigurationError("invalid simulation scenario rule")
            request = hex_bytes(rule.get("request"), "scenario.request", 7)
            after = rule.get("after", [])
            if not isinstance(after, list) or len(after) > 16:
                raise ConfigurationError("scenario.after must contain at most 16 requests")
            history = tuple(hex_bytes(item, "scenario.after", 7) for item in after)
            occurrence = rule.get("occurrence")
            if occurrence is not None and (
                isinstance(occurrence, bool) or not isinstance(occurrence, int)
                or not 1 <= occurrence <= 10000
            ):
                raise ConfigurationError("scenario.occurrence must be in 1..10000")
            action = rule.get("action")
            if not isinstance(action, str) or action not in {"negative", "timeout", "delay", "response"}:
                raise ConfigurationError("invalid scenario.action")
            delay = rule.get("delay_ms", 0)
            if isinstance(delay, bool) or not isinstance(delay, int) or not 0 <= delay <= 30000:
                raise ConfigurationError("scenario.delay_ms must be in 0..30000")
            if action == "timeout" and delay:
                raise ConfigurationError("timeout scenarios cannot specify a delay")
            nrc = rule.get("nrc")
            custom = rule.get("response")
            if action == "negative":
                if isinstance(nrc, bool) or not isinstance(nrc, int) or not 1 <= nrc <= 255:
                    raise ConfigurationError("negative scenario requires an NRC byte")
                response = bytes([0x7F, request[0], nrc])
            elif action == "response":
                response = hex_bytes(custom, "scenario.response", 4095)
            else:
                response = None
            if (action != "negative" and nrc is not None) or (action != "response" and custom is not None):
                raise ConfigurationError("scenario fields do not match action")
            result.append(SimulationScenario(request, history, occurrence, action, response, delay))
        return result

    def decoded_did_values(self) -> dict[int, bytes] | None:
        values = self.did_values
        if values is None:
            return None
        if not isinstance(values, dict) or len(values) > 256:
            raise ConfigurationError("simulation.did_values must be a mapping of at most 256 DIDs")
        decoded: dict[int, bytes] = {}
        hex_digits = frozenset("0123456789abcdefABCDEF")
        for key, value in values.items():
            if (
                not isinstance(key, str)
                or len(key) != 4
                or any(char not in hex_digits for char in key)
            ):
                raise ConfigurationError("simulation DID keys must be four hexadecimal characters")
            did = int(key, 16)
            if did in decoded:
                raise ConfigurationError(f"duplicate simulation DID: {key}")
            if (
                not isinstance(value, str)
                or not 2 <= len(value) <= 8184
                or len(value) % 2
                or any(char not in hex_digits for char in value)
            ):
                raise ConfigurationError(
                    f"simulation DID {key} value must be 1..4092 bytes of hexadecimal"
                )
            decoded[did] = bytes.fromhex(value)
        return decoded

    def decoded_dtcs(self) -> list[tuple[int, int, int]]:
        if not isinstance(self.dtcs, list) or len(self.dtcs) > 256:
            raise ConfigurationError("simulation.dtcs must be a list of at most 256 records")
        records: list[tuple[int, int, int]] = []
        seen: set[int] = set()
        for item in self.dtcs:
            if not isinstance(item, dict) or set(item) != {"code", "status", "severity"}:
                raise ConfigurationError(
                    "simulation DTC records require code, status and severity"
                )
            code, status, severity = item["code"], item["status"], item["severity"]
            if (
                not isinstance(code, str)
                or len(code) != 6
                or any(char not in "0123456789abcdefABCDEF" for char in code)
            ):
                raise ConfigurationError("simulation DTC code must be six hexadecimal characters")
            if isinstance(status, bool) or not isinstance(status, int) or not 0 <= status <= 255:
                raise ConfigurationError("simulation DTC status must be a byte")
            if (
                isinstance(severity, bool)
                or not isinstance(severity, int)
                or not 0 <= severity <= 255
            ):
                raise ConfigurationError("simulation DTC severity must be a byte")
            number = int(code, 16)
            if number in seen:
                raise ConfigurationError(f"duplicate simulation DTC: {code}")
            seen.add(number)
            records.append((number, status, severity))
        return records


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
    read_scaling_data_by_identifier: bool = False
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
    simulation: SimulationConfig = field(default_factory=SimulationConfig)
