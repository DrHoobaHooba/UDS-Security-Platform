"""Plugin contracts and registration facilities."""

from .base import BasePlugin, PluginContext, PluginMetadata
from .did_enumeration import DIDEnumerationAttackPlugin, DIDEnumerationConfig
from .ecu_fingerprinting import ECUFingerprintingAttackPlugin, ECUFingerprintingConfig
from .interfaces import (
    AttackPlugin,
    DecodingPlugin,
    DiscoveryPlugin,
    ReporterPlugin,
    SecurityAccessAlgorithmPlugin,
)
from .registry import PluginExecutionResult, PluginRegistry
from .routine_control import RoutineControlAttackPlugin, RoutineControlTestConfig
from .security_access import SecurityAccessAttackPlugin, SecurityAccessFrameworkConfig
from .service_discovery import ServiceDiscoveryAttackPlugin, ServiceDiscoveryConfig
from .uds_fuzzing import UDSFuzzingAttackPlugin, UDSFuzzingConfig

__all__ = [
    "AttackPlugin",
    "BasePlugin",
    "DecodingPlugin",
    "DIDEnumerationAttackPlugin",
    "DIDEnumerationConfig",
    "ECUFingerprintingAttackPlugin",
    "ECUFingerprintingConfig",
    "DiscoveryPlugin",
    "PluginExecutionResult",
    "PluginContext",
    "PluginMetadata",
    "PluginRegistry",
    "ReporterPlugin",
    "RoutineControlAttackPlugin",
    "RoutineControlTestConfig",
    "SecurityAccessAlgorithmPlugin",
    "SecurityAccessAttackPlugin",
    "SecurityAccessFrameworkConfig",
    "ServiceDiscoveryAttackPlugin",
    "ServiceDiscoveryConfig",
    "UDSFuzzingAttackPlugin",
    "UDSFuzzingConfig",
]
