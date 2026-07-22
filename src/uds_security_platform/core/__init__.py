"""Core abstractions shared by all platform layers."""

from .exceptions import ConfigurationError, PluginError, ProtocolError, TransportError
from .lifecycle import LifecycleComponent
from .models import CampaignContext, PluginResult, TargetDescriptor
from .types import ComponentState

__all__ = [
    "ComponentState",
    "CampaignContext",
    "ConfigurationError",
    "LifecycleComponent",
    "PluginResult",
    "PluginError",
    "ProtocolError",
    "TargetDescriptor",
    "TransportError",
]
