"""Custom exception hierarchy for platform-level contracts."""


class PlatformError(Exception):
    """Base exception type for platform failures."""


class ConfigurationError(PlatformError):
    """Raised when configuration validation or loading fails."""


class TransportError(PlatformError):
    """Raised when transport operations fail."""


class ProtocolError(PlatformError):
    """Raised when protocol encoding, decoding, or session behavior fails."""


class PluginError(PlatformError):
    """Raised when plugin lifecycle or registration operations fail."""
