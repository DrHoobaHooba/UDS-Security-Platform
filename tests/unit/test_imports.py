"""Import tests that verify the scaffolded package surface."""

from __future__ import annotations


def test_import_root_package() -> None:
    """Ensure root package import works in editable or source mode."""
    import uds_security_platform  # noqa: F401


def test_import_key_interfaces() -> None:
    """Ensure key contracts are importable across layer boundaries."""
    from uds_security_platform.attacks.base import AttackExecutorInterface  # noqa: F401
    from uds_security_platform.discovery.interfaces import DiscoveryServiceInterface  # noqa: F401
    from uds_security_platform.monitoring.interfaces import MonitorInterface  # noqa: F401
    from uds_security_platform.plugins.interfaces import AttackPlugin  # noqa: F401
    from uds_security_platform.protocol.uds.interfaces import UdsClientInterface  # noqa: F401
    from uds_security_platform.reporting.base import ReporterInterface  # noqa: F401
    from uds_security_platform.transport.base import TransportInterface  # noqa: F401
