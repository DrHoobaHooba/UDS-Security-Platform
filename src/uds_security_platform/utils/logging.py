"""Logging initialization utilities.

This module centralizes logger creation and root logger configuration wiring.
"""

from __future__ import annotations

import logging
import logging.config

from uds_security_platform.config.logging import build_dict_config
from uds_security_platform.config.models import LoggingConfig


def configure_logging(config: LoggingConfig) -> None:
    """Configure Python logging using typed logging settings."""
    logging.config.dictConfig(build_dict_config(config))


def get_logger(name: str) -> logging.Logger:
    """Return a module logger for the provided name."""
    return logging.getLogger(name)
