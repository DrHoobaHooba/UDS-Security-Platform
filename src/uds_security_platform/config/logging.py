"""Typed logging configuration helpers."""

from __future__ import annotations

from typing import Any

from .models import LoggingConfig


def build_dict_config(config: LoggingConfig) -> dict[str, Any]:
    """Build a logging dictConfig payload from typed settings.

    Returns a minimal dictionary suitable for `logging.config.dictConfig`.
    """
    return {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "standard": {
                "format": "%(asctime)s | %(name)s | %(levelname)s | %(message)s",
            }
        },
        "handlers": {
            "console": {
                "class": "logging.StreamHandler",
                "level": config.level,
                "formatter": "standard",
                "stream": "ext://sys.stdout",
            }
        },
        "root": {
            "level": config.level,
            "handlers": ["console"],
        },
    }
