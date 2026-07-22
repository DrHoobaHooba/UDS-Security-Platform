"""Shared pytest fixtures for scaffold validation tests."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture()
def project_root() -> Path:
    """Return the project root path for file-based tests."""
    return Path(__file__).resolve().parents[1]
