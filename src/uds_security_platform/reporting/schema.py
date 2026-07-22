"""Typed report schema placeholders.

This module defines lightweight schema types for cross-layer consistency.
"""

from __future__ import annotations

from typing import TypedDict


class SummarySection(TypedDict):
    """Summary counters and metadata for a campaign report."""

    completed_stages: int
    failed_stages: int
    findings: int


class ReportDocument(TypedDict):
    """Top-level report document contract."""

    summary: SummarySection
