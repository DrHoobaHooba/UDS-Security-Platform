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


class FindingRecord(TypedDict, total=False):
    """Individual finding entry for reports."""

    finding_id: str
    title: str
    severity: str
    category: str
    status: str
    description: str
    evidence: str
    recommendation: str
    plugin_id: str
    timestamp: str


class TimelineEvent(TypedDict, total=False):
    """Timeline event entry."""

    timestamp: str
    stage: str
    event: str
    severity: str
    details: str


class RequestResponseLog(TypedDict, total=False):
    """Request/response exchange log entry."""

    timestamp: str
    service: str
    request_hex: str
    response_hex: str
    status: str
    latency_ms: float
    note: str


class ScreenshotRecord(TypedDict, total=False):
    """Screenshot metadata entry."""

    path: str
    caption: str
    timestamp: str


class StatisticsSection(TypedDict, total=False):
    """General report statistics."""

    total_requests: int
    successful_requests: int
    failed_requests: int
    avg_latency_ms: float
    max_latency_ms: float
    min_latency_ms: float


class ReportDocument(TypedDict, total=False):
    """Top-level report document contract."""

    summary: SummarySection
    findings: list[FindingRecord]
    timeline: list[TimelineEvent]
    request_response_logs: list[RequestResponseLog]
    screenshots: list[ScreenshotRecord]
    statistics: StatisticsSection
