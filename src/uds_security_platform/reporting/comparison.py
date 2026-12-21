"""Bounded offline comparison of recorded assessment responses."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .result_reader import load_report_json


def _read_assessment(path: Path) -> dict[str, Any]:
    report = load_report_json(path)
    if not isinstance(report, dict) or report.get("schema_version") != 1:
        raise ValueError(f"{path}: expected an assessment schema version 1 object")
    if report.get("mode") not in {"simulation", "hardware"}:
        raise ValueError(f"{path}: invalid assessment mode")
    results = report.get("results")
    if not isinstance(results, list) or len(results) > 256:
        raise ValueError(f"{path}: assessment results must be an array of at most 256 records")
    return report


def _observations(report: dict[str, Any]) -> dict[tuple[str, int], dict[str, Any]]:
    occurrences: dict[str, int] = {}
    observations: dict[tuple[str, int], dict[str, Any]] = {}
    for row in report["results"]:
        if not isinstance(row, dict):
            raise TypeError("assessment results must contain objects")
        request = row.get("request_hex")
        response = row.get("response_hex")
        status = row.get("status")
        if not isinstance(request, str) or re.fullmatch(r"(?:[0-9a-fA-F]{2})+", request) is None:
            raise ValueError("assessment result has invalid request_hex")
        if response is not None and (
            not isinstance(response, str)
            or re.fullmatch(r"(?:[0-9a-fA-F]{2})+", response) is None
        ):
            raise ValueError("assessment result has invalid response_hex")
        if not isinstance(status, str) or not status:
            raise ValueError("assessment result has invalid status")
        request = request.upper()
        occurrences[request] = occurrences.get(request, 0) + 1
        observations[(request, occurrences[request])] = {
            "case_id": row.get("case_id"),
            "response_hex": response.upper() if response is not None else None,
            "status": status,
        }
    return observations


def compare_assessments(left_path: Path, right_path: Path) -> dict[str, Any]:
    """Compare by exact request bytes and occurrence order, without changing either file."""
    left = _read_assessment(left_path)
    right = _read_assessment(right_path)
    old = _observations(left)
    new = _observations(right)
    keys = list(old) + [key for key in new if key not in old]
    changes: list[dict[str, Any]] = []
    unchanged = 0
    for key in keys:
        before, after = old.get(key), new.get(key)
        if before is None:
            kind = "added"
        elif after is None:
            kind = "removed"
        elif (
            before["response_hex"] != after["response_hex"]
            or before["status"] != after["status"]
        ):
            kind = "changed"
        else:
            unchanged += 1
            continue
        changes.append({
            "request_hex": key[0],
            "occurrence": key[1],
            "kind": kind,
            "before": before,
            "after": after,
        })
    return {
        "left": {"run_id": left.get("run_id"), "mode": left["mode"], "status": left.get("status")},
        "right": {"run_id": right.get("run_id"), "mode": right["mode"], "status": right.get("status")},
        "unchanged": unchanged,
        "changes": changes,
        "limitations": (
            "Matches use request bytes and occurrence order, not ECU state. "
            "Missing or changed responses are observations, not vulnerability verdicts. "
            "Source authenticity and comparability are not verified."
        ),
    }
