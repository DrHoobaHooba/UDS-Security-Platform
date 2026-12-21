"""Offline assessment comparison tests."""

import json
from pathlib import Path

import pytest

from uds_security_platform.reporting.comparison import compare_assessments


def _report(path: Path, results: list[dict[str, object]]) -> None:
    path.write_text(json.dumps({
        "schema_version": 1, "mode": "simulation", "status": "completed",
        "run_id": path.stem, "results": results,
    }), encoding="utf-8")


def _row(request: str, response: str | None, status: str = "supported") -> dict[str, object]:
    return {"request_hex": request, "response_hex": response, "status": status}


def test_comparison_matches_request_occurrences_and_reports_differences(tmp_path: Path) -> None:
    left, right = tmp_path / "left.json", tmp_path / "right.json"
    _report(left, [_row("22f190", "62f19001"), _row("22F190", "62F19002"), _row("22F191", None, "timeout")])
    _report(right, [_row("22F190", "62F19001"), _row("22F190", "62F19003"), _row("22F192", "62F19201")])
    before = left.read_bytes(), right.read_bytes()
    result = compare_assessments(left, right)
    assert result["unchanged"] == 1
    assert [(item["kind"], item["request_hex"], item["occurrence"]) for item in result["changes"]] == [
        ("changed", "22F190", 2), ("removed", "22F191", 1), ("added", "22F192", 1),
    ]
    assert (left.read_bytes(), right.read_bytes()) == before


@pytest.mark.parametrize(
    "bad",
    [
        {"schema_version": 2, "mode": "simulation", "results": []},
        {"schema_version": 1, "mode": "simulation", "results": [_row("22F", None)]},
        {"schema_version": 1, "mode": "simulation", "results": [_row("22F190", "not hex")]},
        {"schema_version": 1, "mode": "simulation", "results": [_row("22F190", None)] * 257},
    ],
)
def test_comparison_rejects_invalid_assessments(tmp_path: Path, bad: dict) -> None:
    left, right = tmp_path / "left.json", tmp_path / "right.json"
    _report(left, [])
    right.write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(ValueError):
        compare_assessments(left, right)
