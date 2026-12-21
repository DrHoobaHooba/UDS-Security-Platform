"""Tests for bounded, read-only report loading."""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path

import pytest

from uds_security_platform.reporting.result_reader import (
    MAX_REPORT_BYTES,
    load_report_json,
    verify_assessment_artifact_hashes,
)


def test_loads_report_without_changing_original(tmp_path: Path) -> None:
    path = tmp_path / "report.json"
    contents = b'{"results":[{"request_hex":"22F190","status":"supported"}]}'
    path.write_bytes(contents)
    assert load_report_json(path) == json.loads(contents)
    assert path.read_bytes() == contents


@pytest.mark.parametrize("contents", [b'{"unfinished":', b"\xff"])
def test_rejects_malformed_reports(tmp_path: Path, contents: bytes) -> None:
    path = tmp_path / "invalid.json"
    path.write_bytes(contents)
    with pytest.raises(ValueError):
        load_report_json(path)


def test_rejects_scalar_report(tmp_path: Path) -> None:
    path = tmp_path / "scalar.json"
    path.write_text("42", encoding="utf-8")
    with pytest.raises(TypeError, match="object or array"):
        load_report_json(path)


def test_rejects_oversized_report(tmp_path: Path) -> None:
    path = tmp_path / "large.json"
    path.write_bytes(b" " * (MAX_REPORT_BYTES + 1))
    with pytest.raises(ValueError, match="exceeds"):
        load_report_json(path)


def test_verifies_assessment_artifact_hashes_and_detects_changes(tmp_path: Path) -> None:
    trace = tmp_path / "events.jsonl"
    trace.write_text('{"event":"run"}\n', encoding="utf-8")
    digest = sha256(trace.read_bytes()).hexdigest()
    report = tmp_path / "assessment.json"
    report.write_text(json.dumps({
        "artifacts": {"trace": str(trace)},
        "trace_sha256": digest,
    }), encoding="utf-8")

    verified = verify_assessment_artifact_hashes(report)
    assert verified["status"] == "verified"
    assert verified["checks"][0]["status"] == "verified"

    trace.write_text('{"event":"changed"}\n', encoding="utf-8")
    changed = verify_assessment_artifact_hashes(report)
    assert changed["status"] == "failed"
    assert changed["checks"][0]["status"] == "mismatch"


def test_verifier_rejects_linked_artifacts_outside_report_folder(tmp_path: Path) -> None:
    report_dir = tmp_path / "report"
    report_dir.mkdir()
    external = tmp_path / "external.jsonl"
    external.write_text("external", encoding="utf-8")
    report = report_dir / "assessment.json"
    report.write_text(json.dumps({
        "artifacts": {"trace": str(external)},
        "trace_sha256": sha256(external.read_bytes()).hexdigest(),
    }), encoding="utf-8")

    result = verify_assessment_artifact_hashes(report)
    assert result["status"] == "failed"
    assert result["checks"][0]["status"] == "outside_source_directory"
