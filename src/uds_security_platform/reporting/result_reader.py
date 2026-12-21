"""Bounded read-only loading of JSON report artifacts."""

from __future__ import annotations

import json
import re
from hashlib import sha256
from pathlib import Path
from typing import Any

MAX_REPORT_BYTES = 5 * 1024 * 1024


def load_report_json(path: Path) -> dict[str, Any] | list[Any]:
    """Load a user-selected JSON report without modifying it."""
    with path.open("rb") as handle:
        raw = handle.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES:
        raise ValueError(f"report exceeds {MAX_REPORT_BYTES} bytes")
    try:
        document = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid UTF-8 JSON report: {exc}") from exc
    if not isinstance(document, (dict, list)):
        raise TypeError("report must be a JSON object or array")
    return document


def verify_assessment_artifact_hashes(path: Path) -> dict[str, Any]:
    """Compare declared assessment SHA-256 digests with local linked artifacts."""
    document = load_report_json(path)
    if not isinstance(document, dict):
        raise TypeError("assessment report must be a JSON object")

    artifacts = document.get("artifacts")
    artifacts = artifacts if isinstance(artifacts, dict) else {}
    links = (
        ("trace", artifacts.get("trace"), document.get("trace_sha256")),
        ("campaign", document.get("campaign_artifact"), document.get("campaign_sha256")),
        (
            "campaign_events",
            document.get("campaign_events_artifact"),
            document.get("campaign_events_sha256"),
        ),
    )
    source = path.resolve(strict=True)
    root = source.parent
    checks: list[dict[str, Any]] = []

    for name, artifact_value, expected in links:
        if artifact_value is None and expected is None:
            continue
        if not isinstance(artifact_value, str) or not artifact_value.strip():
            checks.append({"artifact": name, "status": "incomplete", "reason": "missing path"})
            continue
        if not isinstance(expected, str) or re.fullmatch(r"[0-9a-fA-F]{64}", expected) is None:
            checks.append({"artifact": name, "status": "invalid_digest"})
            continue

        artifact_path = Path(artifact_value)
        if not artifact_path.is_absolute():
            artifact_path = root / artifact_path
        resolved = artifact_path.resolve()
        try:
            resolved.relative_to(root)
        except ValueError:
            checks.append({"artifact": name, "status": "outside_source_directory"})
            continue
        if not resolved.is_file():
            checks.append({"artifact": name, "status": "missing"})
            continue

        digest = sha256()
        try:
            with resolved.open("rb") as handle:
                for chunk in iter(lambda: handle.read(65536), b""):
                    digest.update(chunk)
        except OSError as exc:
            checks.append({
                "artifact": name,
                "status": "unreadable",
                "reason": f"{type(exc).__name__}: {exc}",
            })
            continue
        actual = digest.hexdigest()
        checks.append({
            "artifact": name,
            "status": "verified" if actual == expected.lower() else "mismatch",
            "expected_sha256": expected.lower(),
            "actual_sha256": actual,
        })

    failures = {"invalid_digest", "outside_source_directory", "missing", "unreadable", "mismatch"}
    if any(item["status"] in failures for item in checks):
        status = "failed"
    elif any(item["status"] == "incomplete" for item in checks):
        status = "incomplete"
    elif checks:
        status = "verified"
    else:
        status = "unavailable"
    return {
        "status": status,
        "checks": checks,
        "limitation": "Digest matches detect content changes only; they do not prove source authenticity.",
    }
