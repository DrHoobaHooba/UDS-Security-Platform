"""Reporter implementation for ECU fingerprint profiles."""

from __future__ import annotations

from .base import ReportArtifact, ReporterInterface
from .engine import ReportEngine
from .schema import ReportDocument


class ECUFingerprintReporter(ReporterInterface):
    """Generate JSON, HTML, and Markdown reports for fingerprint results."""

    def __init__(self, output_dir: str, basename: str = "ecu_fingerprint_report") -> None:
        self._engine = ReportEngine(output_dir=output_dir, basename=basename)

    def generate(self, data: ReportDocument) -> list[ReportArtifact]:
        """Render report artifacts from normalized fingerprint document."""
        return self._engine.generate(data, formats=["json", "html", "markdown"])
