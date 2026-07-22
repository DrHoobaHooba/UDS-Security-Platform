"""Reporting base classes and interfaces."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from .schema import ReportDocument


@dataclass(slots=True)
class ReportArtifact:
    """Represents a generated reporting artifact.

    Attributes:
        format_name: Output format name, such as json or html.
        output_path: Filesystem path for the generated artifact.
    """

    format_name: str
    output_path: str


class ReporterInterface(ABC):
    """Contract for report renderers/exporters."""

    @abstractmethod
    def generate(self, data: ReportDocument) -> list[ReportArtifact]:
        """Generate report artifacts from normalized campaign data."""
