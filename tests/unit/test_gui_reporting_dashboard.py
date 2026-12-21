"""Headless tests of reporting dashboard actions."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from uds_security_platform.gui.reporting_dashboard_tab import ReportingDashboardTab


def test_dashboard_exports_only_selected_formats(monkeypatch: pytest.MonkeyPatch) -> None:
    exporter = Mock(return_value=[SimpleNamespace(format_name="pdf", output_path="report.pdf")])
    monkeypatch.setattr("uds_security_platform.gui.reporting_dashboard_tab.export_report", exporter)
    view = SimpleNamespace(
        _source=Mock(get=Mock(return_value="source.json")),
        _output=Mock(get=Mock(return_value="output")),
        _formats={"json": Mock(get=Mock(return_value=False)), "pdf": Mock(get=Mock(return_value=True))},
        _status=Mock(),
        _set_output=Mock(),
        _show_error=Mock(),
    )
    ReportingDashboardTab._export(view)
    exporter.assert_called_once_with(Path("source.json"), Path("output"), ["pdf"])
    view._set_output.assert_called_once_with("pdf: report.pdf")
    view._show_error.assert_not_called()


def test_dashboard_displays_export_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "uds_security_platform.gui.reporting_dashboard_tab.export_report",
        Mock(side_effect=RuntimeError("PDF unavailable")),
    )
    view = SimpleNamespace(
        _source=Mock(get=Mock(return_value="source.json")),
        _output=Mock(get=Mock(return_value="output")),
        _formats={"pdf": Mock(get=Mock(return_value=True))},
        _show_error=Mock(),
    )
    ReportingDashboardTab._export(view)
    view._show_error.assert_called_once_with("RuntimeError: PDF unavailable")


def test_dashboard_compares_two_selected_reports(monkeypatch: pytest.MonkeyPatch) -> None:
    compare = Mock(return_value={"changes": [{"kind": "changed"}]})
    monkeypatch.setattr(
        "uds_security_platform.gui.reporting_dashboard_tab.compare_assessments", compare,
    )
    view = SimpleNamespace(
        _source=Mock(get=Mock(return_value="left.json")),
        _compare_source=Mock(get=Mock(return_value="right.json")),
        _status=Mock(),
        _set_output=Mock(),
        _show_error=Mock(),
    )
    ReportingDashboardTab._compare(view)
    compare.assert_called_once_with(Path("left.json"), Path("right.json"))
    assert '"changed"' in view._set_output.call_args.args[0]
    view._show_error.assert_not_called()
