"""CLI entry point for launching the desktop GUI."""

from __future__ import annotations

from .app import run_gui


def main() -> int:
    """Run GUI entry point and return process exit code."""
    return run_gui()


if __name__ == "__main__":
    raise SystemExit(main())
