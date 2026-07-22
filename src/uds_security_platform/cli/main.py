"""CLI entry point for UDS-Security-Platform.

Phase 1 provides argument scaffolding only; command handlers are placeholders.
"""

from __future__ import annotations

import argparse


def build_parser() -> argparse.ArgumentParser:
    """Create and return the root CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="uds-sec",
        description="UDS-Security-Platform command line interface",
    )
    parser.add_argument(
        "--config",
        type=str,
        default="config/defaults.yaml",
        help="Path to the YAML configuration file.",
    )
    parser.add_argument(
        "--log-level",
        type=str,
        default="INFO",
        help="Runtime log level override.",
    )
    parser.add_argument(
        "command",
        nargs="?",
        default="help",
        help="Top-level command placeholder.",
    )
    return parser


def main() -> int:
    """CLI main function.

    Returns:
        Process exit code.
    """
    parser = build_parser()
    _ = parser.parse_args()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
