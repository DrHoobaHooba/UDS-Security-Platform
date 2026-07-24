"""CLI entry point for UDS-Security-Platform.

Phase 1 provides argument scaffolding only; command handlers are placeholders.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from uds_security_platform.gui.app import run_gui
from uds_security_platform.integration.startup import StartupManager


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
        choices=["help", "gui", "startup-check", "init-config"],
        help="Top-level command.",
    )
    return parser


def main() -> int:
    """CLI main function.

    Returns:
        Process exit code.
    """
    parser = build_parser()
    args = parser.parse_args()

    manager = StartupManager()
    config_path = Path(args.config)

    if args.command == "init-config":
        manager.generate_default_config(config_path)
        return 0

    if args.command == "startup-check":
        manager.bootstrap(config_path)
        return 0

    if args.command == "gui":
        manager.bootstrap(config_path)
        return run_gui()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
