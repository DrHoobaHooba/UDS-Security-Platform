"""CLI entry point for UDS-Security-Platform."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from uds_security_platform.config.loader import ConfigLoader
from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import PlatformError
from uds_security_platform.gui.app import run_gui
from uds_security_platform.integration.assessment import (
    AssessmentRunner,
    validate_assessment,
)
from uds_security_platform.integration.startup import StartupManager
from uds_security_platform.protocol.uds.description import load_description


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
        choices=[
            "help",
            "gui",
            "startup-check",
            "init-config",
            "assess",
            "observe",
            "validate-artifacts",
            "inspect-description",
        ],
        help="Top-level command.",
    )
    parser.add_argument(
        "--mode",
        choices=["simulation", "hardware"],
        help="Required for assess/observe.",
    )
    parser.add_argument(
        "--authorize-active",
        action="store_true",
        help="Confirm authorization for read-only active tests on an isolated bench.",
    )
    parser.add_argument(
        "--observe-seconds",
        type=float,
        default=1.0,
        help="Passive observation duration (0..60].",
    )
    parser.add_argument(
        "--artifact-dir", type=Path, help="Assessment directory for offline validation."
    )
    sources = parser.add_mutually_exclusive_group()
    sources.add_argument(
        "--odx",
        type=Path,
        help="ODX/ODX-D description path (relative to current directory).",
    )
    sources.add_argument(
        "--pdx", type=Path, help="PDX description path (relative to current directory)."
    )
    parser.add_argument("--odx-variant", help="Exact diagnostic variant name.")
    parser.add_argument(
        "--service",
        action="append",
        help="Select a read service by exact name; repeatable.",
    )
    parser.add_argument(
        "--valid-only",
        action="store_true",
        help="Send valid reads only, without length mutations.",
    )
    parser.add_argument(
        "--preview",
        action="store_true",
        help="Preview the assess request plan without connecting or writing artifacts.",
    )
    parser.add_argument(
        "--receive-dispatch", action="store_true",
        help="Opt in to continuous sole-reader dispatch during active assessments; sends no extra probes.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Write offline description preview JSON (new file only).",
    )
    parser.add_argument(
        "--generate-config",
        type=Path,
        help="Generate read-only YAML with hardware IDs unset (new file only).",
    )
    return parser


def main() -> int:
    """CLI main function.

    Returns:
        Process exit code.
    """
    parser = build_parser()
    args = parser.parse_args()

    if args.preview and args.command != "assess":
        parser.error("--preview requires assess")

    if args.command == "help":
        parser.print_help()
        return 0

    manager = StartupManager()
    config_path = Path(args.config)
    source = args.odx or args.pdx

    if args.command == "inspect-description":
        try:
            if source is not None:
                description = load_description(
                    source, variant=args.odx_variant, services=args.service
                )
            else:
                config = ConfigLoader().load_app_config(
                    config_path,
                    variant=args.odx_variant,
                    services=args.service,
                )
                if config.description.file is None:
                    raise ValueError("specify --odx/--pdx or description.file in YAML")
                description = load_description(
                    Path(config.description.file),
                    variant=config.description.variant,
                    services=config.description.services,
                )
            for destination in (args.output, args.generate_config):
                if destination is not None and destination.exists():
                    raise ValueError(
                        f"refusing to overwrite existing file: {destination}"
                    )
            if (
                args.output is not None
                and args.generate_config is not None
                and args.output.resolve() == args.generate_config.resolve()
            ):
                raise ValueError(
                    "--output and --generate-config must be different files"
                )
            preview = description.to_dict()
            if args.generate_config is not None:
                generated = AppConfig()
                source_path = Path(description.source)
                config_directory = args.generate_config.parent.resolve()
                generated.description.file = (
                    os.path.relpath(source_path, config_directory)
                    if source_path.anchor.casefold()
                    == config_directory.anchor.casefold()
                    else description.source
                )
                generated.description.variant = description.variant
                generated.description.services = [
                    service.name for service in description.services
                ]
                generated.assessment.dids = [
                    service.did for service in description.services
                ]
                generated.assessment.max_cases = len(description.services)
                generated.assessment.valid_only = True
                ConfigLoader().dump_app_config(
                    generated, args.generate_config, overwrite=False
                )
                preview["generated_config"] = str(args.generate_config)
                preview["generated_config_notice"] = (
                    "Hardware IDs are unset. Bitrate, timing and identifier format are platform defaults, "
                    "not values imported from the description; confirm these before hardware use."
                )
            if args.output is not None:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                with args.output.open("x", encoding="utf-8") as handle:
                    json.dump(preview, handle, indent=2)
            print(json.dumps(preview, indent=2))
            return 0
        except (PlatformError, OSError, ValueError) as exc:
            print(f"Description error: {exc}", file=sys.stderr)
            return 1

    if args.command == "validate-artifacts":
        if args.artifact_dir is None:
            parser.error("--artifact-dir is required")
        try:
            result = validate_assessment(args.artifact_dir)
        except (PlatformError, OSError, ValueError, KeyError) as exc:
            print(f"Artifact validation error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(result, indent=2))
        return 0

    if args.command in {"assess", "observe"}:
        if args.mode is None:
            parser.error("--mode simulation or --mode hardware is required")
        try:
            config = ConfigLoader().load_app_config(
                config_path,
                description_path=source,
                variant=args.odx_variant,
                services=args.service,
            )
            if args.valid_only:
                config.assessment.valid_only = True
            runner = AssessmentRunner(config, receive_dispatch=args.receive_dispatch)
            if args.preview:
                preview = runner.preview(args.mode, active_authorized=args.authorize_active)
                print(json.dumps(preview, indent=2))
                return 0
            summary = runner.run(
                args.mode,
                active_authorized=args.authorize_active,
                passive=args.command == "observe",
                observe_s=args.observe_seconds,
            )
        except (PlatformError, OSError, ValueError) as exc:
            print(f"Assessment error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(summary, indent=2))
        return {"completed": 0, "inconclusive": 2, "aborted": 130}.get(
            str(summary["status"]), 1
        )

    if args.command == "init-config":
        manager.generate_default_config(config_path)
        return 0

    if args.command == "startup-check":
        manager.bootstrap(config_path)
        return 0

    if args.command == "gui":
        state = manager.bootstrap(config_path)
        return run_gui(state.config)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
