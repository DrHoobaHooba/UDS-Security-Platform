"""CLI entry point for UDS-Security-Platform."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from dataclasses import asdict
from pathlib import Path

from uds_security_platform.client.doip_adapter import DoipTransportAdapter
from uds_security_platform.client.ecu_client import ECUClient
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
from uds_security_platform.transport.doip_tcp import DoipTcpTransport, discover_doip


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
            "doip-read",
            "doip-discover",
        ],
        help="Top-level command.",
    )
    parser.add_argument(
        "--mode",
        choices=["simulation", "hardware"],
        help="Required for assess/observe.",
    )
    parser.add_argument(
        "--assessment-transport", choices=["can", "doip"], default="can",
        help="Transport for assess (DoIP uses the doip section of the YAML config).",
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
    parser.add_argument("--doip-host", help="Explicit numeric IPv4 DoIP target or discovery destination.")
    parser.add_argument("--doip-port", type=int, default=13400, help="DoIP TCP/UDP port.")
    parser.add_argument("--doip-version", type=lambda value: int(value, 0), choices=[2, 3], default=2, help="DoIP protocol version.")
    parser.add_argument("--doip-tester", type=lambda value: int(value, 0), help="Tester logical address (e.g. 0x0E00).")
    parser.add_argument("--doip-target", type=lambda value: int(value, 0), help="ECU logical address (e.g. 0x1000).")
    parser.add_argument("--did", type=lambda value: int(value, 0), help="Approved DID for a single DoIP read.")
    parser.add_argument("--doip-timeout", type=float, default=5.0, help="DoIP operation deadline in seconds (0..30].")
    return parser


async def _doip_read(transport: DoipTcpTransport, did: int, timeout: float) -> bytes:
    client = ECUClient(transport=DoipTransportAdapter(transport, timeout_s=timeout))
    deadline = time.monotonic() + timeout
    try:
        await client.connect()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("DoIP read deadline exceeded during connection")
        response = await client.exchange(b"\x22" + did.to_bytes(2, "big"), remaining)
        if response is None:
            raise ValueError("DoIP read returned no response")
        return response
    finally:
        await client.disconnect()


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

    if args.command in {"doip-read", "doip-discover"}:
        if not args.authorize_active:
            parser.error("DoIP network operations require --authorize-active")
        if args.doip_host is None:
            parser.error("--doip-host is required")
        if args.command == "doip-read" and (
            args.doip_tester is None or args.doip_target is None or args.did is None
        ):
            parser.error("doip-read requires --doip-tester, --doip-target and --did")
        try:
            if args.command == "doip-discover":
                entities = discover_doip(
                    args.doip_host, enabled=True, port=args.doip_port,
                    timeout_s=args.doip_timeout, version=args.doip_version,
                )
                print(json.dumps({"entities": [asdict(item) for item in entities]}, indent=2))
                return 0
            config = ConfigLoader().load_app_config(config_path)
            if (
                not 0 <= args.did <= 0xFFFF
                or 0x22 not in config.access_profile.allowed_service_ids
                or args.did not in config.assessment.dids
                or (
                    config.access_profile.allowed_dids is not None
                    and args.did not in config.access_profile.allowed_dids
                )
            ):
                raise ValueError("DID or service 0x22 is not permitted by the assessment profile")
            if args.doip_timeout > min(config.assessment.max_duration_s, config.access_profile.max_duration_s):
                raise ValueError("DoIP timeout exceeds the assessment duration limit")
            transport = DoipTcpTransport(
                args.doip_host, args.doip_tester, args.doip_target, port=args.doip_port,
                version=args.doip_version,
                connect_timeout_s=args.doip_timeout,
                p2_s=config.protocol.p2_timeout_ms / 1000,
                p2_star_s=config.protocol.p2_star_timeout_ms / 1000,
            )
            response = asyncio.run(_doip_read(transport, args.did, args.doip_timeout))
            print(json.dumps({
                "request_hex": (b"\x22" + args.did.to_bytes(2, "big")).hex().upper(),
                "response_hex": response.hex().upper(),
                "classification": "negative_response" if response[0] == 0x7F else "positive_response",
            }, indent=2))
            return 2 if response[0] == 0x7F else 0
        except (PlatformError, OSError, ValueError) as exc:
            print(f"DoIP error: {exc}", file=sys.stderr)
            return 1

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
                preview = runner.preview(
                    args.mode, active_authorized=args.authorize_active,
                    transport=args.assessment_transport,
                )
                print(json.dumps(preview, indent=2))
                return 0
            summary = runner.run(
                args.mode,
                active_authorized=args.authorize_active,
                passive=args.command == "observe",
                observe_s=args.observe_seconds,
                transport=args.assessment_transport,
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
        return run_gui(state.config, state.container.resolve("plugin_registry"))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
