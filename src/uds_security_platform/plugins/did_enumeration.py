"""DID enumeration plugin for explicit UDS ReadDataByIdentifier plans."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from uds_security_platform.core.models import PluginResult
from uds_security_platform.plugins.base import PluginContext, PluginMetadata
from uds_security_platform.plugins.interfaces import AttackPlugin

DIDDecoder = Callable[[bytes], Any]


@dataclass(slots=True)
class DIDEnumerationConfig:
    """Configuration for an explicit DID-read campaign."""

    common_dids: list[int] = field(
        default_factory=lambda: [
            0xF186,
            0xF187,
            0xF189,
            0xF18A,
            0xF18B,
            0xF190,
            0xF191,
            0xF194,
            0xF195,
            0xF1A0,
        ]
    )
    use_common_dids: bool = True
    explicit_dids: list[int] = field(default_factory=list)
    custom_did_ranges: list[tuple[int, int]] = field(default_factory=list)
    requests_per_second: float = 0.0
    output_dir: str = "reports"
    report_basename: str = "did_enumeration_report"


def decode_ascii(data: bytes) -> str:
    """Decode bytes into printable ASCII text where possible."""
    return data.decode("ascii", errors="replace")


def decode_uint16_be(data: bytes) -> int:
    """Decode a big-endian uint16 value."""
    if len(data) < 2:
        raise ValueError("Need at least 2 bytes for uint16 decoding")
    return int.from_bytes(data[:2], byteorder="big")


class DIDEnumerationAttackPlugin(AttackPlugin):
    """Execute configured DID reads through the shared async campaign runtime."""

    metadata = PluginMetadata(
        plugin_id="did_enumeration.attack",
        version="1.0.0",
        capabilities=[
            "enumerate-common-dids",
            "enumerate-custom-did-ranges",
            "classify-did-responses",
            "decode-did-data",
            "sequential-campaign-execution",
            "campaign-linked-reports",
        ],
    )

    def __init__(
        self,
        config: DIDEnumerationConfig | None = None,
        did_decoders: dict[int, DIDDecoder] | None = None,
    ) -> None:
        self.config = config or DIDEnumerationConfig()
        self._did_decoders: dict[int, DIDDecoder] = {
            0xF186: decode_uint16_be,
            0xF190: decode_ascii,
            0xF191: decode_ascii,
        }
        if did_decoders:
            self._did_decoders.update(did_decoders)

    def register_decoder(self, did: int, decoder: DIDDecoder) -> None:
        """Register a decoder for a specific DID."""
        self._validate_did_value(did)
        if not callable(decoder):
            raise TypeError("decoder must be callable")
        self._did_decoders[did] = decoder

    async def execute_async(self, context: PluginContext) -> PluginResult:
        from .async_execution import checked_values, execute_request_plan

        dids = checked_values(self._build_did_targets(), 0xFFFF, "DIDs")
        result = await execute_request_plan(
            self.metadata,
            context,
            [b"\x22" + did.to_bytes(2, "big") for did in dids],
            output_dir=self.config.output_dir,
            report_basename=self.config.report_basename,
            requests_per_second=self.config.requests_per_second,
        )

        decoded = {}
        for item in result.data["report"]["campaign"]["results"]:
            did = int(item["request_hex"][2:6], 16)
            if item["status"] == "supported" and did in self._did_decoders:
                response = bytes.fromhex(item["response_hex"])
                decoded[f"0x{did:04X}"] = self._did_decoders[did](response[3:])

        result.data["decoded"] = decoded
        decoded_path = self._resolve_output_dir(context) / f"{self.config.report_basename}_decoded.json"
        decoded_path.write_text(
            json.dumps({
                "campaign_id": result.data["report"]["campaign"]["campaign_id"],
                "decoded": decoded,
            }, indent=2),
            encoding="utf-8",
        )
        result.data["artifacts"]["decoded"] = str(decoded_path)
        return result

    def validate(self, context: PluginContext) -> None:
        """Validate sender and configured DID ranges."""
        sender = context.values.get("request_sender")
        if sender is None:
            raise ValueError("PluginContext.values must include 'request_sender'")
        if not callable(sender):
            raise TypeError("PluginContext.values['request_sender'] must be callable")

        for did in self.config.common_dids if self.config.use_common_dids else []:
            self._validate_did_value(did)
        for did in self.config.explicit_dids:
            self._validate_did_value(did)
        for start, end in self.config.custom_did_ranges:
            self._validate_did_value(start)
            self._validate_did_value(end)
            if start > end:
                raise ValueError("custom_did_ranges entries must be (start <= end)")

    def setup(self, context: PluginContext) -> None:
        """Create the configured output directory."""
        self._resolve_output_dir(context).mkdir(parents=True, exist_ok=True)

    def teardown(self, context: PluginContext) -> None:
        """No-op teardown for stateless plugin execution."""

    def _build_did_targets(self) -> list[int]:
        from .async_execution import checked_values

        dids: set[int] = set()
        if self.config.use_common_dids:
            dids.update(checked_values(self.config.common_dids, 0xFFFF, "common DIDs"))
        dids.update(checked_values(self.config.explicit_dids, 0xFFFF, "explicit DIDs"))

        for start, end in self.config.custom_did_ranges:
            checked_values([start, end], 0xFFFF, "DID range")
            if start > end:
                raise ValueError("DID range must be ordered")
            if end - start + 1 > 10000:
                raise ValueError("DID range exceeds the 10000-case plan limit")
            dids.update(range(start, end + 1))

        return sorted(checked_values(list(dids), 0xFFFF, "DIDs"))

    @staticmethod
    def _validate_did_value(did: int) -> None:
        if type(did) is not int or not 0 <= did <= 0xFFFF:
            raise ValueError(f"Invalid DID value: {did}")

    def _resolve_output_dir(self, context: PluginContext) -> Path:
        override = context.values.get("output_dir")
        return Path(str(override or self.config.output_dir))
