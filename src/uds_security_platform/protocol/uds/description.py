"""Optional ODX/PDX import for explicit, read-only diagnostic profiles."""

from __future__ import annotations

import hashlib
import json
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING
from xml.etree.ElementTree import ParseError

from uds_security_platform.core.exceptions import ConfigurationError, ProtocolError

if TYPE_CHECKING:
    from odxtools.database import Database
    from odxtools.diaglayers.diaglayer import DiagLayer
    from odxtools.diagservice import DiagService
    from odxtools.parameters.parameter import Parameter


MAX_DESCRIPTION_BYTES = 32 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024


@dataclass(slots=True)
class ReadService:
    name: str
    did: int
    request_hex: str
    responses: list[dict[str, object]]


@dataclass
class UdsDescription:
    source: str
    source_sha256: str
    variant: str
    available_variants: list[str]
    services: list[ReadService]
    skipped_services: list[dict[str, str]]
    communication_parameters: list[dict[str, object]]
    limitations: list[str]
    _database: Database = field(repr=False)
    _services: dict[int, DiagService] = field(repr=False)

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "source_sha256": self.source_sha256,
            "variant": self.variant,
            "available_variants": self.available_variants,
            "services": [asdict(service) for service in self.services],
            "skipped_services": self.skipped_services,
            "communication_parameters": self.communication_parameters,
            "limitations": self.limitations,
        }

    def decode(self, did: int, response: bytes) -> dict[str, object]:
        """Decode a positive response using the selected service's ODX model."""
        from odxtools.exceptions import OdxError

        model = self._services.get(did)
        if model is None:
            raise ProtocolError(f"DID 0x{did:04X} is not in the selected description")
        try:
            sizes = [
                candidate.get_static_bit_length()
                for candidate in model.positive_responses
            ]
            if (
                sizes
                and all(size is not None for size in sizes)
                and len(response) * 8 not in sizes
            ):
                raise ProtocolError(
                    f"DID 0x{did:04X}: response length does not match ODX"
                )
            values = model.decode_message(response).param_dict
            # ODX values may contain bytes or nested dictionaries; export JSON only.
            return json.loads(json.dumps(values, default=_json_value, allow_nan=False))
        except (OdxError, ValueError, TypeError) as exc:
            raise ProtocolError(
                f"DID 0x{did:04X}: ODX response decode failed: {exc}"
            ) from exc

    def simulation_values(self, dids: list[int]) -> dict[int, bytes]:
        """Generate deterministic synthetic values, never claimed as ECU readings."""
        from odxtools.dataobjectproperty import DataObjectProperty
        from odxtools.exceptions import OdxError
        from odxtools.odxtypes import ParameterValue
        from odxtools.parameters.parameterwithdop import ParameterWithDOP

        values: dict[int, bytes] = {}
        for did in dids:
            model = self._services[did]
            if len(model.positive_responses) != 1:
                raise ConfigurationError(
                    f"{model.short_name}: simulation requires one positive response"
                )
            parameters: dict[str, ParameterValue] = {}
            for parameter in model.positive_responses[0].required_parameters:
                if not isinstance(parameter, ParameterWithDOP) or not isinstance(
                    parameter.dop, DataObjectProperty
                ):
                    raise ConfigurationError(
                        f"{model.short_name}: unsupported simulation parameter {parameter.short_name}"
                    )
                dop = parameter.dop
                if not dop.compu_method.is_valid_internal_value(0):
                    raise ConfigurationError(
                        f"{model.short_name}: simulation raw zero is outside the ODX domain"
                    )
                parameters[parameter.short_name] = (
                    dop.compu_method.convert_internal_to_physical(0)
                )
            try:
                request = bytes.fromhex(
                    next(
                        service.request_hex
                        for service in self.services
                        if service.did == did
                    )
                )
                response = bytes(
                    model.positive_responses[0].encode(request, **parameters)
                )
                self.decode(did, response)
            except OdxError as exc:
                raise ConfigurationError(
                    f"{model.short_name}: cannot generate simulated response: {exc}"
                ) from exc
            if not response.startswith(b"\x62" + did.to_bytes(2, "big")):
                raise ConfigurationError(
                    f"{model.short_name}: unexpected positive response prefix"
                )
            values[did] = response[3:]
        return values


def _json_value(value: object) -> str:
    if isinstance(value, (bytes, bytearray)):
        return value.hex().upper()
    raise TypeError(f"ODX value is not JSON serializable: {type(value).__name__}")


def _parameter(parameter: Parameter) -> dict[str, object]:
    from odxtools.compumethods.linearcompumethod import LinearCompuMethod
    from odxtools.dataobjectproperty import DataObjectProperty
    from odxtools.parameters.codedconstparameter import CodedConstParameter
    from odxtools.parameters.parameterwithdop import ParameterWithDOP
    from odxtools.standardlengthtype import StandardLengthType

    result: dict[str, object] = {
        "name": parameter.short_name,
        "type": parameter.parameter_type,
        "byte_position": parameter.byte_position,
        "bit_position": parameter.bit_position or 0,
        "bit_length": parameter.get_static_bit_length(),
    }
    if isinstance(parameter, CodedConstParameter):
        result["coded_value"] = parameter.coded_value
    if isinstance(parameter, ParameterWithDOP) and isinstance(
        parameter.dop, DataObjectProperty
    ):
        dop = parameter.dop
        result["data_type"] = dop.diag_coded_type.base_data_type.value
        result["unit"] = dop.unit.short_name if dop.unit is not None else None
        result["conversion"] = dop.compu_method.category.value
        if isinstance(dop.diag_coded_type, StandardLengthType):
            result["byte_order"] = (
                "big" if dop.diag_coded_type.is_highlow_byte_order else "little"
            )
        if isinstance(dop.compu_method, LinearCompuMethod):
            segment = dop.compu_method.segment
            result["linear"] = {
                "offset": segment.offset,
                "factor": segment.factor,
                "denominator": segment.denominator,
            }
    return result


def load_description(
    path: Path, *, variant: str | None = None, services: list[str] | None = None
) -> UdsDescription:
    """Resolve ODX models in strict mode; never extract PDX members to disk."""
    path = path.resolve()
    if path.suffix.lower() not in {".odx", ".odx-d", ".pdx"}:
        raise ConfigurationError("description must be an .odx, .odx-d or .pdx file")
    if not path.is_file():
        raise ConfigurationError(f"description file not found: {path}")
    if path.stat().st_size > MAX_DESCRIPTION_BYTES:
        raise ConfigurationError("description exceeds 32 MiB input limit")
    try:
        import odxtools
        import odxtools.exceptions
        from odxtools.diaglayers.hierarchyelement import HierarchyElement
        from odxtools.exceptions import OdxError
        from odxtools.parameters.codedconstparameter import CodedConstParameter
    except ImportError as exc:
        raise ConfigurationError(
            "ODX/PDX import requires: pip install -e .[descriptions]"
        ) from exc
    if not odxtools.exceptions.strict_mode:
        raise ConfigurationError("ODX import requires odxtools strict mode")
    try:
        if path.suffix.lower() == ".pdx":
            with zipfile.ZipFile(path) as archive:
                members = archive.infolist()
                if (
                    len(members) > 1024
                    or sum(member.file_size for member in members) > MAX_ARCHIVE_BYTES
                ):
                    raise ConfigurationError(
                        "PDX exceeds member-count or expanded-size limit"
                    )
        database = odxtools.load_file(path)
        layers: list[DiagLayer] = (
            list(database.ecus) if database.ecus else list(database.diag_layers)
        )
        names = [layer.short_name for layer in layers]
        if not names:
            raise ConfigurationError("description contains no diagnostic variants")
        if variant is None and len(layers) != 1:
            raise ConfigurationError(f"select --odx-variant from: {', '.join(names)}")
        matches = [
            layer for layer in layers if variant is None or layer.short_name == variant
        ]
        if len(matches) != 1:
            raise ConfigurationError(
                f"unknown or ambiguous variant {variant!r}; available: {', '.join(names)}"
            )
        layer = matches[0]
        if not isinstance(layer, HierarchyElement):
            raise ConfigurationError(
                "selected diagnostic layer does not define an ECU/protocol hierarchy"
            )
        selected = set(services or [])
        unknown = selected - {service.short_name for service in layer.services}
        if unknown:
            raise ConfigurationError(
                f"unknown ODX services: {', '.join(sorted(unknown))}"
            )
        reads: list[ReadService] = []
        models: dict[int, DiagService] = {}
        skipped: list[dict[str, str]] = []
        for service in layer.services:
            if selected and service.short_name not in selected:
                continue
            request = service.request
            if (
                request is None
                or not request.parameters
                or any(
                    not isinstance(parameter, CodedConstParameter)
                    for parameter in request.parameters
                )
            ):
                skipped.append(
                    {
                        "name": service.short_name,
                        "reason": "request is not fully defined by coded constants",
                    }
                )
                continue
            encoded = bytes(service.encode_request())
            if len(encoded) != 3 or encoded[0] != 0x22:
                skipped.append(
                    {
                        "name": service.short_name,
                        "reason": "not a single-DID ReadDataByIdentifier request",
                    }
                )
                continue
            did = int.from_bytes(encoded[1:3], "big")
            if did in models:
                raise ConfigurationError(
                    f"ambiguous services for DID 0x{did:04X}; select --service explicitly"
                )
            if not service.positive_responses:
                skipped.append(
                    {
                        "name": service.short_name,
                        "reason": "no positive response description",
                    }
                )
                continue
            reads.append(
                ReadService(
                    name=service.short_name,
                    did=did,
                    request_hex=encoded.hex().upper(),
                    responses=[
                        {
                            "name": response.short_name,
                            "bit_length": response.get_static_bit_length(),
                            "parameters": [
                                _parameter(parameter)
                                for parameter in response.parameters
                            ],
                        }
                        for response in service.positive_responses
                    ],
                )
            )
            models[did] = service
        if selected & {item["name"] for item in skipped}:
            raise ConfigurationError(
                f"selected services are unsupported for read-only assessment: {skipped}"
            )
        if not reads:
            raise ConfigurationError(
                "description contains no supported constant single-DID read services"
            )
        if len(reads) > 256:
            raise ConfigurationError(
                "select at most 256 read services using --service or description.services"
            )
        communication: list[dict[str, object]] = [
            {
                "name": parameter.short_name,
                "value": parameter.value,
                "protocol": parameter.protocol_snref,
            }
            for parameter in layer.comparam_refs
        ]
        limitations = [
            "Description content is not proof of ECU identity, service availability, or permission to test.",
            "Only fully constant single-DID 0x22 requests become assessment inputs; other services are excluded.",
            "Communication parameters are preview metadata only; addresses, bitrate, addressing mode and timing require explicit confirmation.",
            "Simulation uses synthetic raw-zero values, not measurements or realistic ECU behavior.",
        ]
        if not communication:
            limitations.append(
                "No communication parameters are present: CAN IDs, identifier format, bitrate and timing cannot be obtained from this file."
            )
        return UdsDescription(
            source=str(path),
            source_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
            variant=layer.short_name,
            available_variants=names,
            services=reads,
            skipped_services=skipped,
            communication_parameters=communication,
            limitations=limitations,
            _database=database,
            _services=models,
        )
    except (OdxError, ParseError, zipfile.BadZipFile, ValueError, KeyError) as exc:
        raise ConfigurationError(f"cannot load description {path}: {exc}") from exc
