"""ODX/PDX import and assessment wiring without connecting to hardware."""

from __future__ import annotations

import builtins
import copy
import json
import zipfile
from pathlib import Path
from unittest.mock import Mock
from xml.etree import ElementTree as ET

import pytest

from uds_security_platform.config.loader import ConfigLoader
from uds_security_platform.core.exceptions import ConfigurationError, ProtocolError
from uds_security_platform.integration.assessment import (
    AssessmentRunner,
    validate_assessment,
)
from uds_security_platform.protocol.uds.description import load_description

FIXTURE = Path(__file__).parents[1] / "fixtures" / "uds" / "read_subset.odx-d"


@pytest.fixture
def odx() -> Path:
    pytest.importorskip("odxtools")
    return FIXTURE


def test_read_requests_parameters_and_scaling(odx: Path) -> None:
    description = load_description(odx)
    assert description.variant == "TestECU"
    assert description.available_variants == ["TestECU"]
    assert description.services[0].did == 0x2001
    assert description.services[0].request_hex == "222001"
    assert description.communication_parameters == []
    assert any(
        "No communication parameters" in notice for notice in description.limitations
    )
    parameter = description.services[0].responses[0]["parameters"][-1]
    assert parameter["bit_length"] == 16
    assert parameter["byte_order"] == "big"
    assert parameter["linear"]["factor"] == 0.01
    assert description.decode(0x2001, b"\x62\x20\x01\x13\x88")["value"] == 50.0
    assert description.simulation_values([0x2001]) == {0x2001: b"\x00\x00"}


def test_pdx_and_odx_are_equivalent(odx: Path, tmp_path: Path) -> None:
    path = tmp_path / "test.pdx"
    with zipfile.ZipFile(path, "w") as archive:
        archive.write(odx, "nested/read_subset.odx-d")
    plain, packaged = load_description(odx), load_description(path)
    assert plain.services == packaged.services
    assert plain.source_sha256 != packaged.source_sha256
    assert not (tmp_path / "nested").exists()


@pytest.mark.parametrize(
    "response", [b"\x62\x20\x01", b"\x62\x20\x01\x00\x00\x00", b"\x62\x20\x02\x00\x00"]
)
def test_decode_rejects_bad_response(odx: Path, response: bytes) -> None:
    with pytest.raises(ProtocolError):
        load_description(odx).decode(0x2001, response)


def test_unknown_service_or_variant_is_explicit(odx: Path) -> None:
    with pytest.raises(ConfigurationError, match="variant"):
        load_description(odx, variant="OtherECU")
    with pytest.raises(ConfigurationError, match="unknown ODX services"):
        load_description(odx, services=["Read_Unknown"])


def test_multiple_variants_require_selection(odx: Path, tmp_path: Path) -> None:
    root = ET.parse(odx)
    variants = root.find(".//ECU-VARIANTS")
    second = copy.deepcopy(variants[0])
    for element in second.iter():
        for key in ("ID", "ID-REF"):
            if key in element.attrib:
                element.set(key, element.get(key) + ".SECOND")
    second.find("SHORT-NAME").text = "SecondECU"
    variants.append(second)
    path = tmp_path / "multiple.odx-d"
    root.write(path)
    with pytest.raises(ConfigurationError, match="select --odx-variant"):
        load_description(path)
    assert load_description(path, variant="SecondECU").variant == "SecondECU"


def test_state_changing_service_is_not_imported(odx: Path, tmp_path: Path) -> None:
    text = odx.read_text().replace(
        "<CODED-VALUE>34</CODED-VALUE>", "<CODED-VALUE>46</CODED-VALUE>"
    )
    path = tmp_path / "write.odx-d"
    path.write_text(text)
    with pytest.raises(ConfigurationError, match="no supported"):
        load_description(path)
    with pytest.raises(ConfigurationError, match="unsupported"):
        load_description(path, services=["Read_TestValue"])


def test_missing_optional_dependency_is_actionable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "file.odx-d"
    path.write_text("<ODX/>")
    original = builtins.__import__

    def importing(name: str, *args: object, **kwargs: object) -> object:
        if name == "odxtools":
            raise ImportError("not installed")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", importing)
    with pytest.raises(ConfigurationError, match="descriptions"):
        load_description(path)


def test_corrupt_pdx_and_invalid_xml_are_errors(odx: Path, tmp_path: Path) -> None:
    for name in ("broken.pdx", "broken.odx-d"):
        path = tmp_path / name
        path.write_text("invalid")
        with pytest.raises(ConfigurationError, match="cannot load"):
            load_description(path)


def test_archive_expansion_limit(
    odx: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "large.pdx"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("read.odx-d", odx.read_bytes())
    monkeypatch.setattr(
        "uds_security_platform.protocol.uds.description.MAX_ARCHIVE_BYTES", 1
    )
    with pytest.raises(ConfigurationError, match="expanded-size"):
        load_description(path)


def test_yaml_resolves_description_relative_to_yaml(odx: Path, tmp_path: Path) -> None:
    (tmp_path / "read.odx-d").write_bytes(odx.read_bytes())
    config_path = tmp_path / "settings.yaml"
    config_path.write_text(
        "description:\n  file: read.odx-d\nassessment:\n  valid_only: true\n"
    )
    config = ConfigLoader().load_app_config(config_path)
    assert config.assessment.dids == [0x2001]
    assert config.assessment.valid_only
    assert config.assessment.tx_id is None
    assert config.description.file == str((tmp_path / "read.odx-d").resolve())


def test_explicit_dids_must_exist_in_description(odx: Path, tmp_path: Path) -> None:
    path = tmp_path / "settings.yaml"
    path.write_text("assessment:\n  dids: [0xF190]\n")
    with pytest.raises(ConfigurationError, match="not in selected"):
        ConfigLoader().load_app_config(path, description_path=odx)


def test_file_driven_simulation_is_labeled_and_decoded(
    odx: Path, tmp_path: Path
) -> None:
    path = tmp_path / "settings.yaml"
    path.write_text(
        f"assessment:\n  max_cases: 2\n  valid_only: true\nreporting:\n  output_dir: {json.dumps(str(tmp_path / 'reports'))}\n"
    )
    config = ConfigLoader().load_app_config(path, description_path=odx)
    hardware = Mock(side_effect=AssertionError("hardware must not be opened"))
    result = AssessmentRunner(config, hardware).run("simulation")
    assert result["status"] == "completed"
    assert result["simulation"] is True
    assert result["description"]["variant"] == "TestECU"
    assert all(case["request_hex"] == "222001" for case in result["results"])
    assert result["results"][0]["metadata"]["decoded"]["value"] == 0.0
    hardware.assert_not_called()
    assert validate_assessment(Path(result["artifacts"]["json"]).parent)["valid"]


def test_cli_preview_generate_and_assess(
    odx: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from uds_security_platform.cli.main import main

    generated = tmp_path / "generated.yaml"
    output = tmp_path / "preview.json"
    monkeypatch.setattr(
        "sys.argv",
        [
            "uds-sec",
            "inspect-description",
            "--odx",
            str(odx),
            "--output",
            str(output),
            "--generate-config",
            str(generated),
        ],
    )
    assert main() == 0
    preview = json.loads(capsys.readouterr().out)
    assert preview["variant"] == "TestECU"
    assert output.exists()
    config = ConfigLoader().load_app_config(generated)
    assert config.assessment.dids == [0x2001]
    assert config.assessment.tx_id is None and config.assessment.rx_id is None
    assert config.assessment.valid_only
    assert config.assessment.max_cases == 1
    config.reporting.output_dir = str(tmp_path / "reports")
    ConfigLoader().dump_app_config(config, generated)
    monkeypatch.setattr(
        "sys.argv",
        ["uds-sec", "assess", "--mode", "simulation", "--config", str(generated)],
    )
    assert main() == 0
    result = json.loads(capsys.readouterr().out)
    assert result["results"][0]["request_hex"] == "222001"


def test_cli_refuses_overwrite(
    odx: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from uds_security_platform.cli.main import main

    output = tmp_path / "settings.yaml"
    output.write_text("keep this")
    monkeypatch.setattr(
        "sys.argv",
        [
            "uds-sec",
            "inspect-description",
            "--odx",
            str(odx),
            "--generate-config",
            str(output),
        ],
    )
    assert main() == 1
    assert "overwrite" in capsys.readouterr().err
    assert output.read_text() == "keep this"


def test_cli_sources_are_mutually_exclusive(monkeypatch: pytest.MonkeyPatch) -> None:
    from uds_security_platform.cli.main import main

    monkeypatch.setattr(
        "sys.argv",
        [
            "uds-sec",
            "inspect-description",
            "--odx",
            "one.odx-d",
            "--pdx",
            "two.pdx",
        ],
    )
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2


def test_duplicate_did_services_require_selection(odx: Path, tmp_path: Path) -> None:
    root = ET.parse(odx)
    services = root.find(".//DIAG-COMMS")
    duplicate = copy.deepcopy(services[0])
    duplicate.set("ID", "SERVICE.DUPLICATE")
    duplicate.find("SHORT-NAME").text = "Read_Duplicate"
    services.append(duplicate)
    path = tmp_path / "duplicate.odx-d"
    root.write(path)
    with pytest.raises(ConfigurationError, match="ambiguous services"):
        load_description(path)
    selected = load_description(path, services=["Read_Duplicate"])
    assert selected.services[0].name == "Read_Duplicate"


def test_dynamic_request_does_not_get_generated(odx: Path, tmp_path: Path) -> None:
    root = ET.parse(odx)
    parameter = root.find(".//REQUESTS/REQUEST/PARAMS")[1]
    parameter.set("{http://www.w3.org/2001/XMLSchema-instance}type", "VALUE")
    parameter.remove(parameter.find("CODED-VALUE"))
    parameter.remove(parameter.find("DIAG-CODED-TYPE"))
    ET.SubElement(parameter, "DOP-REF", {"ID-REF": "DOP.TEST"})
    path = tmp_path / "dynamic.odx-d"
    root.write(path)
    with pytest.raises(ConfigurationError, match="no supported"):
        load_description(path)


def test_cli_source_overrides_yaml_source_and_selectors(
    odx: Path, tmp_path: Path
) -> None:
    path = tmp_path / "settings.yaml"
    path.write_text(
        "description:\n  file: absent.pdx\n  variant: WrongVariant\n  services: [WrongService]\n"
    )
    config = ConfigLoader().load_app_config(path, description_path=odx)
    assert config.description.variant == "TestECU"
    assert config.description.services == []
    assert config.assessment.dids == [0x2001]


@pytest.mark.parametrize(
    "section",
    [
        "description: []",
        "description:\n  file: 123",
        "description:\n  services: text",
        "description:\n  variant: TestECU",
        "assessment:\n  valid_only: maybe",
    ],
)
def test_invalid_description_config_is_explicit(tmp_path: Path, section: str) -> None:
    path = tmp_path / "invalid.yaml"
    path.write_text(section)
    with pytest.raises(ConfigurationError):
        ConfigLoader().load_app_config(path)
