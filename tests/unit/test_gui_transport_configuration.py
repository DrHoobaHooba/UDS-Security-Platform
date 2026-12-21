"""Offline tests for the GUI transport profile editor."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from uds_security_platform.config.loader import ConfigLoader
from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import PlatformError
from uds_security_platform.gui.transport_configuration_tab import (
    TransportProfileDraft,
    build_transport_profile,
)
from uds_security_platform.transport.can.adapter import PythonCanTransport


def valid_draft() -> TransportProfileDraft:
    return TransportProfileDraft(
        interface="pcan",
        channel="PCAN_USBBUS2",
        bitrate="250000",
        request_timeout_ms="1500",
        p2_timeout_ms="50",
        p2_star_timeout_ms="5000",
        n_bs_timeout_ms="200",
        n_cr_timeout_ms="",
        tx_id="0x7E0",
        rx_id="0x7E8",
        is_extended_id=False,
        addressing_mode="normal",
        tx_address="",
        rx_address="",
    )


def test_build_profile_is_independent_and_round_trips_without_connecting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = AppConfig()
    config.assessment.tx_id = 0x7E0
    config.assessment.rx_id = 0x7E8

    def fail_connect(self: PythonCanTransport) -> None:
        raise AssertionError("profile editing must not connect")

    monkeypatch.setattr(PythonCanTransport, "connect", fail_connect)
    profile = build_transport_profile(config, valid_draft())
    assert profile.transport.channel == "PCAN_USBBUS2"
    assert profile.transport.bitrate == 250000
    assert profile.protocol.n_bs_timeout_ms == 200
    assert profile.protocol.n_cr_timeout_ms is None
    assert profile.assessment.tx_id == 0x7E0
    assert profile.assessment.rx_id == 0x7E8
    assert profile.assessment.addressing_mode == "normal"
    assert config.transport.channel == "PCAN_USBBUS1"
    assert config.protocol.n_bs_timeout_ms is None
    profile.assessment.dids.append(0x1234)
    assert 0x1234 not in config.assessment.dids

    path = tmp_path / "transport.yaml"
    ConfigLoader().dump_app_config(profile, path, overwrite=False)
    loaded = ConfigLoader().load_app_config(path)
    assert loaded.transport == profile.transport
    assert loaded.protocol == profile.protocol
    assert loaded.assessment.tx_id == profile.assessment.tx_id
    assert loaded.assessment.rx_id == profile.assessment.rx_id
    assert loaded.assessment.addressing_mode == profile.assessment.addressing_mode
    with pytest.raises(FileExistsError):
        ConfigLoader().dump_app_config(config, path, overwrite=False)
    assert ConfigLoader().load_app_config(path).transport == profile.transport


@pytest.mark.parametrize(
    "change",
    [
        {"interface": "invalid"},
        {"channel": "  "},
        {"bitrate": "0"},
        {"bitrate": "0x7A120"},
        {"request_timeout_ms": "-1"},
        {"p2_timeout_ms": ""},
        {"p2_star_timeout_ms": "2147483648"},
        {"n_bs_timeout_ms": "0"},
        {"n_cr_timeout_ms": "abc"},
        {"tx_id": "not-an-id"},
        {"rx_id": ""},
        {"is_extended_id": False, "tx_id": "0x18DA10F1"},
        {"addressing_mode": "extended"},
        {"addressing_mode": "normal", "tx_address": "0xF1", "rx_address": "0x10"},
        {"addressing_mode": "mixed"},
    ],
)
def test_rejects_invalid_draft_without_mutating_config(change: dict[str, str]) -> None:
    config = AppConfig()
    before = AppConfig()
    with pytest.raises((ValueError, PlatformError)):
        build_transport_profile(config, replace(valid_draft(), **change))
    assert config == before


def test_build_profile_supports_extended_and_mixed_iso_tp_addressing() -> None:
    config = AppConfig()
    draft = replace(
        valid_draft(),
        tx_id="0x18DA10F1",
        rx_id="0x18DAF110",
        is_extended_id=True,
        addressing_mode="mixed",
        tx_address="0xF1",
        rx_address="0x10",
    )

    profile = build_transport_profile(config, draft)

    assert profile.assessment.tx_id == 0x18DA10F1
    assert profile.assessment.rx_id == 0x18DAF110
    assert profile.assessment.is_extended_id
    assert profile.assessment.addressing_mode == "mixed"
    assert profile.assessment.tx_address == 0xF1
    assert profile.assessment.rx_address == 0x10
