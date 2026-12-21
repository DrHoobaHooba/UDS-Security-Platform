from __future__ import annotations

import pytest

from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import ConfigurationError
from uds_security_platform.gui.assessment_tab import _config_for_run


def test_gui_read_service_options_use_a_separate_run_config() -> None:
    config = AppConfig()
    config.access_profile.allowed_service_ids = [0x22, 0x19, 0x24]
    run_config = _config_for_run(
        config,
        read_dtc_information=True,
        read_scaling_data_by_identifier=True,
    )

    assert run_config is not config
    assert run_config.assessment.read_dtc_information
    assert run_config.assessment.read_scaling_data_by_identifier
    assert not config.assessment.read_dtc_information
    assert not config.assessment.read_scaling_data_by_identifier


@pytest.mark.parametrize(
    ("read_dtc", "read_scaling", "service"),
    [(True, False, "0x19"), (False, True, "0x24")],
)
def test_gui_rejects_optional_service_outside_profile(
    read_dtc: bool, read_scaling: bool, service: str,
) -> None:
    with pytest.raises(ConfigurationError, match=service):
        _config_for_run(
            AppConfig(),
            read_dtc_information=read_dtc,
            read_scaling_data_by_identifier=read_scaling,
        )


def test_gui_can_disable_preconfigured_disallowed_services() -> None:
    config = AppConfig()
    config.assessment.read_dtc_information = True
    config.assessment.read_scaling_data_by_identifier = True
    run_config = _config_for_run(
        config, read_dtc_information=False, read_scaling_data_by_identifier=False,
    )
    assert not run_config.assessment.read_dtc_information
    assert not run_config.assessment.read_scaling_data_by_identifier


def test_gui_memory_option_requires_permission_and_does_not_mutate_config() -> None:
    config = AppConfig()
    with pytest.raises(ConfigurationError, match="0x23"):
        _config_for_run(
            config, read_dtc_information=False,
            read_scaling_data_by_identifier=False, read_memory_by_address=True,
        )
    config.access_profile.allowed_service_ids.append(0x23)
    run_config = _config_for_run(
        config, read_dtc_information=False,
        read_scaling_data_by_identifier=False, read_memory_by_address=True,
    )
    assert run_config.assessment.read_memory_by_address
    assert not config.assessment.read_memory_by_address
