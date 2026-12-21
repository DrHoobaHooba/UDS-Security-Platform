"""Shared virtual-ECU runtime composition for offline GUI workflows."""

from __future__ import annotations

from pathlib import Path

from uds_security_platform.client import ECUClient, IsoTpTransportAdapter
from uds_security_platform.config.models import AppConfig
from uds_security_platform.integration.simulation import (
    SimulatedEcuTransport,
    simulation_did_values,
)
from uds_security_platform.protocol.uds.description import load_description
from uds_security_platform.transport.models import IsoTpChannelConfig


def create_simulated_client(config: AppConfig) -> ECUClient:
    """Create an unconnected client backed only by the deterministic virtual ECU."""
    target = config.assessment
    addressing_mode = target.addressing_mode
    if addressing_mode is None:
        addressing_mode = "extended" if target.tx_address is not None else "normal"
    n_bs_timeout_s, n_cr_timeout_s = config.protocol.isotp_timeouts_s()
    channel = IsoTpChannelConfig(
        tx_id=target.tx_id if target.tx_id is not None else 0x7E0,
        rx_id=target.rx_id if target.rx_id is not None else 0x7E8,
        is_extended_id=target.is_extended_id,
        timeout_s=config.protocol.request_timeout_ms / 1000.0,
        tx_address=target.tx_address,
        rx_address=target.rx_address,
        addressing_mode=addressing_mode,
        n_bs_timeout_s=n_bs_timeout_s,
        n_cr_timeout_s=n_cr_timeout_s,
    )
    description = None
    if config.description.file:
        description = load_description(
            Path(config.description.file),
            variant=config.description.variant,
            services=config.description.services,
        )
    transport = SimulatedEcuTransport(
        channel,
        did_values=simulation_did_values(config, description),
        dtcs=config.simulation.decoded_dtcs(),
        scenarios=config.simulation.decoded_scenarios(),
        memory_regions=config.simulation.decoded_memory_regions(),
    )
    return ECUClient(transport=IsoTpTransportAdapter(
        transport,
        channel,
        p2_s=config.protocol.p2_timeout_ms / 1000.0,
        p2_star_s=config.protocol.p2_star_timeout_ms / 1000.0,
    ))


async def run_simulated_request(
    config: AppConfig, request: bytes,
) -> dict[str, str | None]:
    """Exchange one classic-CAN single-frame request with the virtual ECU."""
    return (await run_simulated_sequence(config, [request]))[0]


async def run_simulated_sequence(
    config: AppConfig, requests: list[bytes],
) -> list[dict[str, str | None]]:
    """Exchange up to 32 requests on one simulated connection."""
    if not isinstance(requests, list) or not 1 <= len(requests) <= 32:
        raise ValueError("sequence must contain 1..32 requests")
    address_bytes = int(config.assessment.tx_address is not None)
    for request in requests:
        if not isinstance(request, bytes) or not request:
            raise ValueError("request must be non-empty bytes")
        if len(request) > 7 - address_bytes:
            raise ValueError("simulation request must fit one classic-CAN ISO-TP frame")
    client = create_simulated_client(config)
    results: list[dict[str, str | None]] = []
    try:
        await client.connect()
        for request in requests:
            response = await client.exchange(request)
            if response is None:
                classification = "no_response"
            elif response and response[0] == 0x7F:
                classification = "negative_response"
            elif response and response[0] == (request[0] + 0x40) & 0xFF:
                classification = "positive_response"
            else:
                classification = "other_response"
            results.append({
                "request_hex": request.hex().upper(),
                "response_hex": None if response is None else response.hex().upper(),
                "classification": classification,
            })
    finally:
        await client.disconnect()
    return results
