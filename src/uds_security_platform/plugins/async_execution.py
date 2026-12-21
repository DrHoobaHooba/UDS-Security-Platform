"""Compatibility adapters from plugin-specific plans to the shared async runtime."""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import replace

from uds_security_platform.core.models import PluginResult
from uds_security_platform.plugins.base import PluginContext, PluginMetadata
from uds_security_platform.plugins.uds_fuzzing import (
    UDSFuzzingAttackPlugin,
    UDSFuzzingConfig,
)


def checked_values(values: Sequence[int], maximum: int, name: str) -> list[int]:
    if len(values) > 10000 or any(type(value) is not int or not 0 <= value <= maximum for value in values):
        raise ValueError(f"{name} must contain at most 10000 integers in [0, {maximum}]")
    return list(values)


async def execute_request_plan(
    metadata: PluginMetadata, context: PluginContext, payloads: Sequence[bytes], *,
    output_dir: str, report_basename: str, requests_per_second: float = 0,
) -> PluginResult:
    """Reuse authorization, loop ownership, persistence and reports without a bridge.

    Native async plans use canonical campaign reports; plugin-specific legacy
    synchronous reports are not part of this execution path.
    """
    if not math.isfinite(requests_per_second) or requests_per_second < 0:
        raise ValueError("requests_per_second must be finite and non-negative")
    if len(payloads) > 10000:
        raise ValueError("async plan exceeds 10000 cases; narrow configured ranges")
    limits = context.values.get("execution_limits", {})
    if not isinstance(limits, dict):
        raise TypeError("execution_limits must be a mapping")
    allowed = {"max_cases", "timeout_per_case_ms", "max_duration_s", "inter_request_delay_ms"}
    if set(limits) - allowed:
        raise ValueError("unknown execution_limits keys")
    config = UDSFuzzingConfig(
        fuzzer_type="sequence", sequence_payloads=[list(payloads)], mutate_sequences=False,
        output_dir=output_dir, report_basename=report_basename,
        result_filename=f"{report_basename}_results.json",
        corpus_filename=f"{report_basename}_corpus.json",
        inter_request_delay_ms=1000 / requests_per_second if requests_per_second else 0,
    )
    for key, value in limits.items():
        if key == "inter_request_delay_ms":
            if not isinstance(value, (int, float)):
                raise TypeError("inter_request_delay_ms must be numeric")
            value = max(value, config.inter_request_delay_ms)
        setattr(config, key, value)
    if len(payloads) > config.max_cases:
        raise ValueError("async plan exceeds max_cases; explicitly narrow the plan or increase the limit")
    runtime = UDSFuzzingAttackPlugin(config)
    runtime.metadata = replace(metadata, capabilities=[*metadata.capabilities, "async-campaign-execution"])
    result = await runtime.execute_async(context)
    result.warnings.append(
        "Async entrypoint uses canonical campaign reports; no legacy resume, automatic recovery or inferred ECU state."
    )
    return result
