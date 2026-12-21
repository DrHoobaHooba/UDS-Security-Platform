# Plugin Architecture

The platform provides a registry-driven plugin system with lifecycle handling and compatibility validation.

## Core plugin modules

- src/uds_security_platform/plugins/base.py
	- BasePlugin
	- PluginMetadata
	- PluginContext
- src/uds_security_platform/plugins/interfaces.py
	- DiscoveryPlugin
	- AttackPlugin
	- ReporterPlugin
	- DecodingPlugin
	- SecurityAccessAlgorithmPlugin
- src/uds_security_platform/plugins/registry.py
	- dynamic loading from module or file
	- type-safe retrieval and typed execution wrappers
	- metadata and dependency checks
	- isolated execution and normalized PluginExecutionResult

## Built-in registered attack plugins

Configured in src/uds_security_platform/integration/plugin_registration.py:

- service_discovery.attack
- did_enumeration.attack
- security_access.attack
- uds_fuzzing.attack
- routine_control.attack
- ecu_fingerprinting.attack

## Registration flow

1. Startup creates PluginRegistry.
2. register_builtin_plugins reads plugins.enabled from config.
3. Unknown plugin ids are rejected.
4. Metadata compatibility and dependency rules are validated.

Installed packages may expose zero-argument plugin factories in the
`uds_security_platform.plugins` entry-point group. Startup loads only explicitly
named entries when both settings are configured:

```yaml
plugins:
  allow_external: true
  external_entry_points: ["my_plugin"]
```

Loading executes arbitrary installed Python code with the application's
permissions, including during startup; it is not sandboxed. Only allow trusted
packages. Missing or ambiguous entry-point names and duplicate plugin IDs
fail startup. Built-in IDs are reserved even when the corresponding built-in
plugin is disabled. The GUI inventory and launcher share the startup registry
and show configured external plugins; editing their allowlist remains a YAML
configuration operation.

The GUI Plugin Management tab shows plugin metadata, dependency errors
and launcher availability. It can save a new YAML profile with a
nonempty selection of enabled built-ins; it does not change the active session,
change the external allowlist or execute plugins. An empty `plugins.enabled` list
selects all built-ins; a non-empty list filters them. The launcher asks for
confirmation before executing an external plugin. Providing a simulated client
does not sandbox external code or enforce its case limits; trusted code can
independently access files, networks and hardware.

## Execution flow

1. Plugin validate(context)
2. Plugin setup(context)
3. Plugin operation execution
4. Plugin teardown(context)

Execution failures are captured in PluginExecutionResult and do not crash the process.

## Programmatic example

```python
import asyncio

from uds_security_platform.integration.startup import StartupManager
from uds_security_platform.plugins.base import PluginContext

manager = StartupManager()
state = manager.bootstrap("config/defaults.yaml")

registry = state.container.resolve("plugin_registry")

def request_sender(payload: bytes) -> bytes:
    return b"\x7F" + payload[:1] + b"\x11"

async def main() -> None:
    ctx = PluginContext(values={"request_sender": request_sender, "output_dir": "reports"})
    result = await registry.execute_attack_async("did_enumeration.attack", ctx)
    print(result.success)

asyncio.run(main())
```

## Async UDS fuzzing campaigns

`uds_fuzzing.attack` version 1.1 uses `AsyncCampaignRunner` with canonical
`Campaign`, `FuzzCase`, `FuzzResult` and `CampaignManager` records. It reuses the
legacy service/subfunction/payload/sequence generators for configuration and seed
compatibility, but no longer invokes their `fuzz()` execution or async-to-sync
loop/thread bridges. Standalone legacy fuzzer classes are unchanged.

Use `await plugin.execute_async(context)` or
`await registry.execute_attack_async("uds_fuzzing.attack", context)`.
The registry awaits the plugin's loop-native entrypoint; that entrypoint owns its
validate/setup/teardown lifecycle. `execute_async` is required by `AttackPlugin`;
sync-only attack plugins cannot be instantiated or silently moved to another
loop.
Ordinary failures use the registry's `PluginExecutionResult` envelope.
`asyncio.CancelledError` propagates after partial campaign/report persistence.

### Transport injection and authorization

Supply exactly one:

- `ecu_client`: an already connected `ECUClient` using `IsoTpTransportAdapter`,
  created and used on the current event loop. Set `mode` explicitly to
  `simulation` or `hardware`. The plugin does not connect, disconnect, open
  sessions, unlock security or send background traffic. The caller must close
  the client in its own `finally` block.
- `request_sender`: a legacy callable taking request bytes and returning bytes,
  `None`, or an awaitable of either. Async callbacks run on the calling loop.
  Synchronous callbacks execute off-loop; cancellation waits for active blocking
  I/O to finish. Their internal retransmissions/transport cannot be verified.
  Without `mode`, reports label them `external_unverified`; a supplied mode is
  only the caller's declaration, not independently established provenance.

Client-backed hardware execution additionally requires context values
`authorize_active=True` and a non-empty `allowed_service_ids` list of approved
request SIDs (0 through 0xBF). Every generated case in the capped plan is checked
against that allowlist **before the first send**; a violation rejects the run
without transmitting. Hardware mode rejects arbitrary callback injection.
These are low-level fuzzing service gates, not DID/routine/access-policy profiles,
and do not certify target isolation. Broad fuzzing can change ECU state.
The read-only `assess` CLI remains separate and unchanged.

The registry's synchronous attack execution entrypoint has been removed. Attack
plugins must implement `execute_async(context)` and are dispatched with
`execute_attack_async`; connected clients stay on their owning event loop.
Legacy synchronous execution/report implementations have been removed from
Service Discovery and ECU Fingerprinting. The latter now records configured
requests and responses in canonical campaign reports; it no longer infers a
fingerprint profile or bootloader verdict. Security Access also no longer
exposes its direct synchronous campaign, reporting, key-plugin selection or
seed-store-resume API. Its registered async path accepts explicit seed-capture
or caller-supplied request plans only; it does not calculate keys, unlock
security or replay requests. The standalone low-level attack engine remains a
separate API and is not dispatched through the plugin registry. DID Enumeration
also uses only the canonical async path; its legacy resume and multithreaded
scanning options have been removed. Routine Control now also uses only the
canonical async path; its separate findings and capture files are no longer
produced by the registered plugin. UDS Fuzzing also requires its async
entrypoint; the plugin no longer offers a synchronous wrapper. Standalone
legacy fuzzer classes remain separate from registered plugin execution.

### Limits and execution semantics

`UDSFuzzingConfig` adds:

| Field | Default | Meaning |
|---|---:|---|
| `max_cases` | 1000 | Maximum ordered cases; accepted range 1 through 10000 |
| `timeout_per_case_ms` | 5000 | Finite positive full-exchange timeout |
| `max_duration_s` | 300 | Finite positive overall execution budget |
| `inter_request_delay_ms` | 0 | Finite non-negative delay between cases |

Payload iterations must be between 1 and `max_cases`; mutation rounds are bounded
to 1 through 100. Input corpus/sequence payloads are bytes, at most 4095 bytes each.
Case limits can truncate a sequence: no automatic session restoration, retry,
reset, unlock, sequence restart or exact ECU-state continuation is performed.
Input generation/setup and blocked driver calls are not hard-real-time bounded.

Every case is sent at most once by the runner. Transaction-backed exchanges
consume NRC 0x78 responses until a final result without resending; unexpected
silence times out. `None` for suppressed positive silence is accepted only from a
transaction-backed exchange and a recognized suppressible request. For callbacks,
silence or an unfinished NRC 0x78 is inconclusive, not success.
NRCs remain observations (`unsupported`, `conditional`, or `rejected`).
Timeouts, correlation/protocol errors, transport faults and unknown silence stop
further sends and finish inconclusively. Unexpected sender exceptions finish as
failed. Locally rejected inputs are recorded as `input_error`; remaining inputs
may run, but the campaign cannot finish completed.
Locally rejected inputs are excluded from request coverage.
Reserved/out-of-range SIDs refused by the transaction layer are not forced onto
the wire. Host scheduling/driver calls may exceed deadlines while cancellation
drains I/O.

### Persistence and report compatibility

Each run saves canonical `campaigns/<campaign-id>.json` and an append-only
`campaigns/<campaign-id>.events.jsonl` under the plugin output directory. Completed
case results are flushed to JSONL as they finish; the in-progress JSON snapshot
keeps coverage/corpus/lifecycle state without duplicating the full result array.
Terminal snapshots include the complete results for compatibility. Exceptions
and timeouts do not become crash evidence. `PluginResult.success` means the
campaign completed its capped plan, not that the ECU is secure or every request
was accepted.

Existing configurable report/result/corpus filenames and JSON/HTML reports remain
available. Report schema version 2 adds campaign ID/status, full configuration,
sender kind, mode, coverage, errors and canonical result fields.
Legacy `negative_response_code`, `is_crash`, `crash_reason` and summary `crashes`
keys remain for readers; crash flags/counts are false/zero with
`crash_assessment: not_performed`, not a claim that the target never crashed.
Compatibility report filenames are overwritten on later runs as before; unique
canonical campaign files preserve earlier runs. Corpus seeds retain the legacy
`{"seeds": ["HEX", ...]}` shape. A cancelled active case is not represented as a
completed result; prior results remain in the cancelled campaign.
Storage/report failures raise explicitly rather than returning success.
Plugin reports do not supply the assessment CLI's wire trace, health checks or
hash-linked artifact validation.

### Simulation campaign continuation

`AsyncCampaignRunner.resume(...)` can continue a paused or cancelled simulation
campaign when the caller provides the exact original capped case plan and an
async `restore` callback that returns strict `True`. The canonical campaign stores
a digest of the plan and an in-flight case marker written before each exchange.
Completed cases are skipped. The runner refuses a changed plan, duplicate or
mismatched results, and any unresolved in-flight request because it may already
have reached the target. Hardware continuation is not enabled.

The callback is responsible for restoring the simulator to an appropriate test
state; a `True` result is the caller's assertion, not independent state
attestation. This does not claim exact ECU-state continuation or authorize hidden
reset/unlock/recovery operations.

## Additional native async plugins

All registered attack plugins now implement `execute_async(context)` and may be
awaited through `registry.execute_attack_async(...)`. They reuse the fuzzing
runtime's client injection, mode/authorization preflight, single-send policy,
bounded execution, cancellation, canonical persistence and JSON/HTML reports.
No connected client is moved to another event loop.

The desktop plugin launcher currently runs enabled async attack plugins against
the built-in simulated ECU only. It has no hardware mode; live CAN monitoring
and hardware plugin execution remain separate, deferred work.

| Plugin | Native async plan |
|---|---|
| `service_discovery.attack` | Configured service probes and ordered subfunction probes |
| `did_enumeration.attack` | Configured DID targets, sequential execution, registered decoding |
| `routine_control.attack` | Configured routine IDs/subfunctions/option records |
| `ecu_fingerprinting.attack` | Configured session, service and identifier probes, without heuristic identity/bootloader inference |
| `security_access.attack` | Explicit seed-capture scope or explicitly supplied 0x27 request bytes |

This is a canonical-report execution contract. No registered attack plugin
offers synchronous execution. The standalone legacy fuzzer classes and
low-level Security Access engine remain separate APIs. Native plans do not load
legacy resume state or silently skip requests based on past target results.
DID decoder output is additionally returned as `data.decoded` and saved in a
campaign-linked `<report_basename>_decoded.json` artifact. Decoder/storage errors
are surfaced to the caller, not converted to successful decoded values.
DID targets are deduplicated and executed in ascending numerical order. In
canonical campaign results, NRC `0x13` is classified as conditional; this
records an invalid request format, not a successful request.

Native plans accept an optional context `execution_limits` mapping containing
`max_cases`, `timeout_per_case_ms`, `max_duration_s` and
`inter_request_delay_ms`. Defaults are the same as `UDSFuzzingConfig`.
The complete native plan must fit `max_cases`; otherwise validation fails before
sending rather than truncating configured routines/sequences silently.
Rates from plugin configuration are retained; an explicit delay cannot reduce
the configured rate-limit delay. Plans above 10000 cases require narrowing.

Example, using an already-connected simulated transaction client:

```python
from uds_security_platform.plugins import (
    DIDEnumerationAttackPlugin, DIDEnumerationConfig, PluginContext, PluginRegistry,
)

registry = PluginRegistry()
registry.register(DIDEnumerationAttackPlugin(DIDEnumerationConfig(
    use_common_dids=False,
    explicit_dids=[0xF190],
)))
result = await registry.execute_attack_async("did_enumeration.attack", PluginContext({
    "ecu_client": client,
    "mode": "simulation",
    "output_dir": r"reports\async-dids",
    "execution_limits": {"max_cases": 1, "timeout_per_case_ms": 1000},
}))
```

### Explicit SecurityAccess scope

Async SecurityAccess requires `security_scope` in the context:

- `"seed_capture"` uses the configured odd security levels and
  `seed_samples_per_level`. It records the actual returned bytes; it does not
  claim entropy, replay resistance or successful unlock.
- `"explicit_requests"` requires a nonempty `security_requests` list of complete
  `bytes` requests beginning with 0x27. Any keys are supplied by the caller, not
  generated or inferred by the native runtime.

The plugin configuration no longer exposes key-plugin, automatic unlock,
replay-count or seed-store-resume settings. The result includes a warning that
the plugin supports explicit requests only. The standalone low-level
`SecurityAccessAttackEngine` remains separate from the plugin registry.
Hardware native plans retain explicit authorization and service preflight. NRC
0x36 or 0x37 records the response, marks the campaign inconclusive and blocks
subsequent cases; no reset/session cycling or resend is used to work around an
ECU attempt limit.

## Ordered replay

```python
from pathlib import Path
from uds_security_platform.fuzzing import CampaignManager, replay_campaign

source_store = CampaignManager(Path(r"reports\previous-run\campaigns"))
source = source_store.get_campaign(source_campaign_id)
if source is None:
    raise ValueError("Source campaign not found")
replayed = await replay_campaign(
    source, CampaignManager(Path(r"reports\replays")), client.exchange,
    mode="simulation", max_cases=1000, timeout_s=1.0, max_duration_s=60.0,
    suppression_aware=True,  # Only for a transaction-backed exchange.
)
```

Optional `case_ids` selects recorded cases, but replay preserves their original
order regardless of selection-list order. Unknown IDs and plans exceeding
`max_cases` fail before sending. Source data is not modified; each new result
retains `source_campaign_id`, `source_case_id`, source order and original request
bytes. Replays use canonical persistence, response classification and stop policy.
`suppression_aware=True` must only be used with a transaction-backed exchange;
an arbitrary callback's unexplained silence is not proof of suppression.

Hardware execution additionally requires `authorize_active=True` and
`approved_requests=[...]`, covering **every original request byte-for-byte**.
Service-level approval alone is insufficient. Neither the mode declaration nor
the supplied exchange can independently prove bench isolation.
No session reset, background TesterPresent, security unlock, state restoration
or retry is added by replay itself. The caller owns client lifecycle.

## Simulation campaign continuation

`AsyncCampaignRunner.resume(...)` can continue a paused or cancelled simulation
campaign when the caller provides the exact original capped case plan and an
async `restore` callback that returns strict `True`. The canonical campaign stores
a digest of the plan and an in-flight case marker written before each exchange.
Completed cases are skipped. The runner refuses a changed plan, duplicate or
mismatched results, and any unresolved in-flight request because it may already
have reached the target. Hardware continuation is not enabled.

The callback is responsible for restoring the simulator to an appropriate test
state; `True` is the caller's assertion, not independent state attestation. This
does not claim exact ECU-state continuation or authorize hidden reset/unlock
operations.

## Sequence failure minimization

`SequenceMinimizer` removes contiguous chunks while preserving remaining request
order. It operates against a caller-supplied async oracle returning a strict bool,
not a heuristic assumption that timeout means crash.

An entirely offline oracle example:

```python
from pathlib import Path
from uds_security_platform.fuzzing import SequenceMinimizer

async def reproduces(sequence: tuple[bytes, ...]) -> bool:
    return b"\x22\x20\x02" in sequence

result = await SequenceMinimizer(
    reproduces, max_attempts=64, max_duration_s=60.0,
).minimize(
    [b"\x22\x20\x01", b"\x22\x20\x02", b"\x22\x20\x03"],
    output=Path(r"reports\minimization.json"),
    mode="simulation",
)
```

The original sequence must reproduce twice before reduction. Two final trials
confirm the returned candidate; intermediate candidates are not all independently
confirmed. Attempt/time budgets bound trials, and JSON retains original bytes,
candidate bytes, trial outcomes, attempt count, mode and final status.
Possible statuses include `reduced`, `unchanged`, `not_reproducible`, `unstable`,
`budget_exhausted`, `cancelled` and `failed`. A reduced result is not a proof of
global minimality, especially if attempts were exhausted.
Cancellation/failure persists partial trials and propagates; budget exhaustion
returns an unconfirmed outcome. Output parent directories must already exist.

Pass an async `restore` callback to restore the trial environment before every
oracle invocation. It must return strict `True`; a failed or unconfirmed restore
stops minimization. The callback owns any simulator/bench setup and cancellation
draining; the library does not automatically reset the ECU, restart sessions or
generate keys. `granularity="bytes"` enables bounded byte-chunk deletion in
simulation only. Hardware sequence minimization requires explicit active
authorization, an exact original-request allowlist and the restore callback;
generated byte-level hardware requests are not supported. These are API
workflows, not a new live CLI command.
