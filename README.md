# UDS Security Platform

A modular UDS (ISO-14229) security testing platform for CAN and ISO-TP workflows.

The project now includes integrated startup orchestration, dependency injection, built-in attack plugin registration, multi-format reporting, and a desktop GUI shell.

## Implemented capabilities

- Integrated startup workflow with configuration generation, validation, and dependency composition.
- Dependency injection container for core runtime services.
- Built-in plugin registration with compatibility and dependency checks.
- Attack plugins:
  - Service discovery
  - DID enumeration
  - SecurityAccess framework
  - UDS fuzzing framework
  - RoutineControl testing
  - ECU fingerprinting
- Centralized reporting engine supporting JSON, HTML, Markdown, CSV, and
  optional PDF exports.
- GUI shell with dark theme and extensible module tabs.
- Explicit simulation/hardware read-only assessment workflow with bounded cases,
  baseline/post-test checks, streamed TX/RX evidence and offline artifact validation.

## Read-only assessment milestone

Use only authorized, isolated benches. No hardware connection is made by the
simulation command:

```powershell
uds-sec assess --mode simulation --config .\config\defaults.yaml
```

The command prints the unique report directory and creates JSON, HTML and JSONL
wire evidence. Every artifact identifies simulation versus hardware. The simulator
implements DID `0xF190` and multi-frame responses; it is not a full ECU simulator.
Active assessments now execute through the async ECU client and transaction-backed
adapter, recording canonical campaign results and coverage alongside wire evidence.

### File-driven ODX/PDX workflow

Install the optional parser once:

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[descriptions]"
```

Like CASIC, select `--odx` or `--pdx` and, when needed, `--odx-variant`.
Unlike CASIC's metadata-only import, supported constant single-DID `0x22`
services drive this platform's request generation and positive-response decoding.
No other services are enabled by a description file.

Inspect and generate a new configuration without opening CAN:

```powershell
.\.venv\Scripts\uds-sec.exe inspect-description `
  --pdx .\reports\uds\scis_revg_read_subset.pdx `
  --generate-config .\config\my-read-profile.yaml `
  --output .\reports\my-description.json

.\.venv\Scripts\uds-sec.exe assess --mode simulation `
  --config .\config\my-read-profile.yaml
```

Generated files are never overwritten. The supplied SCIS RevG ODX-D/PDX represent
the same derived read-only subset: 60 services, starting with request `22 20 01`
(`Read_PACK_SOH_Q`). They are not an OEM ECU identity/communication description.
They contain **no CAN IDs, identifier format, bitrate or timing parameters**.
Generation therefore leaves hardware IDs null; other communication settings are
platform defaults, not values extracted from these files. Confirm and set every
communication setting before hardware use.

Generated profiles use `valid_only: true` and one case per imported DID. Simulation
uses synthetic raw-zero values transformed by the ODX definitions; it does not
establish that a real ECU supports the requests.

The preview includes service names, request bytes, response lengths, parameter
positions, types, byte order, units when present, and linear scaling. Assessment
reports preserve source/variant/hash and decoded physical values.
To select services, repeat `--service Read_PACK_SOH_Q` on `inspect-description`.
See [configuration](docs/CONFIGURATION.md) for YAML selection and precedence.

Observe PCAN without transmitting:

```powershell
uds-sec observe --mode hardware --observe-seconds 5 --config .\config\defaults.yaml
```

Passive mode requests the driver's passive state and blocks application sends.
Driver/hardware listen-only enforcement must be independently verified. Seeing
traffic does not establish target presence or health.

For active hardware assessments, configure `assessment.tx_id`, `assessment.rx_id`
and an approved DID allowlist first, then explicitly authorize the run:

```powershell
uds-sec assess --mode hardware --authorize-active --config .\config\defaults.yaml
uds-sec validate-artifacts --artifact-dir ".\reports\<run-id>"
```

The active workflow sends only ReadDataByIdentifier requests: valid requests and
bounded invalid-length variants unless `--valid-only` or `assessment.valid_only`
is enabled. There are no writes, resets, security-key attempts,
routine execution or automatic retries. Baseline requires the first configured DID
to respond positively. A timeout is not classified as an ECU crash.

Exit codes: `0` completed, `1` execution/configuration/validation failure, `2`
inconclusive assessment, `130` cancelled. Completed is not a security pass.
Use Ctrl+C to cancel; partial evidence and cleanup outcomes are retained.

Current scope is classic CAN with normal, extended and mixed ISO-TP addressing;
mixed mode requires 29-bit CAN identifiers. Address extension bytes are
configured separately from CAN identifier format.
DoIP generic-header framing and routing-activation and diagnostic payload
codecs are available as offline building blocks only; they do not connect to
DoIP devices, perform routing activation, or correlate diagnostic responses.
Capture observes one synchronous receive path, not an independent continuous
watchdog. Artifact validation checks hashes and consistency only, not replay
equivalence or authenticity. The optional read-only assessment profile can
restrict services/DIDs, case count and duration, and disable malformed-length
reads; bounded DTC (SID 0x19) and scaling-data (SID 0x24) reads are opt-in and
require profile permission. Case reports list optional queries omitted by budget.
The GUI's Plugin Management tab can save a new YAML profile with a selected
set of built-in plugins; it does not load external plugins or change the active
session. Transport Configuration can save CAN interface, channel, bitrate,
timing, target IDs and ISO-TP addressing edits to a new YAML profile without
connecting or changing the running GUI. Restart the GUI with the saved profile
to use it.
Simulation Profile can save synthetic DID/DTC data in a new YAML profile.
The assessment tab and `uds-sec assess --mode simulation --preview` show the
planned requests without opening a transport; the Reporting Dashboard can
compare two existing assessment reports by request and occurrence.
Reporting Dashboard can re-export an existing JSON report to JSON, HTML,
Markdown, CSV and optional PDF in a new output folder. For assessment reports
it can compare linked artifact hashes, but this does not prove authenticity.
Install `pip install -e ".[pdf]"` to enable PDF export.
The GUI includes the shared bounded assessment view, a simulation-only
async plugin launcher, a simulation-only UDS request console, and an explicitly
started PCAN passive monitor. The monitor displays received frames only, retains
up to 1000 rows and reports queue drops; it has not been hardware-qualified.
The results viewer opens local JSON reports up to 5 MiB without modifying or
integrity-verifying them.
Simulation campaign continuation requires the same case plan plus
a caller restoration callback; unresolved in-flight requests and live hardware
continuation are refused.

**Client compatibility change:** `ECUClient()` no longer silently creates a mock.
Inject a real adapter, or explicitly inject `MockTransportAdapter()` in tests.

### Async client and campaign execution

The CLI still uses the same commands and safety gates. Each active run additionally
writes `campaigns/<campaign-id>.json` and an append-only
`campaigns/<campaign-id>.events.jsonl` inside its report directory. Results stream
to JSONL after each case; the JSON snapshot omits duplicated result bodies while
running and is finalized with the full result list at the end.
The assessment summary includes its location, hash, status and coverage; offline
validation checks campaign consistency with the trace and assessment.
Coverage restores DIDs, routines, sessions, security levels and response counts,
not just service IDs. Coverage scores are not conformance measurements.

For applications, use `await AssessmentRunner(config).run_async("simulation")`
instead of calling its synchronous `run()` inside an existing event loop.
Cancellation drains in-flight transport I/O, closes the connection and returns an
aborted summary with persisted partial evidence. A blocked driver cannot be
forcibly interrupted, so cancellation is not instantaneous.

The client can also be used directly, for example entirely offline:

```python
from uds_security_platform.client import ECUClient, IsoTpTransportAdapter
from uds_security_platform.integration.simulation import SimulatedEcuTransport
from uds_security_platform.transport.models import IsoTpChannelConfig

async def read_simulated_ecu():
    channel = IsoTpChannelConfig(0x700, 0x708)
    peer = SimulatedEcuTransport(channel)
    client = ECUClient(transport=IsoTpTransportAdapter(peer, channel))
    await client.connect()
    try:
        return await client.exchange(b"\x22\xf1\x90", timeout_s=1.0)
    finally:
        await client.disconnect()
```

`exchange()` returns a positive response, a raw final NRC, or `None` for expected
suppressed silence. It sends once, including during NRC `0x78` processing.
The older `send_request_sync()` API still raises negative-response exceptions
and represents expected suppressed silence as `b""`. Transaction-backed client
calls never automatically resend, even when legacy `max_retries` is greater than
one; the adapter rejects explicit retry counts other than one.
Stopping the scheduler reports cancellation for queued/active work rather than
silently leaving callbacks unresolved.

Direct client access is a low-level API, not an authorization or service allowlist.
Use the assessment workflow for the bounded read-only hardware safeguards.
Standalone legacy fuzzer execution APIs and exact stateful campaign continuation
remain separate work.

### Async fuzzing plugin

The registered `uds_fuzzing.attack` plugin now uses canonical async campaigns for
service, subfunction, payload and sequence modes, reusing existing generators
without running their old synchronous execution loops.

For example, inside an async application with an already connected **simulated**
`client` from the example above:

```python
from uds_security_platform.plugins import (
    PluginContext, PluginRegistry, UDSFuzzingAttackPlugin, UDSFuzzingConfig,
)

registry = PluginRegistry()
registry.register(UDSFuzzingAttackPlugin(UDSFuzzingConfig(
    fuzzer_type="sequence",
    sequence_payloads=[[b"\x22\xf1\x90", b"\x3e\x80"]],
    mutate_sequences=False,
    max_cases=2,
    output_dir=r"reports\offline-fuzzing",
)))
result = await registry.execute_attack_async("uds_fuzzing.attack", PluginContext({
    "ecu_client": client,
    "mode": "simulation",
}))
```

The caller retains connection ownership. The plugin saves per-case campaign
snapshots, corpus and JSON/HTML reports, retaining partial results on cancellation.
Timeouts, malformed responses, transport failures and unfinished pending responses
stop the campaign inconclusively; none establishes an ECU crash.
Cancellation propagates after persistence, unlike the assessment's aborted-summary
return contract.

Synchronous `execute(context)` remains available for external `request_sender`
callbacks outside an event loop; inside a loop, await `execute_async(context)`.
Unspecified callback provenance is labeled `external_unverified`. Transaction-backed
hardware execution additionally requires explicit authorization and a service
allowlist; it is **not** the read-only assessment workflow.
See [plugin execution details](docs/PLUGINS.md#async-uds-fuzzing-campaigns).

### Session timing, receive dispatch and health

Successful DiagnosticSessionControl responses now update the transaction's
P2/P2* timers. P2* is decoded in **10 ms units**, session echoes are validated,
and failed close/TesterPresent operations are no longer treated as successful.
The configured session inactivity timeout is used, and default sessions do not
start background TesterPresent. Overall request deadlines still cap negotiated
response waits.

Opt in to continuous receive dispatch during a read-only assessment:

```powershell
.\.venv\Scripts\uds-sec.exe assess --mode simulation --receive-dispatch `
  --config .\config\scis-revg-read.yaml
```

This adds a sole CAN receive worker, bounded diagnostic queue and receive
telemetry; it sends **no additional requests**. Queue overflow/driver failure is
explicitly reported. Existing commands remain unchanged without the flag.
The receiver is shared transport observation, not an independent hardware watchdog.

For explicitly approved periodic health reads in an async application:

```python
from uds_security_platform.client import HealthMonitor

# Construct the client with IsoTpTransportAdapter(..., receive_dispatch=True).
monitor = HealthMonitor(
    client, did=0xF190, approved_dids=[0xF190], mode="simulation",
    interval_s=1.0, max_checks=10,
)
await monitor.start()
try:
    await monitor.wait()
    print(monitor.snapshot())
finally:
    await monitor.stop()  # Stop before disconnecting the caller-owned client.
```

Health checks share transaction serialization and can interleave with other
requests; enable them only when those extra reads are acceptable to the test plan.
NRC rejection is distinct from silence, bus activity is not target health,
and repeated communication failures are **not** reported as confirmed ECU crashes.
Hardware monitoring requires explicit active authorization and an approved DID.

### Replay, minimization and additional async plugins

`replay_campaign()` reconstructs recorded requests in original order into a new
canonical campaign, preserving source campaign/case IDs. This is explicit replay,
not automatic ECU-state restoration or exact restart/resume.
`SequenceMinimizer` performs bounded sequence-removal trials against an explicit
async failure oracle and persists its trials and repeat-confirmed outcome.
It does not invent a crash predicate, reset the ECU or send hidden recovery traffic.
Hardware replay/minimization requires byte-for-byte approved request payloads.

All remaining built-in attack plugins now also support
`registry.execute_attack_async(...)` using canonical plans:

- Service discovery, DID reads (with a persistent decoded-data artifact),
  RoutineControl and fingerprint probe collection.
- SecurityAccess with explicitly selected `security_scope="seed_capture"` or
  `"explicit_requests"`; no automatic key generation/unlock/replay is inferred.
- NRC 0x36/0x37 stops canonical campaigns without retries or session-reset recovery.

Existing specialized synchronous report APIs remain compatible. The new native
async entrypoints produce canonical campaign reports, not the legacy inference,
multithread-resume or heuristic fingerprint-profile reports.
See [native plugin and replay usage](docs/PLUGINS.md#additional-native-async-plugins).

## Project layout

- src/uds_security_platform/core: shared models, exceptions, lifecycle contracts.
- src/uds_security_platform/config: typed config models and YAML loader.
- src/uds_security_platform/integration: startup manager, DI container, plugin registration.
- src/uds_security_platform/plugins: plugin contracts, registry, and built-in plugin implementations.
- src/uds_security_platform/attacks: attack engine implementations.
- src/uds_security_platform/reporting: report schema, reporting engine, reporters.
- src/uds_security_platform/gui: desktop shell, controller/viewmodels, theme, tabs.
- src/uds_security_platform/cli: command-line entrypoint.

## Installation

### Project-local Python (Windows, macOS and Linux)

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) first, then
run the following commands from the project directory. The first run downloads
the Python version pinned in `.python-version` and the dependencies locked in
`uv.lock`. Both the Python installation and virtual environment are stored under
the ignored `.local-env` directory; existing `.venv` and `venv` folders are not
modified.

Windows PowerShell:

```powershell
$env:UV_PYTHON_INSTALL_DIR = Join-Path (Get-Location) '.local-env\python'
$env:UV_PROJECT_ENVIRONMENT = Join-Path (Get-Location) '.local-env\venv'
$env:UV_CACHE_DIR = Join-Path (Get-Location) '.local-env\cache'
uv sync --locked --all-extras --managed-python
.\.local-env\venv\Scripts\python.exe -m pytest
```

macOS or Linux:

```sh
export UV_PYTHON_INSTALL_DIR="$PWD/.local-env/python"
export UV_PROJECT_ENVIRONMENT="$PWD/.local-env/venv"
export UV_CACHE_DIR="$PWD/.local-env/cache"
uv sync --locked --all-extras --managed-python
./.local-env/venv/bin/python -m pytest
```

After setup, running the virtual-environment Python does not require the Python
installation used to install uv. A sandbox must permit access to `.local-env`,
the project and any test inputs/outputs. The runtime still uses operating-system
libraries, and virtual environments contain absolute paths: recreate the
environment on each machine or after moving the project. Initial setup requires
network access; platform and hardware support can vary.

### Standard Python installation

1. Install runtime dependencies:

```bash
pip install -r requirements.txt
```

2. Install project in editable mode:

```bash
pip install -e .
```

3. Install development dependencies (recommended for running all tests):

```bash
pip install -e .[dev]
```

## CLI commands

The CLI entrypoint is uds-sec.

- Initialize default config:

```bash
uds-sec init-config --config config/defaults.yaml
```

- Run startup checks (configuration + plugin + reporting readiness):

```bash
uds-sec startup-check --config config/defaults.yaml
```

Startup checks do not open hardware or prove ECU connectivity. Assessment and
observation commands require an existing configuration; they do not generate one
on a missing-path typo.

- Launch GUI shell (runs startup checks first):

```bash
uds-sec gui --config config/defaults.yaml
```

The **Read-only Assessment** tab runs the configured simulation or hardware
assessment. Hardware mode requires the explicit isolated-bench authorization
checkbox and configured CAN IDs; it uses the same service/DID allowlist,
deadlines and cancellation behavior as the CLI.

## Example use case: run startup and execute a plugin programmatically

```python
from pathlib import Path

from uds_security_platform.integration.startup import StartupManager
from uds_security_platform.plugins.base import PluginContext

manager = StartupManager()
state = manager.bootstrap(Path("config/defaults.yaml"))

registry = state.container.resolve("plugin_registry")

def request_sender(payload: bytes) -> bytes:
    # Replace with real transport/protocol stack integration
    return b"\x7F" + payload[:1] + b"\x11"

context = PluginContext(values={"request_sender": request_sender, "output_dir": "reports"})
result = registry.execute_attack("service_discovery.attack", context)

print(result.success, result.error)
```

## Reporting outputs

Reporting components can generate:

- JSON report artifacts
- HTML report artifacts
- Markdown report artifacts
- CSV exports for findings, timeline, request/response logs, and statistics

## Test status

The current full-suite baseline is tracked through project test runs and review reports in docs.

Run tests:

```bash
pytest
```

## Documentation

- docs/INDEX.md: central documentation index and navigation.
- docs/RELEASE_HISTORY.md: canonical release timeline and notable changes.
- docs/ARCHITECTURE.md: module boundaries and startup architecture diagram.
- docs/CONFIGURATION.md: configuration model and command usage.
- docs/PLUGINS.md: plugin interfaces, built-in plugins, registration flow.
- docs/USE_CASES.md: practical setup and usage examples.
- docs/INTEGRATION_REPORT.md: integration milestone summary.
- docs/CODE_REVIEW_REPORT.md: quality, security, maintainability, and performance assessment.
- docs/TECHNICAL_DEBT_REPORT.md: prioritized debt backlog.
- docs/FUTURE_ROADMAP.md: phased roadmap.
