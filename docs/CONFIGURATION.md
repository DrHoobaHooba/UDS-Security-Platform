# Configuration Management

This document describes the current configuration model, loader behavior, and startup usage.

## Files

- config/defaults.yaml: default runtime configuration.
- src/uds_security_platform/config/models.py: typed dataclass models.
- src/uds_security_platform/config/loader.py: load, merge, validate, and dump logic.

## Top-level config sections

- application
	- name
	- environment
- logging
	- level
	- json
	- log_file
- transport
	- can_interface
	- channel
	- bitrate
- doip
	- host / port: explicitly configured numeric IPv4 target and TCP port
	- tester_address / target_address: tester and physical ECU logical addresses
	- version: DoIP protocol version 2 or 3
- protocol
	- request_timeout_ms
	- p2_timeout_ms
	- p2_star_timeout_ms
	- n_bs_timeout_ms / n_cr_timeout_ms: optional positive integer ISO-TP timers; null uses existing transport deadlines
- plugins
	- enabled
	- allow_external / external_entry_points: opt-in installed plugin allowlist; see PLUGINS.md
- reporting
	- output_dir
	- formats
- gui
	- enabled
- simulation
	- did_values: optional mapping of four-digit hexadecimal DID strings to synthetic hexadecimal data strings
	- dtcs: up to 256 synthetic DTC records with hexadecimal code, status byte and severity byte
	- scenarios: optional deterministic response rules, applied only in simulation
	- memory_regions: optional synthetic address/data regions, applied only in simulation
- assessment
	- tx_id / rx_id: explicit hardware target identifiers; null by default
	- is_extended_id: CAN identifier format (11-bit or 29-bit)
	- addressing_mode: normal (default), extended, or mixed
	- tx_address / rx_address: paired ISO-TP address bytes for extended/mixed modes
	- dids: approved 16-bit identifiers (1..256 entries)
	- max_cases: bounded read-only test cases (1..256)
	- max_duration_s: assessment budget (1..300 seconds)
	- valid_only: valid requests only; false retains length mutations
	- read_dtc_information: optionally include bounded ReadDTCInformation subfunctions 0x01, 0x02, 0x07 and 0x0A
	- read_scaling_data_by_identifier: optionally query each configured DID with read-only SID 0x24
	- read_memory_by_address / memory_reads: opt-in explicit SID 0x23 address/size requests
- description
	- file: optional `.odx`, `.odx-d` or `.pdx` path
	- variant: exact diagnostic layer name; required for ambiguous inputs
	- services: optional exact read-service names; empty selects all supported reads
- access_profile
	- name: operator label for the local policy
	- allowed_service_ids: UDS service allowlist (assessment uses 0x22 and optional 0x19 / 0x23 / 0x24)
	- allowed_dids: optional stricter DID allowlist; null inherits assessment.dids
	- allow_malformed_reads: whether the bounded assessment may include invalid-length 0x22 cases
	- max_cases / max_duration_s: profile upper bounds for assessment scope
	- allowed_memory_ranges / max_memory_read_bytes: explicit SID 0x23 safety limits

## GUI transport profile editor

The Transport Configuration tab edits the CAN interface, channel, bitrate,
request/P2/P2*/N_Bs/N_Cr timers, target TX/RX CAN IDs, identifier format and
ISO-TP addressing mode/address bytes. CAN IDs and address bytes accept decimal
or `0x`-prefixed values. Blank N_Bs/N_Cr fields retain the default timeout
behavior. The editor validates input without opening a CAN connection, then
saves a **new** YAML file; it refuses to overwrite an existing file. Saving
does not change this GUI session or an active run.
Review the whole generated profile, then restart explicitly with it:

```powershell
uds-sec gui --config .\config\new-transport-profile.yaml
```

The saved settings are not evidence that the hardware supports them or that
the target is correct. Hardware use still requires independent confirmation and
the existing explicit authorization.

## GUI synthetic-profile editor

The Simulation Profile tab adds, updates and removes synthetic DID and DTC
records, edits scenario rules as a JSON array, then saves a new YAML configuration without changing the running
session. Disable custom DIDs to retain default or ODX-generated values; an
enabled empty map simulates no supported DIDs. Custom DIDs cannot be combined
with an ODX/PDX description. The saved file contains the entire configuration;
review it for sensitive information before sharing it.

## Description import and parameter precedence

Optional dependency: `pip install -e ".[descriptions]"`.
ODX references and inherited service definitions are resolved with `odxtools` in
strict mode. PDX contents are read without disk extraction, with input,
member-count and expanded-size limits.

```yaml
description:
  file: ..\reports\uds\scis_revg_read_subset.pdx
  variant: SCIS_RevG_ReadSubset
  services: [Read_PACK_SOH_Q, Read_PACK_SOE]

assessment:
  # Omit dids to import them from the selected services.
  tx_id: null
  rx_id: null
  is_extended_id: false
  addressing_mode: normal
  # For mixed mode, use is_extended_id: true and paired address bytes.
  tx_address: null
  rx_address: null
  valid_only: true
  read_dtc_information: false
  max_cases: 2
  max_duration_s: 30

access_profile:
  name: "scis-read-only"
  allowed_service_ids: [34, 25]
  allowed_dids: [8193, 8195]
  allow_malformed_reads: false
  max_cases: 2
  max_duration_s: 30
```

YAML description paths resolve relative to the YAML file, not the current
directory. CLI `--odx`/`--pdx` paths resolve relative to the current directory and
override the YAML source. A CLI source starts a fresh variant/service selection;
otherwise `--odx-variant` and repeatable `--service` override the YAML selectors.
ODX and PDX flags are mutually exclusive.

If `assessment.dids` is explicitly present, it remains the allowlist and every
entry must exist in the selected ODX services. If absent, the selected file DIDs
replace the default DID. For example, remove the default `[0xF190]` when using a
file that does not define that DID, or use a generated profile.
Duplicate DID definitions require explicit service selection to remove ambiguity.
Unsupported selected services fail; non-selected/non-read services are never sent.

Only fully coded-constant three-byte `0x22` requests are assessment inputs.
Dynamic request parameters, writes, routines and security services are not
generated. Supported positive responses are decoded using their ODX conversion
models, with fixed-length validation where available. NRCs remain distinct from
decode errors; a decode error does not establish an ECU crash.

Communication parameters, when present, are **preview metadata only**. They never
override CAN IDs, identifier format, bitrate, addressing mode or timing. These
require explicit, independently confirmed configuration. The supplied SCIS files
have no communication parameters and cannot fix an unknown-target timeout.

```powershell
uds-sec inspect-description --odx .\reports\uds\scis_revg_read_subset.odx-d `
  --service Read_PACK_SOH_Q --generate-config .\config\single-read.yaml
uds-sec assess --mode simulation --config .\config\single-read.yaml
```

`inspect-description` never opens an interface. `--output` writes a JSON preview;
`--generate-config` writes a new YAML with all selected read DIDs, null hardware
IDs, platform-default communication settings, `valid_only: true`, and one case
per selected DID. Existing files are never overwritten. Generated description
paths are relative to the new YAML when on the same filesystem drive.

## Bounded read-only assessments

### DoIP reads, assessments and discovery

The `doip-read` CLI sends only one SID 0x22 request and requires active
authorization, an explicit IP address,
tester and physical ECU logical addresses, and a DID in both `assessment.dids`
and the access profile (when `allowed_dids` is set). The access profile must
allow service 0x22. The operation deadline may not exceed the configured
assessment or profile duration limits.

On an independently authorized, isolated test bench, substitute verified values:

```powershell
uds-sec doip-read --config .\config\defaults.yaml --authorize-active `
  --doip-host 192.0.2.10 --doip-tester 0x0E00 --doip-target 0x1000 `
  --did 0xF190 --doip-timeout 5
```

The command performs routing activation, then sends one request with no
automatic retries. A UDS negative response is printed and exits with code 2.
Connection or protocol errors exit with code 1. The default TCP port is 13400
and protocol version is 2; `--doip-port` and `--doip-version` can override them.
Addresses and the example IP must be verified for the actual target.
The target address must be in `0x0001..0x0DFF` or `0x1000..0x7FFF`;
functional and reserved ranges are rejected before connecting.

Discovery actively sends a UDP vehicle-identification request, only when
explicitly invoked and authorized:

```powershell
uds-sec doip-discover --authorize-active --doip-host 192.0.2.10 --doip-timeout 2
```

Specify a broadcast address only if that traffic is authorized. Results are
unverified network claims and can contain sensitive VIN/EID/GID identifiers;
review them before sharing. Missing VINs are reported as `null`. Discovery
collects at most 64 distinct responses; exceeding the limit is an error.

For a bounded assessment using the shared plan and reports, configure the DoIP
target in YAML and explicitly select the DoIP assessment transport:

```yaml
doip:
  host: "192.0.2.10"
  port: 13400
  tester_address: 0x0E00
  target_address: 0x1000
  version: 2
assessment:
  valid_only: true
  max_cases: 2
```

```powershell
uds-sec assess --mode hardware --assessment-transport doip --authorize-active `
  --preview --config .\config\doip-bench.yaml
uds-sec assess --mode hardware --assessment-transport doip --authorize-active `
  --config .\config\doip-bench.yaml
```

The GUI's Read-only Assessment tab also selects `doip` and displays the YAML
target. The shared DID/service/range allowlists, case and duration budgets, and
hardware authorization apply. The plan may include malformed reads unless
`valid_only` or the access profile forbids them. DoIP assessment reports record
logical UDS attempts and responses, **not** complete TCP/DoIP wire frames. No
CAN-frame telemetry or passive DoIP mode is provided. After a DoIP transaction
timeout or transport failure the connection is closed, remaining cases stop,
and post-health is blocked.

DoIP here is unencrypted and does not authenticate the peer; use an isolated
network and independently verify the target. TLS, IPv6, functional addressing,
suppressed-response requests and OEM-specific activation data are not supported
by the CLI. The Python `DoipTransportAdapter` exposes raw UDS requests and does
not apply the CLI's read-only policy: callers must enforce their own scope and
authorization. After an exchange error, disconnect the client before reconnecting.
Alive checks are handled while an operation is receiving, not by an idle
background reader. Loopback tests are not hardware or interoperability
qualification.

Select `--mode simulation` or `--mode hardware` explicitly. Active hardware
assessments additionally require `--authorize-active` and configured identifiers.
Use **Preview plan** in the assessment tab or run the following command to
inspect the baseline, case requests, omitted optional requests and post-health
request without opening a transport or writing report artifacts:

```powershell
uds-sec assess --mode simulation --preview --config .\config\defaults.yaml
```

Hardware-mode preview uses the same explicit authorization and configuration
checks as a run. It is not proof of authorization or ECU compatibility. Baseline
failure, cancellation or errors can prevent later planned requests from running.
Classic CAN addressing supports `normal`, `extended`, and `mixed` modes.
`normal` is the default and uses no address bytes. `extended` requires paired
`assessment.tx_address` and `assessment.rx_address` bytes in `0..255`.
`mixed` also requires the paired bytes and `is_extended_id: true` (29-bit CAN
identifiers). Address bytes precede the ISO-TP PCI and are separate from CAN
identifiers. The selected mode is validated before connecting. CAN FD is not
enabled by these settings.

### Synthetic DID responses

For offline assessments and the GUI simulation console, set `simulation.did_values`
to replace the default synthetic DID map:

```yaml
simulation:
  did_values:
    "F190": "53494D2D3031"
    "2001": "0001"
```

Keys are quoted four-digit hexadecimal DIDs; values are 1..4092 bytes encoded
as hexadecimal without spaces. Up to 256 DIDs are accepted; `{}` deliberately
simulates no supported DIDs. Unknown DIDs return NRC 0x31. `null` retains the
default synthetic ECU or ODX-generated simulation values. Explicit values
cannot be combined with an ODX/PDX description for simulation. They never
change hardware responses or the assessment allowlists. These values are
synthetic and are included in the saved run configuration: do not enter
confidential ECU data.

### Synthetic DTC records

The simulator can also provide deterministic DTC records:

```yaml
simulation:
  dtcs:
    - {code: "010203", status: 1, severity: 32}
    - {code: "112233", status: 8, severity: 64}
```

Codes are quoted six-digit hexadecimal strings; status and severity are byte
values. Duplicates are rejected. Subfunctions 0x01 and 0x02 filter by status
mask, 0x07 filters by severity and status masks, and 0x0A returns all records.
The default is an empty list. These synthetic values apply only in simulation,
are retained in run configuration, and are not ECU observations or a full DTC
conformance model.

### Synthetic response scenarios

Optional rules override simulated responses for exact UDS requests:

```yaml
simulation:
  scenarios:
    - {request: "221234", action: negative, nrc: 34}
    - {request: "221235", action: timeout}
    - {request: "221236", action: delay, delay_ms: 100}
    - request: "221237"
      after: ["3E00"]
      occurrence: 2
      action: response
      response: "621237AABB"
```

Rules are checked in order; the first matching rule wins. `after` requires the
immediately preceding requests in order, and `occurrence` counts this exact
request from connection start. Both are optional. `delay` delays the normal
simulated response; `negative` sends the specified NRC, `response` sends
the specified synthetic UDS payload, and `timeout` sends nothing. A `delay_ms`
may also be supplied for negative or custom responses. Delayed responses can
arrive after a client timeout, as on a real link. State resets on disconnect.
The GUI request console accepts up to 32 requests separated by semicolons on
one simulated connection, for example `3E 00; 22 F1 90`. Each Send starts a new
connection, and an error stops the sequence.
At most 64 rules, 16 prior requests per rule and 30,000 ms delay are accepted.
Requests must fit one classic CAN ISO-TP single frame (less with extended
addressing). These rules never affect hardware and are not an ECU model or
evidence of ECU behavior.

### Bounded memory reads

SID `0x23` is disabled by default. To enable it, explicitly permit service
`0x23`, list each request, set a positive per-request size limit, and supply
inclusive authorized address ranges:

```yaml
assessment:
  read_memory_by_address: true
  memory_reads:
    - {address: 0x10000000, size: 3}
access_profile:
  allowed_service_ids: [0x22, 0x23]
  max_memory_read_bytes: 3
  allowed_memory_ranges:
    - {start: 0x10000000, end: 0x10000002}
simulation:
  memory_regions:
    - {address: 0x10000000, data: "AABBCC"}
```

The entire span of every configured request must fit within one allowed range;
overflow and zero-length reads are rejected before connection, even if the case
budget would omit that request. Addresses are 32-bit and requests are limited to
256 bytes. Optional memory requests are scheduled after DTC and scaling requests
and consume the same case budget. Simulation returns NRC `0x31` for an unmapped
span; region data must be synthetic. Real memory reads may expose confidential
data in reports or access side-effecting registers despite being a read service.
Only authorize independently reviewed, safe regions and protect generated files.

`protocol.n_bs_timeout_ms` and `protocol.n_cr_timeout_ms` optionally set
positive integer timeouts for flow-control and consecutive-frame waits. Set
them to `null` or omit them to retain the previous defaults. A WAIT frame
starts a new N_Bs interval; the overall send deadline still applies. N_Cr is
limited by the overall receive budget. These options apply to assessments and
the GUI's simulated client; driver calls can still exceed host-side deadlines.

```yaml
protocol:
  n_bs_timeout_ms: 500
  n_cr_timeout_ms: 500
```

The optional `access_profile` narrows the read-only assessment plan before
connection: service 0x22 must be allowed, and configured assessment DIDs must be
within `allowed_dids` when that list is set. `read_dtc_information: true`
additionally requires profile permission for service 0x19 and adds only bounded
read subfunctions 0x01, 0x02, 0x07 and 0x0A.
`read_scaling_data_by_identifier: true` additionally requires service 0x24 to be
allowed and adds at most one query per distinct configured DID.
Optional DTC requests are scheduled first, then scaling and memory requests, up to
`max_cases`; any remaining case slots are used for 0x22 requests. Reports include
the scheduled and budget-omitted optional requests and the number of recorded
cases. Scheduled requests may still not run if the baseline fails or execution
stops early. Baseline and post-health reads are separate from the case limit.
Profile-level `max_cases` and `max_duration_s` are ceilings on the broader
assessment limits.
`allow_malformed_reads: false` forces valid 0x22 reads even if assessment
`valid_only` is false. No state-changing service is enabled, and this policy does
not replace the explicit active-hardware authorization/target checks. It is not
automatically applied to separate attack plugins, which retain their own
service/payload authorization.
The GUI's assessment tab labels optional 0x19, 0x23 and 0x24 services that the access
profile does not permit and rejects those selections. Selections apply to that
run without mutating the shared application configuration.

`protocol.request_timeout_ms` caps each complete transaction, including send,
pending responses and reassembly. P2/P2* limit the first-frame wait for the initial
and pending-completion responses; they do not limit the entire reassembly.
The overall transaction and assessment budgets still apply. Blocking adapter
operations and scheduling may exceed a budget; these are not hard-real-time limits.
Successful DiagnosticSessionControl transactions validate the requested session
echo and adopt the response's P2 (milliseconds) and P2* (10-millisecond units).
Invalid/zero timing values or P2* below P2 are rejected. The complete-transaction
budget still caps those negotiated timers. Session inactivity uses the configured
client timeout; failed session close/TesterPresent is explicit, and no
TesterPresent task is started for a default session.
Case counts exclude baseline/post-health probes and ISO-TP flow-control frames.

The generator deterministically cycles valid DID requests, missing-DID requests,
and odd-length DID requests. Each DID receives a three-case group before moving
to the next. Set `max_cases >= 3 * len(dids)` to exercise all groups.
With `valid_only: true` (or `--valid-only`), it cycles one valid request per DID
instead; set `max_cases >= len(dids)` to exercise each once.
The first DID must support an approved positive baseline response.

`observe` performs a bounded passive receive-only check. Hardware observation
currently accepts PCAN only and requests `BusState.PASSIVE`; verify actual
listen-only behavior for the installed driver and adapter.

Reports are written to a unique run directory under `reporting.output_dir`.
Assessment output currently always includes JSON, HTML and streamed JSONL,
independently of the legacy plugin `reporting.formats` selection.
Active assessments also save canonical campaign JSON under the run's `campaigns`
subdirectory after every case, with final lifecycle status and complete recorded
coverage. The summary references and hashes that file; `validate-artifacts` checks
its results, status, provenance and coverage against the assessment evidence.
Passive observation does not create an active campaign.
`assess --receive-dispatch` opts in to a sole-reader background CAN dispatcher
without changing YAML or adding test requests. It observes traffic even between
transactions, delivers only the configured diagnostic response ID/format to
ISO-TP, counts other/error traffic and persists `receive_telemetry`.
The diagnostic queue is bounded; overflow/receive failure fails explicitly rather
than silently dropping a response. The receive worker is drained before bus close.
The default assessment receive path remains unchanged without this flag.
Trace writes are serialized so TX/RX evidence remains valid across worker threads.
Neither dispatcher counts nor unrelated bus traffic establishes target health.

Periodic active health monitoring is a separate explicit API (`HealthMonitor`).
It requires a transaction-backed client constructed with
`receive_dispatch=True`, an approved single DID, explicit mode and hardware
authorization when applicable. It sends at most `max_checks` serialized read
transactions. NRC rejection (`probe_rejected`) is distinct from failed
communication; timeout/transport failures become `suspect`, then
`communication_failure` at the configured threshold. No state is called an ECU
crash. History is bounded and snapshots can be explicitly saved.
Stop the monitor before disconnecting the caller-owned client.
These records support inspection, not exact restart/resume of a stateful ECU run.
No new profile fields are required for async execution; existing assessment
authorization, DID allowlists, deadlines and case limits are unchanged.
File-driven reports also contain the description source SHA-256, selected variant,
service/parameter metadata and decoded values. The hash identifies the input file;
it does not certify the description's authority or correctness.
The trace preserves adapter timestamps separately from host monotonic/wall time.
Hash checks detect accidental modification, not a malicious rewrite of all artifacts.

```powershell
uds-sec assess --mode simulation --config .\config\defaults.yaml
uds-sec observe --mode hardware --observe-seconds 5 --config .\config\defaults.yaml
uds-sec validate-artifacts --artifact-dir ".\reports\<run-id>"
```

Neither assessment command silently creates configuration or substitutes a mock
for an unavailable hardware backend. The legacy `startup-check` command remains a
configuration/plugin check and does not prove hardware readiness.

## Loader behavior

ConfigLoader currently supports:

1. YAML file loading with root mapping validation.
2. Deep merge of loaded values onto default AppConfig values.
3. Typed mapping to AppConfig.
4. Default config generation on disk through ensure_default_config.
5. Boolean parsing with strict validation for fields such as logging.json and gui.enabled.

## Startup integration

StartupManager uses ConfigLoader to:

1. Ensure a config file exists.
2. Load typed AppConfig.
3. Execute startup checks against resulting configuration.

## CLI examples

Initialize defaults:

```bash
uds-sec init-config --config config/defaults.yaml
```

Validate startup readiness:

```bash
uds-sec startup-check --config config/defaults.yaml
```

## Example configuration

```yaml
application:
	name: "uds-security-platform"
	environment: "development"

logging:
	level: "INFO"
	json: false
	log_file: "logs/uds_security_platform.log"

transport:
	can_interface: "pcan"
	channel: "PCAN_USBBUS1"
	bitrate: 250000

protocol:
	request_timeout_ms: 1500
	p2_timeout_ms: 50
	p2_star_timeout_ms: 5000

plugins:
	enabled:
		- "service_discovery.attack"
		- "ecu_fingerprinting.attack"

reporting:
	output_dir: "reports"
	formats: ["json", "html", "markdown", "csv"]

gui:
	enabled: false
```
