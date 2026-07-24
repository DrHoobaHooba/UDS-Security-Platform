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
- protocol
	- request_timeout_ms
	- p2_timeout_ms
	- p2_star_timeout_ms
- plugins
	- enabled
- reporting
	- output_dir
	- formats
- gui
	- enabled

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
