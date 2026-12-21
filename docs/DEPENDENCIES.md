# Dependency Structure

```text
cli
  -> integration
  -> gui
  -> core

integration
  -> config
  -> plugins
  -> core

plugins
  -> attacks
  -> protocol
  -> reporting
  -> core

attacks
  -> protocol
  -> transport
  -> monitoring
  -> core

protocol
  -> transport
  -> core

transport
  -> core

reporting
  -> core

gui
  -> core
  -> config

config
  -> core
  -> protocol.uds.description (only when a description file is configured)

monitoring
  -> core
```

## Notes

- CLI now routes startup orchestration through integration.startup.StartupManager.
- Integration owns DI container composition and built-in plugin registration.
- Plugin execution is isolated by plugins.registry to protect runtime stability.

Boundary objective: keep implementation logic replaceable by contract-first module APIs while preserving a single composition root.

## Optional diagnostic description support

`pip install -e ".[descriptions]"` installs `odxtools>=11,<12`.
It is imported only for ODX/PDX operations; legacy configuration and assessments
without descriptions do not require it. Missing optional dependencies produce
an actionable configuration error.

The description adapter resolves variants/references, encodes supported constant
read requests, and decodes positive responses. It never creates a transport.
Configuration uses it to resolve DID allowlists; assessment uses it for provenance,
decoding and synthetic simulation data. Full OEM protocol support or trustworthy
hardware parameters cannot be inferred merely from successful parsing.

## Optional PDF reporting support

`pip install -e ".[pdf]"` installs `reportlab>=4.2,<5`. JSON, HTML, Markdown
and CSV reports do not require this extra; the dashboard enables PDF export
only when ReportLab is available.
