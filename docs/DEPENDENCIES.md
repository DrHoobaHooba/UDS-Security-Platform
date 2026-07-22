# Dependency Structure (Phase 1)

```text
cli
  -> config
  -> core
  -> discovery
  -> attacks
  -> monitoring
  -> plugins
  -> protocol
  -> reporting
  -> transport
  -> gui

plugins
  -> core
  -> config
  -> protocol
  -> transport
  -> reporting

discovery
  -> core
  -> protocol
  -> transport

attacks
  -> core
  -> protocol
  -> transport
  -> monitoring

monitoring
  -> core

protocol
  -> core
  -> transport

reporting
  -> core

transport
  -> core

config
  -> core

gui
  -> core
  -> config
```

Boundary objective: keep implementation logic replaceable by contract-first module APIs.
