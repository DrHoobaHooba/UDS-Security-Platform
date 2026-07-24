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

monitoring
  -> core
```

## Notes

- CLI now routes startup orchestration through integration.startup.StartupManager.
- Integration owns DI container composition and built-in plugin registration.
- Plugin execution is isolated by plugins.registry to protect runtime stability.

Boundary objective: keep implementation logic replaceable by contract-first module APIs while preserving a single composition root.
