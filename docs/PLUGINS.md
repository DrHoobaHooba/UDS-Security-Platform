# Plugin Architecture (Phase 1)

Plugin contracts are defined in:

- `plugins/base.py`
- `plugins/interfaces.py`
- `plugins/registry.py`

Plugin categories:

- Discovery plugins
- Attack plugins
- Detector plugins
- Reporter plugins

Future responsibilities:

- dependency graph resolution
- capability negotiation
- plugin compatibility checks
- lifecycle orchestration (validate/setup/execute/teardown)
