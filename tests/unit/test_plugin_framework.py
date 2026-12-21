"""Unit tests for dynamic plugin framework, validation, and isolation."""

from __future__ import annotations

from pathlib import Path

import pytest

from uds_security_platform.core.exceptions import PluginError
from uds_security_platform.core.models import PluginResult, TargetDescriptor
from uds_security_platform.plugins.base import PluginContext, PluginMetadata
from uds_security_platform.plugins.interfaces import (
    AttackPlugin,
    DecodingPlugin,
    DiscoveryPlugin,
    ReporterPlugin,
    SecurityAccessAlgorithmPlugin,
)
from uds_security_platform.plugins.registry import PluginRegistry


class GoodAttackPlugin(AttackPlugin):
    metadata = PluginMetadata(plugin_id="good.attack", version="1.0.0", plugin_type="attack")

    def validate(self, context: PluginContext) -> None:
        pass

    def setup(self, context: PluginContext) -> None:
        pass

    def teardown(self, context: PluginContext) -> None:
        pass

    async def execute_async(self, context: PluginContext) -> PluginResult:
        return PluginResult(plugin_id=self.metadata.plugin_id, success=True, data={"ok": True})


class FailingAttackPlugin(AttackPlugin):
    metadata = PluginMetadata(plugin_id="failing.attack", version="1.0.0", plugin_type="attack")

    def validate(self, context: PluginContext) -> None:
        pass

    def setup(self, context: PluginContext) -> None:
        pass

    def teardown(self, context: PluginContext) -> None:
        pass

    async def execute_async(self, context: PluginContext) -> PluginResult:
        raise RuntimeError("boom")


class DiscoveryStub(DiscoveryPlugin):
    metadata = PluginMetadata(plugin_id="stub.discovery", version="1.0.0", plugin_type="discovery")

    def validate(self, context: PluginContext) -> None:
        pass

    def setup(self, context: PluginContext) -> None:
        pass

    def teardown(self, context: PluginContext) -> None:
        pass

    def discover(self, context: PluginContext) -> list[TargetDescriptor]:
        return [TargetDescriptor(target_id="ecu-a", metadata={"addr": "0x7E0"})]


class ReporterStub(ReporterPlugin):
    metadata = PluginMetadata(plugin_id="stub.reporter", version="1.0.0", plugin_type="reporting")

    def validate(self, context: PluginContext) -> None:
        pass

    def setup(self, context: PluginContext) -> None:
        pass

    def teardown(self, context: PluginContext) -> None:
        pass

    def render(self, context: PluginContext) -> list[str]:
        return ["report.json"]


class DecoderStub(DecodingPlugin):
    metadata = PluginMetadata(plugin_id="stub.decoder", version="1.0.0", plugin_type="decoding")

    def validate(self, context: PluginContext) -> None:
        pass

    def setup(self, context: PluginContext) -> None:
        pass

    def teardown(self, context: PluginContext) -> None:
        pass

    def decode(self, payload: bytes, context: PluginContext) -> dict[str, object]:
        return {"payload_hex": payload.hex().upper()}


class SecurityAlgorithmStub(SecurityAccessAlgorithmPlugin):
    metadata = PluginMetadata(plugin_id="stub.security_algo", version="1.0.0", plugin_type="security_algorithm")

    def validate(self, context: PluginContext) -> None:
        pass

    def setup(self, context: PluginContext) -> None:
        pass

    def teardown(self, context: PluginContext) -> None:
        pass

    def calculate_key(self, seed: bytes, security_level: int, context: PluginContext) -> bytes:
        return seed[::-1] + bytes([security_level & 0xFF])


class DepBasePlugin(AttackPlugin):
    metadata = PluginMetadata(plugin_id="dep.base", version="1.0.0", plugin_type="attack")

    def validate(self, context: PluginContext) -> None:
        pass

    def setup(self, context: PluginContext) -> None:
        pass

    def teardown(self, context: PluginContext) -> None:
        pass

    async def execute_async(self, context: PluginContext) -> PluginResult:
        return PluginResult(plugin_id=self.metadata.plugin_id, success=True)


class DepConsumerPlugin(AttackPlugin):
    metadata = PluginMetadata(
        plugin_id="dep.consumer",
        version="1.0.0",
        plugin_type="attack",
        plugin_dependencies={"dep.base": ">=1.1.0"},
    )

    def validate(self, context: PluginContext) -> None:
        pass

    def setup(self, context: PluginContext) -> None:
        pass

    def teardown(self, context: PluginContext) -> None:
        pass

    async def execute_async(self, context: PluginContext) -> PluginResult:
        return PluginResult(plugin_id=self.metadata.plugin_id, success=True)


class IncompatibleApiPlugin(AttackPlugin):
    metadata = PluginMetadata(
        plugin_id="bad.api",
        version="1.0.0",
        plugin_type="attack",
        api_version="2.0.0",
    )

    def validate(self, context: PluginContext) -> None:
        pass

    def setup(self, context: PluginContext) -> None:
        pass

    def teardown(self, context: PluginContext) -> None:
        pass

    async def execute_async(self, context: PluginContext) -> PluginResult:
        return PluginResult(plugin_id=self.metadata.plugin_id, success=True)


def test_dynamic_module_loading() -> None:
    """Registry should dynamically load plugin classes from module entrypoints."""
    registry = PluginRegistry()

    plugin = registry.load_from_module(
        "uds_security_platform.plugins.service_discovery:ServiceDiscoveryAttackPlugin"
    )

    assert plugin.metadata.plugin_id == "service_discovery.attack"
    assert "service_discovery.attack" in registry.list_ids()


def test_dynamic_file_loading(tmp_path: Path) -> None:
    """Registry should load plugins from standalone python files."""
    plugin_file = tmp_path / "dyn_plugin.py"
    plugin_file.write_text(
        "from uds_security_platform.plugins.interfaces import AttackPlugin\n"
        "from uds_security_platform.plugins.base import PluginContext, PluginMetadata\n"
        "from uds_security_platform.core.models import PluginResult\n"
        "class DynamicAttack(AttackPlugin):\n"
        "    metadata = PluginMetadata(plugin_id='dynamic.attack', version='1.0.0', plugin_type='attack')\n"
        "    def validate(self, context: PluginContext) -> None:\n"
        "        pass\n"
        "    def setup(self, context: PluginContext) -> None:\n"
        "        pass\n"
        "    def teardown(self, context: PluginContext) -> None:\n"
        "        pass\n"
        "    async def execute_async(self, context: PluginContext) -> PluginResult:\n"
        "        return PluginResult(plugin_id=self.metadata.plugin_id, success=True)\n",
        encoding="utf-8",
    )

    registry = PluginRegistry()
    plugin = registry.load_from_file(str(plugin_file), "DynamicAttack")

    assert plugin.metadata.plugin_id == "dynamic.attack"
    assert registry.get("dynamic.attack") is not None


def test_version_management_and_dependency_validation() -> None:
    """Registry should enforce API compatibility and dependency constraints."""
    registry = PluginRegistry()
    registry.register(DepBasePlugin())

    with pytest.raises(PluginError):
        registry.register(DepConsumerPlugin())

    with pytest.raises(PluginError):
        registry.register(IncompatibleApiPlugin())

    registry.register(DepConsumerPlugin(), validate=False)
    errors = registry.validate_all_dependencies()
    assert "dep.consumer" in errors


@pytest.mark.asyncio
async def test_failure_isolation_for_attack_plugin() -> None:
    """Plugin failures should be isolated and returned as structured errors."""
    registry = PluginRegistry()
    registry.register(FailingAttackPlugin())

    result = await registry.execute_attack_async("failing.attack", PluginContext(values={}))

    assert not result.success
    assert "RuntimeError" in (result.error or "")


@pytest.mark.asyncio
async def test_plugin_type_execution_paths() -> None:
    """Registry should execute all plugin types through isolated wrappers."""
    registry = PluginRegistry()
    registry.register(GoodAttackPlugin())
    registry.register(DiscoveryStub())
    registry.register(ReporterStub())
    registry.register(DecoderStub())
    registry.register(SecurityAlgorithmStub())

    ctx = PluginContext(values={})

    attack = await registry.execute_attack_async("good.attack", ctx)
    assert attack.success
    assert isinstance(attack.output, PluginResult)

    discovery = registry.execute_discovery("stub.discovery", ctx)
    assert discovery.success
    assert discovery.output[0].target_id == "ecu-a"

    reporter = registry.execute_reporter("stub.reporter", ctx)
    assert reporter.success
    assert reporter.output == ["report.json"]

    decoder = registry.execute_decoder("stub.decoder", b"\x12\x34", ctx)
    assert decoder.success
    assert decoder.output["payload_hex"] == "1234"

    sec = registry.execute_security_algorithm("stub.security_algo", b"\xAA\xBB", 1, ctx)
    assert sec.success
    assert sec.output == b"\xBB\xAA\x01"
