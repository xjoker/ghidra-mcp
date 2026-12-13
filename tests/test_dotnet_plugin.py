from __future__ import annotations

import asyncio
from hashlib import sha256
import json
from types import SimpleNamespace

import httpx
from mcp.shared.memory import create_connected_server_and_client_session
import pytest

from ghidra_mcp import dotnet, dotnet_plugin
from ghidra_mcp.catalog import build_default_registry
from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.dashboard import collect_dashboard_snapshot, render_dashboard_html
from ghidra_mcp.dotnet_plugin import DotNetPlugin, DotNetPluginConfig
from ghidra_mcp.server import build_server_instructions, create_mcp_app
from ghidra_mcp.tools import windows
from ghidra_mcp.tools.navigation import ToolInputError

_ASSEMBLIES = "/api/v1/assemblies"
_DATA = b"assembly payload"
_SHA = sha256(_DATA).hexdigest()
_TOKEN = "test-sidecar-api-key"


class Sidecar:
    def __init__(self):
        self.loaded = {}
        self.offline = set()
        self.busy = {}
        self.requests = []
        self.imports = []
        self.locks = None

    def __call__(self, request):
        host, endpoint = request.url.host, request.url.path
        body = json.loads(request.content) if request.content else None
        self.requests.append((host, request.method, endpoint, body))
        if self.locks is not None:
            assert not self.locks.is_held("native-windows")
            assert not self.locks.is_held("native-linux")
        if host in self.offline:
            raise httpx.ConnectError("private path /srv/sidecar/secret", request=request)
        if endpoint == "/health":
            assert request.method == "GET"
            assert "X-Api-Key" not in request.headers
            return httpx.Response(
                200,
                json={
                    "status": "ok",
                    "readonly": True,
                    "version": "1.0",
                    "loaded_assemblies": len(self.loaded.get(host, ())),
                    "heap_mb": 10.5,
                    "max_heap_mb": 200,
                },
            )
        assert request.method == "POST"
        assert request.headers["X-Api-Key"] == _TOKEN
        if self.busy.get(host, 0):
            self.busy[host] -= 1
            return httpx.Response(
                503, json={"ok": False, "status": "busy", "error": "memory_pressure"}
            )
        resident = self.loaded.setdefault(host, set())
        if endpoint == f"{_ASSEMBLIES}/load":
            identity = body.get("sha256", _SHA)
            hit = identity in resident
            resident.add(identity)
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "id": identity,
                    "sha256": identity,
                    "mvid": "mvid",
                    "name": "Assembly",
                    "format": "managed_pe",
                    "type_count": 4,
                    "method_count": 7,
                    "cache_hit": hit,
                },
            )
        assert endpoint.startswith(_ASSEMBLIES + "/")
        identity, action = endpoint.removeprefix(_ASSEMBLIES + "/").split("/")
        if identity not in resident:
            return httpx.Response(404, json={"ok": False, "error": "assembly not loaded"})
        results = {
            "triage": {"format": "managed_pe"},
            "outline": {"namespaces": ["Library"]},
            "decompile": {"code": "ret", "language": body.get("language")},
            "search": {"items": ["Utility"]},
            "xrefs": {"items": ["Main"]},
            "call_graph": {"nodes": [], "edges": []},
            "obfuscation": {"detected": False},
            "pinvoke": {"imports": self.imports, "exports": []},
        }
        return httpx.Response(200, json={"ok": True, **results[action]})


class Workspace:
    def __init__(self, *, sources=None, libraries=None, locks=None):
        self.sources = sources or {}
        self.libraries = libraries or {}
        self.locks = locks

    def source_of(self, program_id):
        return self.sources.get(program_id)

    def list_open(self):
        return [{"program_id": pid, "name": name} for pid, (name, _) in self.libraries.items()]

    def get(self, program_id):
        if program_id in self.libraries:
            assert self.locks is not None and self.locks.is_held(program_id)
            _, exports = self.libraries[program_id]
            table = SimpleNamespace(
                getExternalEntryPointIterator=lambda: iter(exports),
                getPrimarySymbol=lambda address: SimpleNamespace(getName=lambda: exports[address]),
            )
            program = SimpleNamespace(getSymbolTable=lambda: table)
        else:
            program = SimpleNamespace(getExecutableFormat=lambda: "Portable Executable (PE)")
        return SimpleNamespace(getCurrentProgram=lambda: program)


@pytest.fixture
def sidecar_pool():
    sidecar = Sidecar()
    plugin = DotNetPlugin(
        DotNetPluginConfig(
            enabled=True,
            urls=("http://analysis-a:5000", "http://analysis-b:5000"),
            token=_TOKEN,
        ),
        transport=httpx.MockTransport(sidecar),
    )
    yield sidecar, plugin
    plugin.close()


def registry(transfer, plugin=None, *, workspace=None, locks=None):
    return build_default_registry(
        workspace or Workspace(),
        object(),
        lambda _: None,
        transfer,
        dotnet_plugin=plugin,
        program_locks=locks,
    )


def handlers(reg):
    return {tool.name: tool.handler for tool in reg.enabled_tools()}


def test_config_default_and_explicit_env(monkeypatch):
    prefix = "GHIDRA_MCP_DOTNET_"
    monkeypatch.delenv(prefix + "ENABLED", raising=False)
    monkeypatch.setenv(prefix + "URLS", "http://analysis-a:5000")
    assert DotNetPluginConfig.from_env() == DotNetPluginConfig()

    monkeypatch.setenv(prefix + "ENABLED", "true")
    monkeypatch.setenv(prefix + "URLS", "http://analysis-a:5000/, http://analysis-b:5000")
    monkeypatch.setenv(prefix + "TOKEN", _TOKEN)
    monkeypatch.setenv(prefix + "FILES_MOUNT", "/shared/")
    monkeypatch.setenv(prefix + "TIMEOUT_SECONDS", "12.5")
    config = DotNetPluginConfig.from_env()
    assert config == DotNetPluginConfig(
        True, ("http://analysis-a:5000", "http://analysis-b:5000"), _TOKEN, "/shared", 12.5
    )
    assert _TOKEN not in repr(config)


def test_zero_exposure_and_conditional_clr_hint(transfer, monkeypatch, sidecar_pool):
    monkeypatch.setattr(windows, "_read_program_file_bytes", lambda _: b"MZ")
    monkeypatch.setattr(
        windows.pe, "parse_pe_bytes", lambda *_a, **_kw: {"dotnet": {"is_dotnet": True}}
    )
    monkeypatch.setattr(windows.dotnet, "inspect_dotnet_bytes", lambda _: {"is_dotnet": True})
    disabled = DotNetPlugin(DotNetPluginConfig(urls=("http://analysis-a:5000",)))
    _, enabled = sidecar_pool

    base = registry(transfer)
    off = registry(transfer, disabled)
    on = registry(transfer, enabled)

    async def verify():
        def make_app(reg, enabled=False):
            return create_mcp_app(
                reg,
                host="127.0.0.1",
                port=8765,
                transfer=transfer,
                dotnet_enabled=enabled,
            )

        baseline_app, off_app, on_app = make_app(base), make_app(off), make_app(on, True)
        baseline_tools = [tool.model_dump_json() for tool in await baseline_app.list_tools()]
        assert [tool.model_dump_json() for tool in await off_app.list_tools()] == baseline_tools
        assert len(baseline_tools) == 6
        assert [tool.name for tool in await on_app.list_tools() if tool.name == "analyze"] == [
            "analyze"
        ]
        assert "dotnet" not in build_server_instructions()
        assert "dotnet." not in build_server_instructions()
        assert "engine='dotnet'" in on_app._mcp_server.instructions
        assert on_app._mcp_server.instructions != off_app._mcp_server.instructions
        for enabled_here, reg in [(False, off), (True, on)]:
            api = handlers(reg)
            result = (await api["ghidra_exec"](code="result = [dir(), help()]"))["result"]
            assert ("dotnet" in result[0]) == enabled_here
            assert any(symbol.startswith("dotnet.") for symbol in result[1]) == enabled_here
            report = await api["inspect"](kind="pe", program_id="managed")
            assert report["dotnet"]["is_dotnet"]
            assert ("dotnet_analyze" in json.dumps(report)) == enabled_here
        with pytest.raises(Exception, match="dotnet"):
            await handlers(off)["ghidra_exec"](code="result = dotnet.help()")

    asyncio.run(verify())


def test_sticky_routing_failover_eviction_and_breaker(sidecar_pool, monkeypatch):
    sidecar, plugin = sidecar_pool
    now = [100.0]
    monkeypatch.setattr(dotnet_plugin, "monotonic", lambda: now[0])
    path = "/files/id/data/managed.dll"
    plugin.load(path, _SHA)
    primary = sidecar.requests[-1][0]
    for _ in range(2):
        assert plugin.analyze("triage", _SHA, {})["format"] == "managed_pe"
        assert sidecar.requests[-1][0] == primary

    sidecar.offline.add(primary)
    sidecar.requests.clear()
    assert plugin.analyze("triage", _SHA, {})["ok"]
    backup = sidecar.requests[-1][0]
    assert [host for host, _, _, _ in sidecar.requests] == [primary, backup, backup, backup]
    assert sidecar.requests[-2][3] == {"path": path, "sha256": _SHA}

    sidecar.loaded[backup].clear()
    sidecar.requests.clear()
    assert plugin.analyze("triage", _SHA, {})["ok"]
    assert [host for host, _, _, _ in sidecar.requests] == [backup] * 3
    assert plugin.status_summary()["status"] == "DEGRADED"

    sidecar.offline.clear()
    now[0] += 16
    assert plugin.health_check()["instances_healthy"] == 2
    assert plugin.analyze("triage", _SHA, {})["ok"]
    assert sidecar.requests[-1][0] == primary
    assert plugin.status_summary()["failovers"] == 2


def test_busy_retries_then_failover_without_opening_breaker(sidecar_pool, monkeypatch):
    sidecar, plugin = sidecar_pool
    sleeps = []
    monkeypatch.setattr(dotnet_plugin, "sleep", sleeps.append)
    path = "/files/id/data/managed.dll"
    plugin.load(path, _SHA)
    primary = sidecar.requests[-1][0]

    sidecar.busy[primary] = 1
    assert plugin.analyze("triage", _SHA, {})["ok"]
    assert sidecar.requests[-1][0] == primary
    assert sleeps == [0.1]

    sidecar.busy[primary] = 10
    assert plugin.analyze("triage", _SHA, {})["ok"]
    assert sidecar.requests[-1][0] != primary
    summary = plugin.status_summary()
    assert summary["instances_busy"] == 1
    assert summary["busy_retries"] == 3
    assert summary["failovers"] == 1
    assert sleeps == [0.1, 0.1, 0.2]
    sidecar.busy.clear()
    assert plugin.analyze("triage", _SHA, {})["ok"]
    assert sidecar.requests[-1][0] == primary


def test_wire_actions_and_file_store_resolution(transfer, sidecar_pool):
    sidecar, plugin = sidecar_pool
    parent = transfer.store.add_export("archive.zip", lambda stream: stream.write(b"archive"))
    stored = transfer.store.add_export(
        "My Library.dll",
        lambda stream: stream.write(_DATA),
        kind="extracted",
        parent_file_id=parent.file_id,
        member="assembly/My Library.dll",
    )
    ws = Workspace(sources={"managed": stored.source})
    reg = registry(transfer, plugin, workspace=ws)
    app = create_mcp_app(reg, host="127.0.0.1", port=8765, transfer=transfer, dotnet_enabled=True)
    mount_path = f"/files/{stored.file_id}/data/My Library.dll"

    async def verify():
        async with create_connected_server_and_client_session(app._mcp_server) as client:

            async def call(action, **args):
                result = await client.call_tool(
                    "analyze", {"engine": "dotnet", "action": action, **args}
                )
                assert not result.isError, result.content
                return result.structuredContent

            assert (await call("help"))["tool"] == "dotnet_analyze"
            assert (await call("status"))["instances_healthy"] == 2
            assert (await call("load", program_id="managed"))["id"] == _SHA
            assert sidecar.requests[-1][3] == {"path": mount_path, "sha256": _SHA}

            for action, fields, expected in [
                ("triage", {}, {}),
                (
                    "outline",
                    {"args": {"namespace_prefix": "Library", "limit": 5}},
                    {"namespace_prefix": "Library", "limit": 5, "offset": 0},
                ),
                (
                    "decompile",
                    {"member_id": "M:Library.Utility", "language": "il"},
                    {"member_id": "M:Library.Utility", "language": "il", "max_chars": 24000},
                ),
                (
                    "search",
                    {"query": "Utility", "kind": "types", "offset": 2},
                    {"query": "Utility", "kind": "types", "limit": 100, "offset": 2},
                ),
                (
                    "xrefs",
                    {"method_name": "Utility", "direction": "callees"},
                    {"method_name": "Utility", "direction": "callees", "limit": 100},
                ),
                (
                    "call_graph",
                    {"type_name": "Library.Utility", "max_depth": 2},
                    {
                        "type_name": "Library.Utility",
                        "direction": "both",
                        "max_depth": 2,
                        "max_nodes": 100,
                    },
                ),
                ("obfuscation", {}, {}),
                ("pinvoke", {}, {}),
            ]:
                result = await call(action, file_id=stored.file_id, **fields)
                assert result["ok"]
                assert sidecar.requests[-1][2:] == (f"{_ASSEMBLIES}/{_SHA}/{action}", expected)

            assert (await call("triage", assembly_id=_SHA))["ok"]
            assert (await call("load", path=mount_path))["id"] == _SHA

        sandbox = handlers(reg)["ghidra_exec"]
        result = await sandbox(
            code=f"result = dotnet.search(file_id={str(stored.file_id)!r}, query='Utility')"
        )
        assert result["result"]["items"] == ["Utility"]
        with pytest.raises(ToolInputError, match="共享挂载"):
            await handlers(reg)["analyze"](
                engine="dotnet", action="load", args={"path": "/files/../../outside"}
            )
        with pytest.raises(ToolInputError, match="摘要"):
            await handlers(reg)["analyze"](
                engine="dotnet", action="load", file_id=stored.file_id, args={"sha256": "0" * 64}
            )

    asyncio.run(verify())


def test_pinvoke_bridge_matches_native_exports_after_http(transfer, sidecar_pool):
    sidecar, plugin = sidecar_pool
    locks = ProgramLocks()
    sidecar.locks = locks
    sidecar.imports = [
        {"dll": "math.dll", "entry_point": "Integral", "method": "Measure", "kind": "DllImport"},
        {"dll": "math", "entry_point": "Round", "method": "MeasureRound", "kind": "LibraryImport"},
        {"dll": "codec", "entry_point": "decode", "method": "Decode", "kind": "DllImport"},
        {"dll": "absent", "entry_point": "Integral", "method": "Missing", "kind": "DllImport"},
    ]
    ws = Workspace(
        locks=locks,
        libraries={
            "native-windows": ("math.dll", {"010": "Integral", "020": "_RoundW@8"}),
            "native-linux": ("libcodec.so.2", {"030": "decode@@CODEC_2"}),
            "executable": ("ignored.exe", {"040": "Integral"}),
        },
    )
    reg = registry(transfer, plugin, workspace=ws, locks=locks)
    handler = handlers(reg)["analyze"]
    stored = transfer.store.add_export("assembly.dll", lambda stream: stream.write(_DATA))
    result = asyncio.run(handler(engine="dotnet", action="pinvoke_bridge", file_id=stored.file_id))

    assert result["native_programs_checked"] == 2
    assert [row["matches"][0]["match"] for row in result["matched"]] == ["exact", "fuzzy", "fuzzy"]
    assert [row["matches"][0]["address"] for row in result["matched"]] == ["010", "020", "030"]
    assert result["unmatched"] == sidecar.imports[-1:]
    assert sidecar.requests[-1][2] == f"{_ASSEMBLIES}/{_SHA}/pinvoke"


@pytest.mark.parametrize(("signature", "expected"), [(b"RTR\0", True), (b"\0" * 4, False)])
def test_ready_to_run_requires_the_native_header_signature(signature, expected):
    net = SimpleNamespace(
        struct=SimpleNamespace(ManagedNativeHeaderRva=0x2000, ManagedNativeHeaderSize=16)
    )
    pe = SimpleNamespace(get_data=lambda _rva, _size: signature)
    assert dotnet._detect_ready_to_run(pe, net) is expected


def test_dashboard_plugin_total_and_sidecar_status(sidecar_pool):
    _, plugin = sidecar_pool
    plugin.health_check()
    snapshot = collect_dashboard_snapshot(service=SimpleNamespace(dotnet_plugin=plugin))
    plugins = snapshot["plugins"]
    assert set(plugins) == {"triage", "unidbg", "jadx", "symexec", "dotnet", "wasm", "js"}
    assert sum(item["enabled"] for item in plugins.values()) == 1
    assert plugins["dotnet"]["instances_healthy"] == 2
    assert plugins["dotnet"]["instance_slots"][0]["heap_mb"] == 10.5
    assert _TOKEN not in json.dumps(plugins)
    html = render_dashboard_html()
    assert "DotNetMCP Sidecar Pool" in html
    assert "Object.values(plugins)" in html
    assert '"/4 enabled"' not in html


def test_failed_sidecar_requests_return_safe_errors(transfer, sidecar_pool, monkeypatch):
    sidecar, plugin = sidecar_pool
    monkeypatch.setattr(dotnet_plugin, "sleep", lambda _: None)
    handler = handlers(registry(transfer, plugin))["analyze"]
    sidecar.busy.update({"analysis-a": 3, "analysis-b": 3})
    with pytest.raises(ToolInputError, match="侧车繁忙"):
        asyncio.run(handler(engine="dotnet", action="load", args={"path": "/files/data/managed.dll"}))
    assert plugin.status_summary()["status"] == "BUSY"

    sidecar.offline.update({"analysis-a", "analysis-b"})
    with pytest.raises(ToolInputError, match="请求未完成") as raised:
        asyncio.run(handler(engine="dotnet", action="load", args={"path": "/files/data/managed.dll"}))
    assert "/srv/sidecar/secret" not in str(raised.value)
    assert _TOKEN not in str(raised.value)
    assert plugin.status_summary()["status"] == "DISCONNECTED"


def test_service_wires_dotnet_plugin_from_env(monkeypatch, tmp_path):
    from test_client_error_paths_contract import FakePyGhidra, make_service

    monkeypatch.setenv("GHIDRA_MCP_DOTNET_ENABLED", "true")
    monkeypatch.setenv("GHIDRA_MCP_DOTNET_URLS", "http://analysis-a:5000")
    service = make_service(tmp_path, FakePyGhidra())
    try:
        assert service.dotnet_plugin is not None and service.dotnet_plugin.enabled
        assert "engine='dotnet'" in service.app._mcp_server.instructions
        assert "analyze" in {tool.name for tool in asyncio.run(service.app.list_tools())}
    finally:
        service.shutdown()
