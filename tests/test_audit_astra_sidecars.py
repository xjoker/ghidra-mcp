"""Behavioral regression tests for gpt-6.3-astra findings (B1, H2-unidbg, H9, H10, Mediums)."""

from __future__ import annotations

import asyncio
import base64
import ctypes
import importlib.util
import inspect
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
from typing import Any
import tracemalloc

import httpx
import pytest

from ghidra_mcp._uds_pool import (
    UdsWorkerSlot,
    _quarantine_input_key,
    is_trusted_uds_socket_path,
)
from ghidra_mcp.coverage_frontier import (
    DEFAULT_MAX_DOWNSTREAM_PER_FRONTIER,
    StaticBlock,
    StaticFunction,
    StaticProgramMap,
    _UnhitReachabilityIndex,
    extract_frontiers,
)
from ghidra_mcp.facade import build_facade_registry
from ghidra_mcp.files import FileStore
from ghidra_mcp.js_plugin import JsPlugin, JsPluginConfig
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.symexec_plugin import SymExecPlugin, SymExecPluginConfig
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.unidbg_plugin_tools import (
    _lookup_program_image_base,
    register_unidbg_plugin_tools,
)
from ghidra_mcp.unidbg_plugin import UnidbgPlugin, UnidbgPluginConfig
from ghidra_mcp.wasm_plugin import WasmPlugin, WasmPluginConfig

REPO_ROOT = Path(__file__).resolve().parents[1]
MINIMAL_WASM_B64 = base64.b64encode(b"\x00asm\x01\x00\x00\x00").decode("ascii")


def _load_module_from_path(name: str, path: Path, *, stub_modules: dict[str, Any] | None = None) -> Any:
    parent = str(path.parent)
    added = parent not in sys.path
    saved: dict[str, Any] = {}
    sentinel = object()
    keys_to_manage = {"engine", *(stub_modules or {}).keys()}
    for mod_name in keys_to_manage:
        saved[mod_name] = sys.modules.pop(mod_name, sentinel)
    if stub_modules:
        sys.modules.update(stub_modules)
    if added:
        sys.path.insert(0, parent)
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        for mod_name, prev in saved.items():
            if prev is sentinel:
                sys.modules.pop(mod_name, None)
            else:
                sys.modules[mod_name] = prev
        if added and parent in sys.path:
            sys.path.remove(parent)


def _make_short_uds_dir() -> tempfile.TemporaryDirectory[str]:
    return tempfile.TemporaryDirectory(prefix="astra_uds_", dir="/tmp")


def _make_elf64_arm64_header() -> bytes:
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # ELFCLASS64
    header[5] = 1  # ELFDATA2LSB
    header[6] = 1  # EV_CURRENT
    header[16:18] = (3).to_bytes(2, "little")  # ET_DYN
    header[18:20] = (183).to_bytes(2, "little")  # EM_AARCH64
    return bytes(header)


# ---------------------------------------------------------------------------
# 1. B1: Real UDS worker socket permissions (0o660 accepted, 0o666 rejected)
#    + _uds_pool production input identity & timeout/crash classification
# ---------------------------------------------------------------------------


def test_b1_real_uds_socket_trust_accepts_0660_and_rejects_0666() -> None:
    with _make_short_uds_dir() as tmp:
        sock_path = Path(tmp) / "worker-1.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(sock_path))
            srv.listen(1)

            os.chmod(sock_path, 0o660)
            assert stat.S_IMODE(os.lstat(sock_path).st_mode) == 0o660
            assert is_trusted_uds_socket_path(sock_path, allow_regular_file=False) is True

            os.chmod(sock_path, 0o666)
            assert stat.S_IMODE(os.lstat(sock_path).st_mode) == 0o666
            assert is_trusted_uds_socket_path(sock_path, allow_regular_file=False) is False
        finally:
            srv.close()


def test_b1_wasm_and_symexec_and_js_workers_bind_0660_trusted_sockets() -> None:
    wasm_worker = _load_module_from_path("astra_wasm_worker", REPO_ROOT / "sidecar/wasm/worker.py")
    sym_engine_stub = SimpleNamespace(
        SymExecInputError=ValueError,
        dispatch_action=lambda _action, _payload: {"ok": True},
        engine_health=lambda: {"z3_version": "0", "capstone_version": "0", "sympy_version": "0"},
    )
    sym_worker = _load_module_from_path(
        "astra_sym_worker",
        REPO_ROOT / "sidecar/symexec/worker.py",
        stub_modules={"engine": sym_engine_stub},
    )

    with _make_short_uds_dir() as tmp:
        tmp_dir = Path(tmp)
        for label, server_cls, handler_cls in (
            ("wasm", wasm_worker.WasmUnixServer, wasm_worker.WasmRequestHandler),
            ("symexec", sym_worker.SymExecUnixServer, sym_worker.SymExecRequestHandler),
        ):
            sock_path = tmp_dir / f"{label}-worker-1.sock"
            srv = server_cls(str(sock_path), handler_cls)
            try:
                mode = stat.S_IMODE(os.lstat(sock_path).st_mode)
                assert mode == 0o660, f"{label} worker bound socket with mode {oct(mode)}, expected 0o660"
                assert not (mode & stat.S_IWOTH)
                assert is_trusted_uds_socket_path(sock_path, allow_regular_file=False) is True
            finally:
                srv.server_close()
                sock_path.unlink(missing_ok=True)

        js_src = (REPO_ROOT / "sidecar/js/worker.mjs").read_text(encoding="utf-8")
        assert "0o660" in js_src
        assert "0o666" not in js_src

        if shutil.which("node") is not None:
            js_sock = tmp_dir / "js-worker-1.sock"
            script = (
                f"import {{ startServer }} from {str((REPO_ROOT / 'sidecar/js/worker.mjs').resolve())!r};"
                f"import fs from 'node:fs';"
                f"const s = await startServer({str(js_sock)!r});"
                f"const mode = fs.lstatSync(s.socketPath).mode & 0o777;"
                f"console.log(mode.toString(8));"
                f"await s.close();"
            )
            proc = subprocess.run(
                ["node", "--input-type=module", "-e", script],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if proc.returncode == 0:
                assert proc.stdout.strip().splitlines()[-1] == "660"


def test_b1_uds_pool_production_payload_identity_and_timeout_quarantine_alignment(tmp_path: Path) -> None:
    sock_dir = tmp_path / "sym"
    sock_dir.mkdir()
    (sock_dir / "worker-1.sock").write_bytes(b"")

    # 1. Production symexec/wasm/js payloads without synthetic sha256/file_id get deterministic keys
    k_solve = _quarantine_input_key({"code_hex": "1F 20 03 D5", "arch": "ARM64"})
    k_opaque = _quarantine_input_key({"code_hex": "1f2003d5", "arch": "arm64", "timeout_ms": 9999})
    k_other = _quarantine_input_key({"code_hex": "c0035fd6", "arch": "arm64"})
    assert k_solve.startswith("content_sha256:")
    assert k_solve == k_opaque
    assert k_solve != k_other
    assert _quarantine_input_key({"wasm_base64": MINIMAL_WASM_B64}).startswith("content_sha256:")
    assert _quarantine_input_key({"code": "while(true){}"}).startswith("content_sha256:")
    assert _quarantine_input_key({"expr": "(x ^ y) + 2*(x & y)", "bitwidth": 64}).startswith("content_sha256:")

    # 2. HTTP-200 hard-kill timeout payloads from sidecar workers engage exact-tier quarantine
    hits = 0

    def _sym_transport(_slot: UdsWorkerSlot) -> httpx.AsyncBaseTransport:
        def _handler(_req: httpx.Request) -> httpx.Response:
            nonlocal hits
            hits += 1
            return httpx.Response(
                200,
                json={"ok": False, "verdict": "TIMEOUT", "error": "symexec_timeout (exceeded 500ms)"},
            )

        return httpx.MockTransport(_handler)

    sym = SymExecPlugin(
        SymExecPluginConfig(enabled=True, socket_dir=sock_dir),
        transport_factory=_sym_transport,
    )
    try:
        r1 = asyncio.run(sym.run_job("solve_path", {"code_hex": "1f2003d5", "arch": "arm64"}))
        r2 = asyncio.run(sym.run_job("solve_path", {"code_hex": "1f2003d5", "arch": "arm64"}))
        assert r1["verdict"] == "TIMEOUT" and r2["verdict"] == "TIMEOUT"
        assert hits == 2

        r3 = asyncio.run(sym.run_job("solve_path", {"code_hex": "1f2003d5", "arch": "arm64"}))
        assert r3["ok"] is False
        assert r3["status"] == "quarantined"
        assert r3["scope"] == "exact"
        assert hits == 2  # Short-circuited without touching worker

        # Different code_hex is unaffected by exact-tier quarantine
        r_diff = asyncio.run(sym.run_job("solve_path", {"code_hex": "c0035fd6", "arch": "arm64"}))
        assert r_diff["verdict"] == "TIMEOUT"
        assert hits == 3
    finally:
        sym.close()

    # 3. Same for Wasm and JS HTTP-200 status="timeout" payloads
    for plugin_cls, cfg_cls, action, payload in (
        (WasmPlugin, WasmPluginConfig, "call", {"wasm_base64": MINIMAL_WASM_B64, "export": "spin"}),
        (JsPlugin, JsPluginConfig, "simplify", {"code": "while(1){}"}),
    ):
        call_count = 0

        def _make_tf() -> Any:
            def _tf(_slot: UdsWorkerSlot) -> httpx.AsyncBaseTransport:
                def _h(_req: httpx.Request) -> httpx.Response:
                    nonlocal call_count
                    call_count += 1
                    return httpx.Response(200, json={"ok": False, "status": "timeout", "error": "timed out"})

                return httpx.MockTransport(_h)

            return _tf

        p = plugin_cls(cfg_cls(enabled=True, socket_dir=sock_dir), transport_factory=_make_tf())
        try:
            asyncio.run(p.run_job(action, payload))
            asyncio.run(p.run_job(action, payload))
            q_res = asyncio.run(p.run_job(action, payload))
            assert q_res["ok"] is False
            assert q_res["status"] == "quarantined"
            assert q_res["scope"] == "exact"
            assert call_count == 2
        finally:
            p.close()


# ---------------------------------------------------------------------------
# 2. H9: Unidbg post-cooldown health-probe cancel releases slot.busy
#    + immediate dynarmic crash recording before unicorn2 HTTP 400 exit
# ---------------------------------------------------------------------------


def test_h9_cancel_during_post_cooldown_health_probe_releases_slot_busy(tmp_path: Path) -> None:
    sock = tmp_path / "w1.sock"
    sock.write_bytes(b"")
    now_ref = [1000.0]

    async def _run() -> None:
        probe_entered = asyncio.Event()
        release_probe = asyncio.Event()
        block_first_probe = [True]

        class _BlockingHealthTransport(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                if request.url.path == "/health":
                    if block_first_probe[0]:
                        block_first_probe[0] = False
                        probe_entered.set()
                        await release_probe.wait()
                    return httpx.Response(200, json={"ok": True, "busy": False})
                return httpx.Response(200, json={"ok": True, "status": "ok", "ret": 42})

        plugin = UnidbgPlugin(
            UnidbgPluginConfig(enabled=True, socket_dir=tmp_path, timeout_seconds=5.0, queue_wait_seconds=1.0),
            clock=lambda: now_ref[0],
            timeout_cooldown_seconds=1.0,
        )
        plugin._get_client = lambda _slot: httpx.AsyncClient(  # type: ignore[method-assign]
            transport=_BlockingHealthTransport(),
            base_url="http://unidbg-worker",
        )
        try:
            slots = plugin.discover_workers()
            assert len(slots) == 1
            slot = slots[0]
            # Put single worker into post-cooldown needs_health_probe state
            slot.needs_health_probe = True
            slot.cooldown_until = now_ref[0] - 0.1

            # Launch acquisition directly on current loop and cancel while /health probe is in flight
            task = asyncio.create_task(plugin._acquire_worker(exclude=set(), wait_seconds=2.0))
            await asyncio.wait_for(probe_entered.wait(), timeout=2.0)
            assert slot.busy is True

            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

            # slot.busy MUST be released immediately on cancellation!
            assert slot.busy is False
            assert slot.needs_health_probe is True

            # Advance past brief probe-failure cooldown and confirm single-worker pool recovers!
            now_ref[0] += 2.0
            release_probe.set()
            acquired = await plugin._acquire_worker(exclude=set(), wait_seconds=2.0)
            assert acquired is slot
            assert slot.busy is True
            assert slot.needs_health_probe is False
            plugin._release_worker(slot)
            assert slot.busy is False
        finally:
            await plugin.aclose()

    asyncio.run(_run())


def test_h9_dynarmic_crash_followed_by_unicorn2_http_400_records_quarantine_strike(tmp_path: Path) -> None:
    sock = tmp_path / "w1.sock"
    sock.write_bytes(b"")
    seen_backends: list[str | None] = []

    class _CrashThen400Transport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            if request.url.path == "/health":
                return httpx.Response(200, json={"ok": True, "busy": False})
            import json

            body = json.loads(request.content.decode("utf-8"))
            backend = body.get("backend")
            seen_backends.append(backend)
            if backend != "unicorn2":
                raise httpx.RemoteProtocolError("dynarmic SIGSEGV mid-flight")
            return httpx.Response(400, json={"error": "invalid_request_on_fallback"})

    async def _run() -> None:
        plugin = UnidbgPlugin(
            UnidbgPluginConfig(enabled=True, socket_dir=tmp_path, timeout_seconds=5.0, queue_wait_seconds=1.0),
            quarantine_crash_threshold=2,
            quarantine_seconds=3600.0,
        )
        plugin._build_client = lambda _slot, _t, read_margin=0.0: httpx.AsyncClient(  # type: ignore[method-assign]
            transport=_CrashThen400Transport(),
            base_url="http://unidbg-worker",
        )
        sha = "ab" * 32
        try:
            r1 = await plugin.execute_job({"action": "call", "target": "/files/x.so", "entry": "0x100"}, sha256=sha)
            assert r1["ok"] is False and r1["http_status"] == 400
            assert plugin.stats()["quarantined_samples"] == 0

            r2 = await plugin.execute_job({"action": "call", "target": "/files/x.so", "entry": "0x100"}, sha256=sha)
            assert r2["ok"] is False and r2["http_status"] == 400
            assert plugin.stats()["quarantined_samples"] == 1

            calls_before = len(seen_backends)
            r3 = await plugin.execute_job({"action": "call", "target": "/files/x.so", "entry": "0x100"}, sha256=sha)
            assert r3["ok"] is False
            assert r3["status"] == "quarantined"
            assert r3["quarantined"] is True
            assert len(seen_backends) == calls_before
        finally:
            await plugin.aclose()

    asyncio.run(_run())


def test_h9_clean_sample_fault_without_worker_crash_never_quarantines(tmp_path: Path) -> None:
    sock = tmp_path / "w1.sock"
    sock.write_bytes(b"")

    class _CleanSampleFaultTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            if request.url.path == "/health":
                return httpx.Response(200, json={"ok": True, "busy": False})
            return httpx.Response(200, json={"ok": False, "status": "sample_fault", "error": "unmapped read"})

    async def _run() -> None:
        plugin = UnidbgPlugin(
            UnidbgPluginConfig(enabled=True, socket_dir=tmp_path, timeout_seconds=5.0, queue_wait_seconds=1.0),
            quarantine_crash_threshold=1,
            quarantine_seconds=3600.0,
        )
        plugin._build_client = lambda _slot, _t, read_margin=0.0: httpx.AsyncClient(  # type: ignore[method-assign]
            transport=_CleanSampleFaultTransport(),
            base_url="http://unidbg-worker",
        )
        sha = "cd" * 32
        try:
            for _ in range(3):
                res = await plugin.execute_job(
                    {"action": "call", "target": "/files/x.so", "entry": "0x100", "backend": "unicorn2"},
                    sha256=sha,
                )
                assert res["ok"] is False
                assert res["status"] == "sample_fault"
            assert plugin.stats()["quarantined_samples"] == 0
        finally:
            await plugin.aclose()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. H10: Wasmtime write-only Config properties + real SharedMemory signature
# ---------------------------------------------------------------------------


def test_h10_wasm_engine_sets_write_only_config_properties_and_handles_real_shared_memory() -> None:
    engine_mod = _load_module_from_path("astra_wasm_engine", REPO_ROOT / "sidecar/wasm/engine.py")
    seen_configs: list[Any] = []

    class _WriteOnlyWasmtimeConfig:
        """Matches real wasmtime-py Config where setters are write-only (fget=None, hasattr==False)."""

        def __init__(self) -> None:
            self._flags: dict[str, bool] = {}
            seen_configs.append(self)

        def _make_setter(name: str) -> Any:
            def _setter(self: Any, val: bool) -> None:
                self._flags[name] = bool(val)

            return property(None, _setter)

        consume_fuel = _make_setter("consume_fuel")
        cranelift_nan_canonicalization = _make_setter("cranelift_nan_canonicalization")
        wasm_relaxed_simd_deterministic = _make_setter("wasm_relaxed_simd_deterministic")
        wasm_threads = _make_setter("wasm_threads")
        shared_memory = _make_setter("shared_memory")

    # Sanity-check our stub genuinely reproduces wasmtime-py's hasattr() == False trap!
    probe_cfg = _WriteOnlyWasmtimeConfig()
    assert hasattr(probe_cfg, "wasm_threads") is False
    assert hasattr(probe_cfg, "shared_memory") is False

    class _RealSignatureSharedMemory:
        """Matches official wasmtime-py SharedMemory: size(), data_len(), grow(delta), data_ptr() — NO store arg, NO read()/write()."""

        def __init__(self, _engine: Any, _ty: Any) -> None:
            self._pages = 1
            self._buf = (ctypes.c_ubyte * (self._pages * 65_536))()

        def size(self) -> int:
            return self._pages

        def data_len(self) -> int:
            return self._pages * 65_536

        def grow(self, delta: int) -> int:
            if delta < 0:
                raise ValueError("negative delta")
            prev = self._pages
            new_pages = prev + delta
            new_buf = (ctypes.c_ubyte * (new_pages * 65_536))()
            ctypes.memmove(new_buf, self._buf, prev * 65_536)
            self._buf = new_buf
            self._pages = new_pages
            return prev

        def data_ptr(self) -> Any:
            return ctypes.cast(self._buf, ctypes.POINTER(ctypes.c_ubyte))

    class _RegularMemory:
        pass

    class _FakeFuncType:
        def __init__(self, params: list[str], results: list[str]) -> None:
            self.params = params
            self.results = results

    class _FakeFunc:
        def __init__(self, fn: Any, params: list[str], results: list[str]) -> None:
            self._fn = fn
            self._type = _FakeFuncType(params, results)

        def type(self, _store: Any) -> _FakeFuncType:
            return self._type

        def __call__(self, store: Any, *args: Any) -> Any:
            return self._fn(store, *args)

    class _FakeStore:
        def __init__(self, _engine: Any) -> None:
            self._fuel = 0

        def set_fuel(self, fuel: int) -> None:
            self._fuel = fuel

        def get_fuel(self) -> int:
            return self._fuel

    class _FakeMemoryType:
        is_shared = True

    class _FakeImport:
        module = "env"
        name = "memory"
        type = _FakeMemoryType()

    class _FakeModule:
        def __init__(self, _engine: Any, _data: bytes) -> None:
            self.imports = [_FakeImport()]

    class _FakeInstance:
        def __init__(self, shared_mem: _RealSignatureSharedMemory) -> None:
            def _echo_xor(_store: Any, ptr: int, out_ptr: int) -> int:
                # Read 4 bytes written by engine into shared memory at ptr, XOR with 0x55, write to out_ptr
                raw = ctypes.string_at(ctypes.cast(shared_mem.data_ptr(), ctypes.c_void_p).value + ptr, 4)
                xored = bytes(b ^ 0x55 for b in raw)
                ctypes.memmove(ctypes.cast(shared_mem.data_ptr(), ctypes.c_void_p).value + out_ptr, xored, 4)
                return 4

            self._exports = {
                "memory": shared_mem,
                "echo_xor": _FakeFunc(_echo_xor, ["i32", "i32"], ["i32"]),
            }

        def exports(self, _store: Any) -> dict[str, Any]:
            return self._exports

    class _FakeLinker:
        def __init__(self, _engine: Any) -> None:
            self._defined: dict[tuple[str, str], Any] = {}

        def define(self, _store: Any, mod: str, name: str, item: Any) -> None:
            self._defined[(mod, name)] = item

        def instantiate(self, _store: Any, _module: Any) -> _FakeInstance:
            mem = self._defined[("env", "memory")]
            assert isinstance(mem, _RealSignatureSharedMemory)
            return _FakeInstance(mem)

    class _FakeTrap(Exception):
        pass

    fake_wt = SimpleNamespace(
        Config=_WriteOnlyWasmtimeConfig,
        Engine=lambda cfg: ("engine", cfg),
        Module=_FakeModule,
        Store=_FakeStore,
        Linker=_FakeLinker,
        Memory=_RegularMemory,
        SharedMemory=_RealSignatureSharedMemory,
        MemoryType=_FakeMemoryType,
        FuncType=_FakeFuncType,
        Func=_FakeFunc,
        GlobalType=type("GlobalType", (), {}),
        TableType=type("TableType", (), {}),
        Trap=_FakeTrap,
    )

    orig_wt = engine_mod.wasmtime
    try:
        engine_mod.wasmtime = fake_wt

        # 1. action_call: verifies write-only Config flags, SharedMemory grow + write + out_buf + read_memory
        call_res = engine_mod.action_call(
            {
                "wasm_base64": MINIMAL_WASM_B64,
                "export": "echo_xor",
                "memory_writes": [{"offset": 65_536 + 16, "hex": "01020304"}],  # forces SharedMemory.grow(delta)!
                "args": [
                    {"type": "bytes", "hex": "10203040"},
                    {"type": "out_buf", "size": 4},
                ],
                "read_memory": [{"offset": 65_536 + 16, "size": 4}],
            }
        )
        assert call_res["ok"] is True, call_res
        assert call_res["ret"] == 4
        # Verify Config flags were ACTUALLY enabled despite hasattr(cfg, attr) == False!
        cfg = seen_configs[-1]
        assert cfg._flags["consume_fuel"] is True
        assert cfg._flags["wasm_threads"] is True
        assert cfg._flags["shared_memory"] is True
        assert cfg._flags["cranelift_nan_canonicalization"] is True
        assert cfg._flags["wasm_relaxed_simd_deterministic"] is True
        # Verify SharedMemory grow + write + read_memory + out_buffers worked with NO store arg
        assert call_res["read_memory"][0]["hex"] == "01020304"
        out_buf = next(b for b in call_res["out_buffers"] if b["type"] == "out_buf")
        assert out_buf["hex"] == bytes(b ^ 0x55 for b in bytes.fromhex("10203040")).hex()

        # 2. action_memory_dump on SharedMemory works using size()/data_len()/data_ptr() without store arg
        dump_res = engine_mod.action_memory_dump({"wasm_base64": MINIMAL_WASM_B64, "offset": 0, "size": 16})
        assert dump_res["ok"] is True
        assert dump_res["memory_pages"] == 1
        assert dump_res["memory_bytes"] == 65_536
        assert dump_res["hex"] == "00" * 16
    finally:
        engine_mod.wasmtime = orig_wt


# ---------------------------------------------------------------------------
# 4. H2 (unidbg image_base) + Mediums (facade query, is_static, Java harness,
#    coverage_frontier bounded reachability)
# ---------------------------------------------------------------------------


def test_h2_unidbg_image_base_never_calls_raw_jvm_on_control_lane(tmp_path: Path) -> None:
    store = FileStore(tmp_path / "files")
    stored = store.add_export("libdemo.so", lambda s: s.write(_make_elf64_arm64_header()))
    seen_specs: list[dict[str, Any]] = []
    runner_calls: list[tuple[str, dict[str, Any]]] = []
    direct_jvm_calls: list[str] = []

    class _StrictJvmWorkspace:
        runtime = object()  # Marks this as a real JVM-backed workspace

        def __init__(self, metadata_has_base: bool) -> None:
            self._metadata_has_base = metadata_has_base

        def contains(self, program_id: str) -> bool:
            return program_id == "prog_h2"

        def source_of(self, program_id: str) -> dict[str, Any]:
            assert program_id == "prog_h2"
            src: dict[str, Any] = {"file_id": stored.file_id}
            if self._metadata_has_base:
                src["image_base"] = "0x200000"
            return src

        def get(self, program_id: str) -> Any:
            direct_jvm_calls.append(program_id)
            raise AssertionError("Direct control-lane getCurrentProgram().getImageBase() is forbidden!")

    class _FakeRunner:
        async def run_async(self, name: str, kwargs: dict[str, Any] | None = None) -> dict[str, Any]:
            runner_calls.append((name, dict(kwargs or {})))
            assert name == "program_info"
            return {"program_id": "prog_h2", "image_base": "00300000"}

    class _OkTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            import json

            if request.url.path == "/v1/jobs":
                seen_specs.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, json={"ok": True, "status": "ok"})

    sock = tmp_path / "w1.sock"
    sock.write_bytes(b"")

    async def _run() -> None:
        plugin = UnidbgPlugin(
            UnidbgPluginConfig(enabled=True, socket_dir=tmp_path, timeout_seconds=5.0, queue_wait_seconds=1.0),
        )
        plugin._build_client = lambda _slot, _t, read_margin=0.0: httpx.AsyncClient(  # type: ignore[method-assign]
            transport=_OkTransport(),
            base_url="http://unidbg-worker",
        )
        try:
            # Case 1: cached metadata image_base resolves with ZERO runner or direct JVM calls
            ws_cached = _StrictJvmWorkspace(metadata_has_base=True)
            assert _lookup_program_image_base(ws_cached, "prog_h2") == 0x200000
            reg1 = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(reg1, ws_cached, plugin, file_store=store, runner=_FakeRunner())
            r1 = await reg1.get("unidbg_emulate").handler(action="call", program_id="prog_h2", entry="0x1000")
            assert r1["ok"] is True
            assert seen_specs[-1]["ghidra_image_base"] == "0x200000"
            assert runner_calls == []
            assert direct_jvm_calls == []

            # Case 2: no cached metadata -> routes via runner.run_async("program_info"), NEVER direct workspace.get()
            ws_uncached = _StrictJvmWorkspace(metadata_has_base=False)
            assert _lookup_program_image_base(ws_uncached, "prog_h2") == 0
            reg2 = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(reg2, ws_uncached, plugin, file_store=store, runner=_FakeRunner())
            r2 = await reg2.get("unidbg_emulate").handler(action="call", program_id="prog_h2", entry="0x1000")
            assert r2["ok"] is True
            assert seen_specs[-1]["ghidra_image_base"] == "0x300000"
            assert runner_calls == [("program_info", {"program_id": "prog_h2"})]
            assert direct_jvm_calls == []

            # Case 3: real JVM workspace without runner/locks still refuses direct unlocked workspace.get()
            reg3 = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(reg3, ws_uncached, plugin, file_store=store)
            r3 = await reg3.get("unidbg_emulate").handler(action="call", program_id="prog_h2", entry="0x1000")
            assert r3["ok"] is True
            assert "ghidra_image_base" not in seen_specs[-1]
            assert direct_jvm_calls == []
        finally:
            await plugin.aclose()

    asyncio.run(_run())


def test_medium_facade_analyze_wasm_accepts_query_and_unidbg_forwards_is_static(tmp_path: Path) -> None:
    store = FileStore(tmp_path / "files")
    stored = store.add_export("libjni.so", lambda s: s.write(_make_elf64_arm64_header()))

    wasm_jobs: list[tuple[str, dict[str, Any]]] = []
    unidbg_specs: list[dict[str, Any]] = []

    class _FakeWasmPlugin:
        config = SimpleNamespace(enabled=True, files_mount="/files", max_input_bytes=32 * 1024 * 1024)

        async def run_job(self, action: str, payload: dict[str, Any], *, timeout_seconds: float | None = None) -> dict[str, Any]:
            wasm_jobs.append((action, dict(payload)))
            return {"ok": True, "status": "ok", "hits": []}

    class _FakeUnidbgPlugin:
        config = SimpleNamespace(enabled=True, files_mount="/files", outbox_dir=tmp_path / "outbox")

        async def execute_job(self, spec: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            unidbg_specs.append(dict(spec))
            return {"ok": True, "status": "ok", "ret": 0}

    internal = ToolRegistry()
    internal.register(
        ToolDefinition(
            name="program_list",
            description="输入输出与副作用：列出程序。\n何时使用：测试。",
            handler=lambda: [],
        )
    )

    class _MinimalRunner:
        _locks = None

        async def run_async(self, name: str, kwargs: dict[str, Any] | None = None) -> Any:
            return {"name": name, "kwargs": kwargs}

        def run_sync(self, name: str, kwargs: dict[str, Any] | None = None) -> Any:
            return {"name": name, "kwargs": kwargs}

    public = build_facade_registry(
        internal,
        _MinimalRunner(),
        workspace=SimpleNamespace(),
        file_store=store,
        wasm_plugin=_FakeWasmPlugin(),
        unidbg_plugin=_FakeUnidbgPlugin(),
        enabled_groups=("wasm", "unidbg"),
    )

    analyze_tool = public.get("analyze")
    emulate_tool = public.get("emulate")
    assert analyze_tool is not None and emulate_tool is not None
    assert "query" in inspect.signature(analyze_tool.handler).parameters
    assert "is_static" in inspect.signature(emulate_tool.handler).parameters

    async def _run() -> None:
        # 1. Public analyze(engine="wasm", action="search", query="foo") works without TypeError!
        res_search = await analyze_tool.handler(
            engine="wasm",
            action="search",
            query="secret_token",
            args={"wasm_base64": MINIMAL_WASM_B64},
        )
        assert res_search["ok"] is True
        assert wasm_jobs[-1][0] == "search"
        assert wasm_jobs[-1][1]["ascii"] == "secret_token"

        res_strings = await analyze_tool.handler(
            engine="wasm",
            action="strings",
            query="flag{",
            args={"wasm_base64": MINIMAL_WASM_B64},
        )
        assert res_strings["ok"] is True
        assert wasm_jobs[-1][0] == "strings"
        assert wasm_jobs[-1][1]["contains"] == "flag{"

        # 2. Public emulate(action="call", ..., is_static=False) AND args={"is_static": False} forward is_static
        r_top = await emulate_tool.handler(
            action="call",
            file_id=stored.file_id,
            entry="com/example/Crypto->sign([B)[B",
            is_static=False,
        )
        assert r_top["ok"] is True
        assert unidbg_specs[-1]["is_static"] is False

        r_args = await emulate_tool.handler(
            action="call",
            file_id=stored.file_id,
            entry="com/example/Crypto->sign([B)[B",
            args={"is_static": True},
        )
        assert r_args["ok"] is True
        assert unidbg_specs[-1]["is_static"] is True

        with pytest.raises(ToolInputError):
            await emulate_tool.handler(
                action="call",
                file_id=stored.file_id,
                entry="com/example/Crypto->sign([B)[B",
                args={"is_static": "false"},
            )

    asyncio.run(_run())


def test_medium_universal_harness_fallback_offset_reports_offset_space() -> None:
    java_src = (
        REPO_ROOT / "sidecar/unidbg/src/main/java/com/ghidramcp/unidbg/UniversalHarness.java"
    ).read_text(encoding="utf-8")
    # Ensure AddressResolution preserves alternateSpace for both directions and fallback uses it
    assert 'new AddressResolution(ghidraVa, "ghidra_va", true, true, offsetVa, "offset", null)' in java_src
    assert 'new AddressResolution(offsetVa, "offset", true, true, ghidraVa, "ghidra_va", null)' in java_src
    assert "resolvedSpace = addrRes.alternateSpace" in java_src
    assert 'hookVa = altVa; resolvedSpace = "ghidra_va";' not in java_src


def test_medium_coverage_frontier_bounds_giant_unhit_graph_without_quadratic_bitset() -> None:
    # Build a 6,000-function linear call chain: fn_0 (hit) -> fn_1 -> fn_2 -> ... -> fn_5999 (all unhit)
    num_funcs = 6_000
    functions: dict[int, StaticFunction] = {}
    blocks: dict[int, StaticBlock] = {}
    for i in range(num_funcs):
        fn_off = 0x100000 + i * 0x40
        callee = (0x100000 + (i + 1) * 0x40,) if (i + 1) < num_funcs else ()
        blk = StaticBlock(
            offset=fn_off,
            function_offset=fn_off,
            end_offset=fn_off + 0x20,
            successors=(),
            callees=callee,
        )
        blocks[fn_off] = blk
        functions[fn_off] = StaticFunction(
            offset=fn_off,
            name=f"fn_{i}",
            end_offset=fn_off + 0x40,
            blocks=(blk,),
            callees=callee,
            is_entry=(i == 0),
        )
    smap = StaticProgramMap(functions=functions, blocks=blocks, entry_offsets=(0x100000,))
    call_adj = smap.all_call_adjacency()

    tracemalloc.start()
    try:
        idx = _UnhitReachabilityIndex(
            smap,
            hit_blocks={0x100000},
            hit_functions={0x100000},
            call_adj=call_adj,
            func_seed_nodes=[0x100040],
        )
        downstream = idx.downstream_from_func(0x100040)
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert idx.bounded_mode is True
    assert idx.truncated is True
    assert len(downstream) == DEFAULT_MAX_DOWNSTREAM_PER_FRONTIER
    assert idx._func_scc_masks == []
    assert idx._block_scc_masks == []
    assert peak_bytes < 16 * 1024 * 1024, f"Peak memory unexpectedly high: {peak_bytes} bytes"

    # End-to-end extract_frontiers on the same giant chain stays bounded and deterministic
    frontiers = extract_frontiers(smap, [0x100000])
    assert len(frontiers) == 1
    assert len(frontiers[0].downstream_functions) == DEFAULT_MAX_DOWNSTREAM_PER_FRONTIER
    assert frontiers[0].downstream_functions[0] == 0x100040

    # Small cyclic graphs remain 100% exact in bitset mode
    small_f0 = StaticFunction(
        offset=0x1000,
        name="entry",
        end_offset=0x1040,
        blocks=(StaticBlock(offset=0x1000, function_offset=0x1000, end_offset=0x1020, callees=(0x2000,)),),
        callees=(0x2000,),
        is_entry=True,
    )
    small_f1 = StaticFunction(
        offset=0x2000,
        name="a",
        end_offset=0x2040,
        blocks=(StaticBlock(offset=0x2000, function_offset=0x2000, end_offset=0x2020, callees=(0x3000,)),),
        callees=(0x3000,),
    )
    small_f2 = StaticFunction(
        offset=0x3000,
        name="b",
        end_offset=0x3040,
        blocks=(StaticBlock(offset=0x3000, function_offset=0x3000, end_offset=0x3020, callees=(0x2000,)),),
        callees=(0x2000,),
    )
    small_map = StaticProgramMap(
        functions={0x1000: small_f0, 0x2000: small_f1, 0x3000: small_f2},
        blocks={0x1000: small_f0.blocks[0], 0x2000: small_f1.blocks[0], 0x3000: small_f2.blocks[0]},
        entry_offsets=(0x1000,),
    )
    small_idx = _UnhitReachabilityIndex(
        small_map,
        hit_blocks={0x1000},
        hit_functions={0x1000},
        call_adj=small_map.all_call_adjacency(),
        func_seed_nodes=[0x2000],
    )
    assert small_idx.bounded_mode is False
    assert small_idx.truncated is False
    assert small_idx.downstream_from_func(0x2000) == (0x2000, 0x3000)


def test_real_concurrent_slot_client_initialization_is_thread_safe_and_closes_losers(tmp_path: Path) -> None:
    """Hardens soft concurrency test: actually races threads inside _get_client construction."""
    sock = tmp_path / "worker-1.sock"
    sock.write_bytes(b"")
    plugin = SymExecPlugin(SymExecPluginConfig(enabled=True, socket_dir=tmp_path))
    slot = plugin.discover_workers()[0]

    async def _run() -> None:
        loop = asyncio.get_running_loop()
        built_clients: list[httpx.AsyncClient] = []
        barrier = threading.Barrier(4, timeout=5.0)
        orig_async_client = httpx.AsyncClient
        import ghidra_mcp._uds_pool as uds_mod

        def _racing_client(**kwargs: Any) -> httpx.AsyncClient:
            try:
                barrier.wait()
            except threading.BrokenBarrierError:
                pass
            c = orig_async_client(**kwargs)
            built_clients.append(c)
            return c

        # Force 4 threads to call _get_client concurrently on the same loop while AsyncClient construction synchronizes
        orig_get_running_loop = uds_mod.asyncio.get_running_loop
        uds_mod.httpx.AsyncClient = _racing_client  # type: ignore[misc]
        uds_mod.asyncio.get_running_loop = lambda: loop  # type: ignore[assignment]
        try:
            results = await asyncio.gather(*[asyncio.to_thread(plugin._get_client, slot) for _ in range(4)])
        finally:
            uds_mod.httpx.AsyncClient = orig_async_client  # type: ignore[misc]
            uds_mod.asyncio.get_running_loop = orig_get_running_loop
        await asyncio.sleep(0.05)

        # Every thread receives the single winning client, and all 3 losing clients are closed!
        winner = slot._client
        assert winner is not None and not winner.is_closed
        assert all(c is winner for c in results)
        losers = [c for c in built_clients if c is not winner]
        assert len(losers) == 3
        assert all(c.is_closed for c in losers)
        await plugin.aclose()

    asyncio.run(_run())
