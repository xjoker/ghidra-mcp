"""Regression tests for opt53 unidbg & symexec sidecar fixes.

Covers:
1. Unidbg single-point address resolution:
   - Python forwards raw addresses + optional address_space + ghidra_image_base without
     subtracting image_base (fixing iOS module.base=0 and Android 0x100000 offset 0x1a7ba0).
   - UniversalHarness.java resolves ONCE via module.getRegions() and reports partial/unmapped
     read_memory with unmapped_ranges instead of silently zero-filling.
   - resolve_indirect records per-site site_resolutions, aborts before init/entry when
     sitesHooked == 0, and Python never fabricates sites_hooked = len(br_offsets).
   - br_regs accepts both dict[str, str] and list[str].
2. SymExec ARM64 slice_trace fixes:
   - Up-front target_reg validation against the arch register model before lifting.
   - ARM64 SIMD/FP registers (q0..q31, v0..v31, d0..d31, s0..s31, h0..h31, b0..b31) are
     skipped/havoced cleanly with skipped_instructions + warnings instead of crashing.
   - slice_trace output carries mode="linear_window", length_unit="bytes", and warns on
     computed indirect branches (br/blr).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import struct
import tempfile
from typing import Any

import pytest

from ghidra_mcp.files import FileStore
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.symexec_plugin import SymExecPlugin, SymExecPluginConfig
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.symexec_plugin_tools import (
    _is_supported_reg_for_arch,
    register_symexec_plugin_tools,
)
from ghidra_mcp.tools.unidbg_plugin_tools import register_unidbg_plugin_tools
from ghidra_mcp.unidbg_plugin import UnidbgPlugin, UnidbgPluginConfig

REPO_ROOT = Path(__file__).resolve().parents[1]
UNIVERSAL_HARNESS_JAVA = (
    REPO_ROOT / "sidecar" / "unidbg" / "src" / "main" / "java" / "com" / "ghidramcp" / "unidbg" / "UniversalHarness.java"
)
SYMEXEC_ENGINE_PY = REPO_ROOT / "sidecar" / "symexec" / "engine.py"


def _make_elf64_arm64() -> bytes:
    buf = bytearray(64)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # 64-bit
    buf[5] = 1  # little-endian
    buf[6] = 1
    struct.pack_into("<H", buf, 16, 3)  # ET_DYN
    struct.pack_into("<H", buf, 18, 183)  # EM_AARCH64
    return bytes(buf)


def _make_macho64_arm64() -> bytes:
    buf = bytearray(32)
    struct.pack_into("<I", buf, 0, 0xFEEDFACF)  # MH_MAGIC_64
    struct.pack_into("<I", buf, 4, 0x0100000C)  # CPU_TYPE_ARM64
    return bytes(buf)


class _MockUdsServer:
    """Minimal asyncio Unix Domain Socket HTTP/1.1 mock server for sidecar tests."""

    def __init__(self, socket_path: Path, handler: Any) -> None:
        self.socket_path = socket_path
        self.handler = handler
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        if self.socket_path.exists():
            self.socket_path.unlink()
        self._server = await asyncio.start_unix_server(self._handle_client, path=str(self.socket_path))

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        if self.socket_path.exists():
            self.socket_path.unlink()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await reader.readuntil(b"\r\n\r\n")
        except asyncio.IncompleteReadError:
            writer.close()
            return
        lines = raw_head.decode("latin-1").split("\r\n")
        req_line = lines[0].split(" ")
        method, path = req_line[0], req_line[1]
        content_len = 0
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                if k.strip().lower() == "content-length":
                    content_len = int(v.strip())
        body_bytes = await reader.readexactly(content_len) if content_len > 0 else b""
        body = json.loads(body_bytes.decode("utf-8")) if body_bytes else None
        status, payload = self.handler(method, path, body)
        resp_bytes = json.dumps(payload).encode("utf-8")
        head = (
            f"HTTP/1.1 {status} OK\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(resp_bytes)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("latin-1")
        writer.write(head + resp_bytes)
        await writer.drain()
        writer.close()


class _FakeAddr:
    def __init__(self, offset: int) -> None:
        self._offset = offset

    def getOffset(self) -> int:
        return self._offset


class _FakeProgram:
    def __init__(self, image_base: int, lang_id: str = "AARCH64:LE:64:v8A") -> None:
        self._image_base = image_base
        self._lang_id = lang_id

    def getImageBase(self) -> _FakeAddr:
        return _FakeAddr(self._image_base)

    def getLanguageID(self) -> str:
        return self._lang_id


class _FakeWorkspace:
    def __init__(self, entries: dict[str, tuple[str, int]]) -> None:
        self._entries = entries

    def contains(self, pid: str) -> bool:
        return pid in self._entries

    def get(self, pid: str) -> Any:
        _, base = self._entries[pid]
        return type("API", (), {"getCurrentProgram": lambda self_: _FakeProgram(base)})()

    def resolve_program_id(self, pid: str, *, include_restorable: bool = True) -> str:
        _ = include_restorable
        if pid in self._entries:
            return pid
        raise KeyError(pid)

    def source_of(self, pid: str) -> dict[str, Any]:
        fid, base = self._entries[pid]
        return {"file_id": fid, "image_base": hex(base)}

    def list_restorable(self) -> list[dict[str, Any]]:
        return []


@pytest.fixture
def uds_dir() -> Path:
    with tempfile.TemporaryDirectory(prefix="opt53_uds_", dir="/tmp") as td:
        yield Path(td)


# ------------------------------------------------------------------ 1. Unidbg tests


def test_unidbg_single_point_address_forwarding_ios_and_android(tmp_path: Path, uds_dir: Path) -> None:
    """Python must NOT subtract image_base; it forwards raw addresses + ghidra_image_base + address_space."""
    store = FileStore(tmp_path / "store")
    stored_ios = store.add_export("target_ios.macho", lambda s: s.write(_make_macho64_arm64()))
    stored_elf = store.add_export("libtarget.so", lambda s: s.write(_make_elf64_arm64()))

    ws = _FakeWorkspace(
        {
            "prog_ios": (stored_ios.file_id, 0x100000000),
            "prog_android": (stored_elf.file_id, 0x100000),
        }
    )
    seen_specs: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if path == "/health":
            return 200, {"status": "ok"}
        assert isinstance(body, dict)
        seen_specs.append(body)
        return 200, {"ok": True, "status": "ok"}

    async def _run() -> None:
        srv = _MockUdsServer(uds_dir / "w1.sock", _handler)
        await srv.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, timeout_seconds=5.0, queue_wait_seconds=1.0)
            )
            reg = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(reg, workspace=ws, unidbg_plugin=plugin, file_store=store)
            tool = reg.get("unidbg_emulate")
            assert tool is not None

            # Case 1: iOS Ghidra VA 0x114bcf2e4 MUST NOT be subtracted down to 0x14bcf2e4 in Python
            res_ios = await tool.handler(
                action="call",
                program_id="prog_ios",
                entry="0x100004000",
                address_space="ghidra_va",
                read_memory=[
                    {"address": "0x114bcf2e4", "size": 64},
                    {"address": "0x14bcf2e4", "size": 32, "address_space": "offset"},
                ],
            )
            assert res_ios["ok"] is True
            spec_ios = seen_specs[-1]
            assert spec_ios["address_space"] == "ghidra_va"
            assert spec_ios["ghidra_image_base"] == "0x100000000"
            assert spec_ios["read_memory"] == [
                {"address": "0x114bcf2e4", "size": 64},
                {"address": "0x14bcf2e4", "size": 32, "address_space": "offset"},
            ]

            # Case 2: Android ELF relative offset 0x1a7ba0 (>= 0x100000) MUST NOT have 0x100000 subtracted
            res_elf = await tool.handler(
                action="resolve_indirect",
                program_id="prog_android",
                entry="0x1000",
                br_offsets=["0x1a7ba0", "0x1b0004"],
                br_regs=["x8", "x9"],
                address_space="offset",
            )
            assert res_elf["ok"] is True
            spec_elf = seen_specs[-1]
            assert spec_elf["address_space"] == "offset"
            assert spec_elf["ghidra_image_base"] == "0x100000"
            assert spec_elf["br_offsets"] == ["0x1a7ba0", "0x1b0004"]
            assert spec_elf["br_regs"] == {"0x1a7ba0": "x8", "0x1b0004": "x9"}

            # Case 3: Invalid address_space rejected cleanly
            with pytest.raises(ToolInputError, match="address_space"):
                await tool.handler(
                    action="call",
                    program_id="prog_android",
                    entry="0x1000",
                    address_space="invalid_space",
                )
        finally:
            await srv.close()

    asyncio.run(_run())


def test_unidbg_br_regs_list_and_dict_and_no_sites_hooked_backfill(tmp_path: Path, uds_dir: Path) -> None:
    """br_regs accepts list[str] and dict[str, str]; Python never fabricates sites_hooked."""
    store = FileStore(tmp_path / "store")
    stored_so = store.add_export("libind.so", lambda s: s.write(_make_elf64_arm64()))
    seen_specs: list[dict[str, Any]] = []
    worker_mode = {"omit_sites_hooked": False, "zero_hooked": False}

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if path == "/health":
            return 200, {"status": "ok"}
        assert isinstance(body, dict)
        seen_specs.append(body)
        if worker_mode["zero_hooked"]:
            return 200, {
                "ok": False,
                "status": "no_sites_hooked",
                "sites_requested": len(body.get("br_offsets", [])),
                "sites_hooked": 0,
                "sites_hit": 0,
                "insns_executed": 0,
                "observed_edges": [],
                "site_resolutions": [
                    {
                        "requested": off,
                        "resolved_va": None,
                        "hooked": False,
                        "rejected_reason": "out_of_module_regions",
                    }
                    for off in body.get("br_offsets", [])
                ],
            }
        if worker_mode["omit_sites_hooked"]:
            return 200, {"ok": True, "status": "ok", "observed_edges": []}
        return 200, {"ok": True, "status": "ok", "sites_hooked": 2, "observed_edges": []}

    async def _run() -> None:
        srv = _MockUdsServer(uds_dir / "w1.sock", _handler)
        await srv.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, timeout_seconds=5.0, queue_wait_seconds=1.0)
            )
            reg = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(reg, workspace=None, unidbg_plugin=plugin, file_store=store)
            tool = reg.get("unidbg_emulate")
            assert tool is not None

            # 1. Single-element list broadcasts to all br_offsets
            res1 = await tool.handler(
                action="resolve_indirect",
                file_id=stored_so.file_id,
                br_offsets=["0x1040", "0x1100"],
                br_regs=["X8"],
            )
            assert res1["ok"] is True
            assert seen_specs[-1]["br_regs"] == {"0x1040": "x8", "0x1100": "x8"}

            # 2. Matching-length list zips 1-to-1
            res2 = await tool.handler(
                action="resolve_indirect",
                file_id=stored_so.file_id,
                br_offsets=["0x1040", "0x1100"],
                br_regs=["x8", "x9"],
            )
            assert res2["ok"] is True
            assert seen_specs[-1]["br_regs"] == {"0x1040": "x8", "0x1100": "x9"}

            # 3. Mismatched list length raises ToolInputError
            with pytest.raises(ToolInputError, match="br_regs"):
                await tool.handler(
                    action="resolve_indirect",
                    file_id=stored_so.file_id,
                    br_offsets=["0x1040", "0x1100"],
                    br_regs=["x8", "x9", "x10"],
                )

            # 4. Omitted sites_hooked is NOT fabricated to len(br_offsets)
            worker_mode["omit_sites_hooked"] = True
            res_omit = await tool.handler(
                action="resolve_indirect",
                file_id=stored_so.file_id,
                br_offsets=["0x1040", "0x1100"],
            )
            assert "sites_hooked" not in res_omit

            # 5. sites_hooked == 0 gets diagnostic hint (NOT apply_deobfuscation hint)
            worker_mode["omit_sites_hooked"] = False
            worker_mode["zero_hooked"] = True
            res_zero = await tool.handler(
                action="resolve_indirect",
                file_id=stored_so.file_id,
                br_offsets=["0xdeadbeef"],
            )
            assert res_zero["sites_hooked"] == 0
            assert res_zero["insns_executed"] == 0
            assert "site_resolutions" in res_zero["next_step_hint"]
            assert "apply_deobfuscation" not in res_zero["next_step_hint"]
        finally:
            await srv.close()

    asyncio.run(_run())


def test_universal_harness_java_opt53_contracts() -> None:
    """Verify UniversalHarness.java implements single-point region resolution, unmapped_ranges, and zero-hook early stop."""
    src = UNIVERSAL_HARNESS_JAVA.read_text(encoding="utf-8")

    # Single-point address resolution via module.getRegions()
    assert "private static long effectiveModuleBase(Module module)" in src
    assert "private static boolean isMappedInModuleRegions(long va, Module module)" in src
    assert "private static AddressResolution resolveTargetAddress(" in src
    assert 'getGhidraImageBase(spec)' in src
    assert 'getAddressSpace(spec)' in src
    assert "resolveHexTargetVa(" not in src

    # Detailed memory read reporting unmapped_ranges & partial status
    assert "private static MemoryReadResult safeReadMemoryDetailed(" in src
    assert 'item.add("unmapped_ranges", formatUnmappedRanges(mr.unmappedRanges));' in src
    assert 'item.addProperty("status", "partial");' in src
    assert 'item.addProperty("partial", true);' in src

    # resolve_indirect per-site status + early stop BEFORE init/entry when sitesHooked == 0
    assert "private static final class SiteResolution" in src
    assert 'response.add("site_resolutions", collector.toSiteResolutionsJsonArray());' in src
    early_stop_idx = src.index('if ("resolve_indirect".equals(action) && indirectCollector.sitesHooked == 0)')
    init_idx = src.index("runAndroidInitFunctions(")
    assert early_stop_idx < init_idx, "zero-hook early stop must execute before Android/iOS init"
    assert '"no_sites_hooked"' in src


# ------------------------------------------------------------------ 2. SymExec tests


def test_symexec_target_reg_validation_and_slice_trace_metadata(uds_dir: Path) -> None:
    """symexec_plugin_tools validates target_reg up-front and sets mode/length_unit on slice_trace."""
    seen_jobs: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if path == "/health":
            return 200, {"status": "ok", "engine": "z3+capstone+sympy", "actions": ["slice_trace"]}
        assert isinstance(body, dict)
        seen_jobs.append(body)
        return 200, {
            "ok": True,
            "target_reg": body["target_reg"],
            "simplified": "x1 + 16",
            "slice_length": 1,
        }

    async def _run() -> None:
        srv = _MockUdsServer(uds_dir / "worker-1.sock", _handler)
        await srv.start()
        try:
            plugin = SymExecPlugin(
                SymExecPluginConfig(enabled=True, socket_dir=uds_dir, timeout_seconds=5.0, queue_wait_seconds=1.0)
            )
            reg = ToolRegistry(enabled_groups=("symexec",))
            register_symexec_plugin_tools(reg, plugin=plugin, workspace=None)
            tool = reg.get("sym_analyze")
            assert tool is not None

            # 1. Rejects q0 on arm64 BEFORE dispatching to worker (echoes target_reg and arch)
            with pytest.raises(ToolInputError) as exc_info:
                await tool.handler(
                    action="slice_trace",
                    args={
                        "target_reg": "q0",
                        "arch": "arm64",
                        "trace": [{"address": "0x1000", "mnemonic": "add", "op_str": "x0, x1, #1"}],
                    },
                )
            assert "q0" in str(exc_info.value)
            assert "arm64" in str(exc_info.value)
            assert len(seen_jobs) == 0

            # 2. Rejects x86 register on arm64 and arm64 register on x86_64
            with pytest.raises(ToolInputError) as exc_info2:
                await tool.handler(
                    action="slice_trace",
                    args={
                        "target_reg": "eax",
                        "arch": "arm64",
                        "code_hex": "00040091",
                    },
                )
            assert "eax" in str(exc_info2.value)
            assert "arm64" in str(exc_info2.value)

            with pytest.raises(ToolInputError) as exc_info3:
                await tool.handler(
                    action="solve_indirect",
                    args={
                        "target_reg": "x0",
                        "arch": "x86_64",
                        "code_hex": "90",
                    },
                )
            assert "x0" in str(exc_info3.value)
            assert "x86_64" in str(exc_info3.value)
            assert len(seen_jobs) == 0

            # 3. Valid scalar target_reg succeeds and carries mode + length_unit
            res = await tool.handler(
                action="slice_trace",
                args={
                    "target_reg": "x0",
                    "arch": "arm64",
                    "trace": [{"address": "0x1000", "mnemonic": "add", "op_str": "x0, x1, #0x10"}],
                },
            )
            assert res["ok"] is True
            assert res["mode"] == "linear_window"
            assert res["length_unit"] == "bytes"
            assert len(seen_jobs) == 1
        finally:
            await srv.close()

    asyncio.run(_run())


def test_symexec_reg_model_coverage_and_engine_contracts() -> None:
    """Verify register model helper and engine.py SIMD/FP skip + linear_window warning contracts."""
    assert _is_supported_reg_for_arch("x0", "arm64") is True
    assert _is_supported_reg_for_arch("w30", "arm64") is True
    assert _is_supported_reg_for_arch("sp", "arm64") is True
    assert _is_supported_reg_for_arch("q0", "arm64") is False
    assert _is_supported_reg_for_arch("v15", "arm64") is False
    assert _is_supported_reg_for_arch("d31", "arm64") is False
    assert _is_supported_reg_for_arch("r0", "arm") is True
    assert _is_supported_reg_for_arch("rax", "x86_64") is True
    assert _is_supported_reg_for_arch("eax", "x86") is True

    engine_src = SYMEXEC_ENGINE_PY.read_text(encoding="utf-8")
    assert "_ARM64_SIMD_FP_REG_RE" in engine_src
    assert "def _find_arm64_simd_fp_regs(" in engine_src
    assert '"mode": "linear_window"' in engine_src
    assert '"length_unit": "bytes"' in engine_src
    assert '"skipped_instructions": skipped_instructions' in engine_src
    assert '"warnings": warnings' in engine_src
    assert "unsupported target_reg" in engine_src
