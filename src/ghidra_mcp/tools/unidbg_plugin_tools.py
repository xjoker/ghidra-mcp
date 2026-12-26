"""可选 `unidbg-sidecar` 隔离仿真插件工具注册（group="unidbg"，仅显式启用后挂载）。"""

from __future__ import annotations

import asyncio
import base64
import binascii
import copy
import inspect
import math
import re
import struct
from collections.abc import Callable, Mapping, Sequence
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from mcp.types import ToolAnnotations

from .. import apk, archives
from ..archives import ArchiveError
from ..coverage_frontier import (
    CoverageProbeConfig,
    DEFAULT_MAX_BLOCKS,
    DEFAULT_MAX_EDGES,
    DEFAULT_MAX_ENV_BLOCKS,
    DEFAULT_MAX_FRONTIER_SOLVES,
    DEFAULT_MAX_ROUNDS,
    DEFAULT_SNAPSHOT_MB,
    DEFAULT_SOLVE_TIMEOUT_MS,
    DEFAULT_STALL_ROUNDS,
    DEFAULT_TOTAL_BUDGET_MS,
    StaticProgramMap,
    make_symexec_plugin_runner,
    normalize_probe_input_item,
    parse_offset as _parse_frontier_offset,
    run_coverage_frontier_probe,
)
from ..evidence_store import record_evidence_run
from ..files import FileStoreError
from ..registry import ToolDefinition, ToolRegistry
from ..trace_folder import fold_trace_to_pseudocode
from ..unidbg_plugin import (
    MAX_TIMEOUT_SECONDS,
    UnidbgPlugin,
    annotate_backend_fallback_degraded,
)
from .navigation import ToolInputError

_EMULATE_ANNOTATIONS = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False)
_UNIDBG_ACTIONS = frozenset({"unpack", "call", "batch_oracle", "dump", "trace", "resolve_indirect", "coverage_probe", "snippet", "rules", "unquarantine", "status", "help"})
_SUPPORTED_ARCHES, _SUPPORTED_PLATFORMS, _SUPPORTED_BACKENDS = frozenset({"arm64", "arm32"}), frozenset({"android", "ios"}), frozenset({"dynarmic", "unicorn2"})
_ARCH_ALIASES = {"arm": "arm32", "armv7": "arm32", "armv7a": "arm32", "armeabi": "arm32", "armeabi-v7a": "arm32", "thumb": "arm32", "thumb2": "arm32", "aarch64": "arm64", "arm64-v8a": "arm64", "arm64e": "arm64"}
_SUPPORTED_ADDRESS_SPACES = frozenset({"auto", "ghidra_va", "runtime_va", "offset"})
_RULES_OPS = frozenset({"get", "load", "save", "set", "delete", "list", "help"})
_FAILED_JOB_STATUSES = frozenset({"timeout", "quarantined", "crash", "segfault", "sigsegv", "worker_crash", "oom", "client_error", "files_mount_mismatch", "infra_fault"})
_MOUNT_MISMATCH_HINT = (
    "检测到基础设施挂载不一致（files_mount_mismatch）：目标文件在服务端 FileStore 中存在，"
    "但 unidbg worker 返回无法找到或不可读。请确认 worker 的 /files 挂载目录与 FileStore 根目录一致"
    "并具备跨 UID 只读权限，再调用 emulate(action='status') 核对 files_root_exists 与 files_store_id。"
)
_SETUP_CALL_ACTIONS = frozenset({"call", "batch_oracle", "trace", "resolve_indirect", "coverage_probe"})
_MAX_ARCHIVE_MEMBER_EXTRACT_BYTES, _MAX_SIBLING_LIBS, _MAX_SIBLING_LIB_BYTES = 512 * 1024 * 1024, 8, 32 * 1024 * 1024
_MAX_BR_OFFSETS, _MAX_HITS_PER_SITE, _MAX_SETUP_CALLS = 256, 4096, 64
_MAX_READ_MEMORY_ENTRIES, _MAX_READ_MEMORY_SIZE, _MAX_TRACE_ENTRIES = 16, 65536, 16384
_MAX_ELF_DYNAMIC_BYTES, _MAX_ELF_STRTAB_BYTES = 256 * 1024, 4 * 1024 * 1024
_ANDROID_SYSTEM_LIBS = frozenset({
    "libc.so", "libm.so", "libdl.so", "liblog.so", "libz.so", "libandroid.so", "libEGL.so", "libOpenSLES.so",
    "libjnigraphics.so", "libmediandk.so", "libcamera2ndk.so", "libaaudio.so", "libnativewindow.so", "libsync.so",
    "libvulkan.so", "libstdc++.so", "libneuralnetworks.so", "libbinder_ndk.so", "libicuuc.so", "libicui18n.so",
})
_ELF_MAGIC, _MH_MAGIC_64, _MH_CIGAM_64 = b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"
_FAT_MAGICS = (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca")
_ALLOWED_ARG_TYPES = frozenset({
    "int", "int32", "int64", "long", "ptr", "bool", "boolean", "str", "cstr", "cstring", "buffer", "bytes", "hex",
    "base64", "out_buf", "null", "jni_env", "jstring", "jbytearray", "jintarray", "jobjectarray", "jstringarray",
})
_ALLOWED_LIMITS_KEYS = frozenset({
    "timeout_ms", "max_insns", "max_instructions", "init_max_insns", "init_max_instructions",
    "max_dump_mb", "max_trace_entries", "batch_snapshot_mb",
    "snapshot_mode", "symexec_mode", "max_rounds", "stall_rounds", "max_blocks", "max_edges",
    "max_env_blocks", "snapshot_mb", "coverage_include_init", "max_frontier_solves",
    "solve_timeout_ms", "total_budget_ms", "enable_seed_mutations",
})
_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
_HAS_HEX_LETTER_RE = re.compile(r"[a-fA-F]")
_HEX_FILE_ID_PREFIX_RE = re.compile(r"^[0-9a-fA-F]{8,64}$")
_BYTES_ARG_TYPES = frozenset({"buffer", "bytes", "hex", "base64", "out_buf", "jbytearray"})
_BYTES_VALUE_KEYS = ("value_hex", "hex", "value_b64", "base64", "value")
_ALLOWED_EXTRA_KEYS = frozenset({
    "topic", "all", "sha256", "key", "op", "rules", "rule", "merge", "entry", "call_args", "batch_args",
    "open", "br_offsets", "br_regs", "max_hits_per_site", "setup_calls", "stop_on_setup_error",
    "dump_address", "dump_size", "read_memory", "capture_dirty", "trace_mode", "trace_include_init",
    "max_trace_entries", "address_space", "ghidra_image_base", "arch", "platform", "target", "file_id", "program_id",
    "apk_path", "member", "package_name", "profile", "limits", "backend", "ingest_on_error",
    "address", "size", "module", "jni_class", "jni_method", "memory_writes", "auto_map", "pre_state", "native_hooks",
    "thumb", "deterministic_env", "batch_isolation", "fold_trace", "fold_max_lines", "dump_relocated_data",
    "inline_overlay", "code_hex", "base_address", "inputs", "env_overrides", "coverage_include_init",
    "snapshot_mode", "snapshot_mb", "max_rounds", "stall_rounds", "max_blocks", "max_edges", "max_env_blocks",
    "max_frontier_solves", "solve_timeout_ms", "total_budget_ms", "enable_seed_mutations", "symexec_mode",
    "static_map", "frontier_traces", "dynamic_call_edges", "is_static",
})
_INT32_ARG_TYPES, _INT64_ARG_TYPES = frozenset({"int", "int32"}), frozenset({"long", "int64", "ptr"})
_SNIPPET_ARCHES, _PRE_STATE_KEYS, _NATIVE_HOOK_KINDS = frozenset({"arm64", "arm32", "thumb"}), frozenset({"memory_writes", "registers", "auto_map"}), ("replace", "tap", "set", "skip")
_ORACLE_HEX_KEYS = ("value_hex", "bytes_hex", "data_hex", "result_hex", "hex", "hex_value")
_ORACLE_NON_HEX_TYPES = frozenset({"string", "bool", "float", "double", "void"})
_BARE_EVEN_HEX_MIN8_RE = re.compile(r"^[0-9a-fA-F]{8,}$")
_FOLD_TRACE_NON_TRACE_WARNING = "fold_trace is only active when action='trace'"
_OVERLAY_HANDLE_NOTE = "Full overlay stored in evidence_store; pass evidence_run_id to inspect(kind='memory') or inline_overlay=True to return all slots."


def _is_seq(val: Any) -> bool:
    return isinstance(val, Sequence) and not isinstance(val, (str, bytes))


def _run_coro_sync(coro: Any, *, plugin: UnidbgPlugin | None = None) -> Any:
    owner = plugin.owner_loop if plugin is not None else UnidbgPlugin.owner_loop
    try:
        running = asyncio.get_running_loop()
    except RuntimeError:
        running = None
    if running is not None and running is owner.current_loop:
        raise RuntimeError("不能在 Unidbg 专属事件循环线程内同步重入 _run_coro_sync")
    return owner.run_sync(coro)


def _build_rules_schema_doc() -> dict[str, Any]:
    return {
        "ops": {"list": "列出规则库全部 key；空库自动附带 schema_hint。", "get": "读取指定 key 规则（别名 load）。", "save": "保存规则（别名 set；默认 merge=True）。", "delete": "删除指定 key 规则。", "help": "返回本 schema 与示例。"},
        "storage_and_precedence": "按 key（sha256 或 package_name）持久化为 JSON；按 package_name -> sha256 -> 内联 rules 顺序深度合并。",
        "match_keys": {"format": "精确 JNI signature 字符串。", "method_signature": "<class/Path>-><method>(<params>)<ret>", "field_signature": "<class/Path>-><field>:<desc>", "constructor_signature": "<class/Path>-><init>(<params>)V"},
        "return_types_and_value_formats": {"string": "'Pixel 7' / {'kind':'const','value':'Pixel 7'}", "int": "42 / '0x2a'", "long": "123456789", "bool": "true/false", "bytes_hex": "{'kind':'byte_array','hex':'deadbeef'}", "int_array": "[1,2,3]", "null": "null / {'kind':'null'}", "profile_var": "{'kind':'profile_var','key':'android_id'}", "apk_field": "{'kind':'apk_field','field':'package_name'}"},
        "example_save_call": {"action": "rules", "package_name": "com.example.app", "args": {"op": "save", "merge": True}, "rules": {"android/os/Build->MODEL:Ljava/lang/String;": "Pixel 7", "com/example/App->getBuildVersion()I": {"kind": "const", "value": 34}, "com/example/App->getTimestamp()J": 1700000000000, "com/example/App->isDebug()Z": False, "t/b->a(I[B)[B": {"kind": "byte_array", "hex": "deadbeef01020304"}, "com/example/App->getOptionalTag()Ljava/lang/String;": {"kind": "null"}}},
    }


def _build_batch_oracle_schema_doc() -> dict[str, Any]:
    return {
        "top_level_field": "results",
        "description": "将 batch_results / results / outputs 确定性归一化到顶层 results 列表。",
        "item_schema": {"ok": "bool", "index": "int", "return_type": "str | None", "result": "Any", "value_hex": "str | None", "error": "str | None"},
        "example_results": [
            {"ok": True, "index": 0, "return_type": "bytes", "result": "deadbeef", "value_hex": "deadbeef", "error": None},
            {"ok": True, "index": 1, "return_type": "int", "result": 42, "value_hex": "0x2a", "error": None},
            {"ok": False, "index": 2, "return_type": None, "result": None, "value_hex": None, "error": "NullPointerException"},
        ],
    }


_HELP_ACTION_SPECS: dict[str, tuple[list[str], list[str], str]] = {
    "unpack": (["target OR file_id OR program_id"], ["arch(auto|arm64|arm32)", "platform(auto|android|ios)", "profile", "apk_path", "rules", "auto_stub", "limits", "capture_dirty", "read_memory", "open", "sha256", "package_name"], "在隔离 unidbg 容器中加载并脱壳，提取 .init_array/JNI_OnLoad 脏内存与解密字符串；open=True 时自动入库 outbox 产物。"),
    "call": (["(target OR file_id OR program_id)", "entry"], ["call_args", "args.setup_calls", "args.stop_on_setup_error", "capture_dirty", "dump_address", "dump_size", "read_memory", "arch", "platform", "profile", "apk_path", "rules", "auto_stub", "limits"], "调用指定 native 导出函数、JNI 方法或偏移地址；支持 setup_calls、capture_dirty、dump_address/dump_size 与嵌套数组自动装箱。"),
    "batch_oracle": (["(target OR file_id OR program_id)", "entry", "batch_args"], ["args.setup_calls", "args.stop_on_setup_error", "arch", "platform", "profile", "apk_path", "rules", "auto_stub", "limits"], "批量输入多组参数调用同一目标函数；返回归一化 results 列表。"),
    "dump": (["target OR file_id OR program_id"], ["entry", "call_args", "address", "size", "dump_address", "dump_size", "capture_dirty", "read_memory", "open", "arch", "platform", "profile", "rules", "limits"], "执行后将内存转储写入共享 outbox 并自动入库返回 file_id。"),
    "trace": (["(target OR file_id OR program_id)", "entry"], ["call_args", "args.setup_calls", "args.stop_on_setup_error", "trace_mode", "trace_include_init", "max_trace_entries", "br_offsets", "br_regs", "max_hits_per_site", "capture_dirty", "read_memory", "arch", "platform", "profile", "rules", "auto_stub", "limits(max_insns,max_trace_entries,timeout_ms)"], "启用 Unicorn2 后端执行带指令上限的轻量追踪。"),
    "resolve_indirect": (["(target OR file_id OR program_id)", "br_offsets(1..256)"], ["br_regs", "entry", "call_args", "args.setup_calls", "args.stop_on_setup_error", "max_hits_per_site", "arch", "platform", "profile", "apk_path", "rules", "auto_stub", "limits"], "在 Unicorn2 后端针对 br_offsets 注册单指令钩子，采集 observed_edges。"),
    "coverage_probe": (["target OR file_id OR program_id"], ["entry", "call_args", "args.inputs", "args.env_overrides", "args.static_map", "args.max_rounds(1..128)", "args.stall_rounds(0..128)", "args.max_blocks", "args.max_edges", "args.max_env_blocks", "args.snapshot_mode(auto|full_mem_snapshot|register_stack_reset|none)", "args.coverage_include_init", "args.max_frontier_solves(0..32)", "args.solve_timeout_ms(50..15000)", "args.total_budget_ms(500..120000)", "args.enable_seed_mutations", "args.symexec_mode(auto|flip_branch|solve_path|off)", "args.frontier_traces", "args.dynamic_call_edges", "args.setup_calls", "rules", "auto_stub", "limits"], "采集 Unicorn2 基本块覆盖率、环境阻塞归因（env_blocks）与有界混合前沿探索，输出 6 类详尽函数分类。"),
    "snippet": (["args.code_hex(2..16384 bytes)"], ["arch(arm64|arm32|thumb)", "args.base_address", "args.pre_state", "call_args", "read_memory", "limits(max_instructions)"], "零镜像加载微执行：直接执行原始 ARM64/ARM32/Thumb 机器码片段。"),
    "rules": ([], ["op(list|get|save|delete|help)", "key(sha256|package_name)", "rules", "merge"], "读写声明式 JSON JNI/syscall stub 规则库。"),
    "unquarantine": ([], ["sha256", "args.all(bool)"], "手动解除指定 sha256 或全部样本的毒样本隔离状态。"),
    "status": ([], [], "探测全部已发现 worker 的 /health 状态、断路器与毒样本隔离信息。"),
    "help": ([], ["args.topic(rules|batch_oracle|<action>)"], "返回 unidbg_emulate 参数说明、规则/输出 schema 与插件统计；支持 iOS Mach-O（platform='ios'）。"),
}
_CALL_ARGS_DESC: dict[str, tuple[Any, str]] = {
    "jni_env": ({"type": "jni_env"}, "自动传入 JNIEnv* 指针（仅适用于原生地址/符号入口；含 '->' 的 JNI 方法入口会自动注入 JNIEnv*）。"),
    "jstring": ({"type": "jstring", "value": "hello"}, "显式构造 JNI jstring。"),
    "jbytearray": ({"type": "jbytearray", "value_b64": "AQID"}, "构造 JNI jbyteArray（value_b64/value_hex/value）。"),
    "jintarray": ({"type": "jintarray", "values": [1, 2, 3]}, "构造 JNI jintArray。"),
    "jobjectarray": ({"type": "jobjectarray", "elements": ["a", {"type": "jbytearray", "value_hex": "deadbeef"}]}, "显式构造 JNI jobjectArray。"),
    "jstringarray": ({"type": "jstringarray", "elements": ["POST", "host", "/api"]}, "显式构造 JNI String[]。"),
    "out_buf": ({"type": "out_buf", "size": 64}, "堆上分配可写输出缓冲区并在调用后回读。"),
    "nested_array_autoboxing": (["POST", "host", "/api"], "嵌套 JSON 数组自动递归装箱为 JNI jobjectArray。"),
}


def _build_help_payload(plugin: UnidbgPlugin, *, topic: str | None = None) -> dict[str, Any]:
    rules_schema, batch_schema = _build_rules_schema_doc(), _build_batch_oracle_schema_doc()
    actions = {k: {"required": list(r), "optional": list(o), "summary": s} for k, (r, o, s) in _HELP_ACTION_SPECS.items()}
    payload: dict[str, Any] = {
        "tool": "unidbg_emulate", "status": plugin.stats(), "actions": actions,
        "call_args_descriptors": {k: {"shape": sh, "description": d} for k, (sh, d) in _CALL_ARGS_DESC.items()},
        "argument_conventions": {
            "schema": {
                "call_args_types": sorted(_ALLOWED_ARG_TYPES), "args_keys": sorted(_ALLOWED_EXTRA_KEYS),
                "pre_state_keys": sorted(_PRE_STATE_KEYS), "native_hooks_kinds": list(_NATIVE_HOOK_KINDS),
                "bytes_prefill_keys": list(_BYTES_VALUE_KEYS),
                "note": "未知 args 键/call_args type 显式拒绝；memory_writes/auto_map/pre_state/native_hooks/thumb/deterministic_env/dump_relocated_data 透传（顶层 auto_map 自动作为 memory_writes 默认值）；trace 加 fold_trace=true 返回 folded_trace；dump 支持 address/size 或 dump_address/dump_size；响应含 materialized_args/hook_events。",
            },
            "top_level_secondary_args": "br_offsets/br_regs/max_hits_per_site/setup_calls/stop_on_setup_error/dump_address/dump_size/read_memory/capture_dirty 均支持顶层或 args 字典内。",
            "setup_calls": "可选 setup_calls（最多 64 项 {entry, call_args?, is_static?}）与 stop_on_setup_error（默认 True）。",
            "jobjectArray_autoboxing": "call_args 中的嵌套 JSON 数组自动递归装箱为 JNI jobjectArray。",
            "capture_dirty": "可选 capture_dirty（bool）：捕获目标模块脏内存页与变更摘要。",
            "read_memory": "可选 read_memory（最多 16 项 {address, size|length}，1..65536 字节）。",
        },
        "rules_schema": rules_schema, "batch_oracle_output_schema": batch_schema,
    }
    if isinstance(topic, str) and (norm := topic.strip().lower()):
        if norm in ("rules", "batch_oracle"):
            k, v = ("rules_schema", rules_schema) if norm == "rules" else ("batch_oracle_output_schema", batch_schema)
            return {"tool": "unidbg_emulate", "topic": norm, "status": payload["status"], "action_spec": actions[norm], k: v}
        if norm in actions:
            return {"tool": "unidbg_emulate", "topic": norm, "status": payload["status"], "action_spec": actions[norm]}
        payload.update({"topic": norm, "available_topics": sorted(actions)})
    return payload


def _extract_dump_entries(result: Mapping[str, Any]) -> list[tuple[str, str]]:
    entries, seen = [], set()

    def _add(raw: Any, pref: Any = None) -> None:
        if isinstance(raw, str) and (rel := raw.strip()) and rel not in seen:
            seen.add(rel)
            disp = pref.strip() if isinstance(pref, str) and pref.strip() else Path(rel).name
            entries.append((rel, disp or "unidbg_dump.bin"))

    for key in ("dump_path", "dump_file", "outbox_file", "unpacked_file"):
        _add(result.get(key))
    for lk in ("dump_paths", "dump_files", "dumps", "outbox_files", "unpacked_files"):
        if _is_seq(rl := result.get(lk)):
            for it in rl:
                if isinstance(it, str):
                    _add(it)
                elif isinstance(it, Mapping):
                    _add(next((it.get(k) for k in ("dump_path", "outbox_file", "filename", "file", "path") if it.get(k)), None), it.get("name") or it.get("filename"))
    return entries


def _ingest_outbox_files(plugin: UnidbgPlugin, file_store: Any | None, result: Mapping[str, Any]) -> list[dict[str, Any]]:
    outbox_dir = plugin.config.outbox_dir
    if outbox_dir is None or file_store is None or not (entries := _extract_dump_entries(result)):
        return []
    root, out = outbox_dir.resolve(), []
    ingested_paths: set[Path] = set()
    for rel, disp in entries:
        if rel.startswith("/outbox/"):
            sub_rel = rel.removeprefix("/outbox/").lstrip("/")
            cand = (root / sub_rel) if sub_rel else (root / Path(rel).name)
        elif Path(rel).is_absolute():
            cand = root / Path(rel).name
        else:
            cand = root / rel
        try:
            res = cand.resolve(strict=True)
            if not res.is_relative_to(root) or not res.is_file() or res in ingested_paths:
                continue
            data = res.read_bytes()
        except OSError:
            continue
        ingested_paths.add(res)
        stored = file_store.add_export(disp, lambda s, p=data: s.write(p), kind="export")
        try:
            res.unlink(missing_ok=True)
        except OSError:
            pass
        out.append({"file_id": stored.file_id, "name": stored.name, "size_bytes": stored.size_bytes, "sha256": stored.sha256})
    return out


@dataclass(frozen=True, slots=True)
class _ResolvedTarget:
    target: str
    sha256: str | None = None
    local_path: Path | None = None
    apk_path: str | None = None
    apk_local_path: Path | None = None
    sibling_libs: tuple[str, ...] = ()


def _extract_apk_package_name(apk_local_path: Path | None) -> str | None:
    if apk_local_path is None or not apk_local_path.is_file():
        return None
    try:
        with archives.open_zip(apk_local_path) as zf:
            if "AndroidManifest.xml" not in zf.namelist():
                return None
            raw = archives.read_member(zf, "AndroidManifest.xml", 8 * 1024 * 1024)
        pkg = apk.parse_axml(raw).attributes.get("package")
        return pkg.strip() if isinstance(pkg, str) and pkg.strip() else None
    except Exception:
        return None


def _scan_dyn_entries(dyn_data: bytes, *, is_64: bool, endian: str) -> tuple[list[int], int | None, int | None]:
    sz, fmt = (16, f"{endian}qQ") if is_64 else (8, f"{endian}iI")
    needed, strtab_va, strsz = [], None, None
    for i in range(min(len(dyn_data) // sz, 4096)):
        tag, val = struct.unpack_from(fmt, dyn_data, i * sz)
        if tag == 0:
            break
        if tag == 1:
            needed.append(val)
        elif tag == 5:
            strtab_va = val
        elif tag == 10:
            strsz = val
    return needed, strtab_va, strsz


def _parse_elf_dt_needed(path: Path) -> list[str]:
    try:
        fsz = path.stat().st_size
        if fsz < 52:
            return []
        with path.open("rb") as st:
            ehdr = st.read(64)
            if len(ehdr) < 52 or ehdr[:4] != _ELF_MAGIC or ehdr[5] not in (1, 2):
                return []
            endian, is_64 = ("<" if ehdr[5] == 1 else ">"), ehdr[4] == 2
            if ehdr[4] not in (1, 2) or (is_64 and len(ehdr) < 64):
                return []
            e_phoff, e_shoff = struct.unpack_from(f"{endian}{'QQ' if is_64 else 'II'}", ehdr, 32 if is_64 else 28)
            e_phent, e_phnum, e_shent, e_shnum = struct.unpack_from(f"{endian}HHHH", ehdr, 54 if is_64 else 42)
            needed_offs: list[int] = []
            strtab = b""
            if e_phoff > 0 and 0 < e_phnum <= 256 and e_phent >= (56 if is_64 else 32) and e_phoff + e_phnum * e_phent <= fsz:
                st.seek(e_phoff)
                phd = st.read(e_phnum * e_phent)
                loads, dyn_off, dyn_sz = [], 0, 0
                for i in range(e_phnum):
                    off = i * e_phent
                    if is_64:
                        pt, _, po, pv, _, pf = struct.unpack_from(f"{endian}IIQQQQ", phd, off)
                    else:
                        pt, po, pv, _, pf = struct.unpack_from(f"{endian}IIIII", phd, off)
                    if pt == 1 and pf > 0:
                        loads.append((pv, pv + pf, po))
                    elif pt == 2 and pf > 0:
                        dyn_off, dyn_sz = po, pf
                if 0 < dyn_off < fsz and dyn_sz > 0:
                    st.seek(dyn_off)
                    needed_offs, sv, ssz = _scan_dyn_entries(st.read(min(dyn_sz, _MAX_ELF_DYNAMIC_BYTES, fsz - dyn_off)), is_64=is_64, endian=endian)
                    if needed_offs and sv is not None:
                        so = next((fo + (sv - vs) for vs, ve, fo in loads if vs <= sv < ve), sv if sv < fsz else None)
                        if so is not None and 0 <= so < fsz:
                            st.seek(so)
                            strtab = st.read(min(ssz if ssz and ssz > 0 else fsz - so, _MAX_ELF_STRTAB_BYTES, fsz - so))
            if (not needed_offs or not strtab) and e_shoff > 0 and 0 < e_shnum <= 4096 and e_shent >= (64 if is_64 else 40) and e_shoff + e_shnum * e_shent <= fsz:
                st.seek(e_shoff)
                shd = st.read(e_shnum * e_shent)
                sfmt, sdisp, strfmt = (f"{endian}QQI", 24, f"{endian}QQ") if is_64 else (f"{endian}III", 16, f"{endian}II")
                for i in range(e_shnum):
                    off = i * e_shent
                    if struct.unpack_from(f"{endian}I", shd, off + 4)[0] != 6:
                        continue
                    sho, shs, shl = struct.unpack_from(sfmt, shd, off + sdisp)
                    if not (0 <= shl < e_shnum) or sho >= fsz or shs <= 0:
                        continue
                    sto, sts = struct.unpack_from(strfmt, shd, shl * e_shent + sdisp)
                    if sto >= fsz or sts <= 0:
                        continue
                    st.seek(sho)
                    needed_offs, _, _ = _scan_dyn_entries(st.read(min(shs, _MAX_ELF_DYNAMIC_BYTES, fsz - sho)), is_64=is_64, endian=endian)
                    if needed_offs:
                        st.seek(sto)
                        strtab = st.read(min(sts, _MAX_ELF_STRTAB_BYTES, fsz - sto))
                        break
    except (OSError, struct.error):
        return []
    libs, seen = [], set()
    for so in needed_offs:
        if 0 <= so < len(strtab):
            end = strtab.find(b"\x00", so)
            raw = strtab[so:] if end == -1 else strtab[so:end]
            name = raw.decode("utf-8", errors="ignore").strip() if 0 < len(raw) <= 256 else ""
            if name and "/" not in name and "\\" not in name and ".." not in name and name not in seen:
                seen.add(name)
                libs.append(name)
    return libs


def _extract_sibling_dt_needed(file_store: Any, *, parent: Any, member: str, local_path: Path, mount: str) -> tuple[str, ...]:
    posix = PurePosixPath(member)
    abi_dir = posix.parent.as_posix()
    if not abi_dir or abi_dir == ".":
        return ()
    cands = [lib for lib in _parse_elf_dt_needed(local_path) if lib != posix.name and lib not in _ANDROID_SYSTEM_LIBS and not lib.startswith("libGLES")]
    if not cands or not callable(bfn := getattr(file_store, "blob_path", None)):
        return ()
    try:
        pblob = Path(bfn(parent.file_id))
        if not pblob.is_file():
            return ()
        with archives.open_zip(pblob) as zf:
            infos = {i.filename: i for i in zf.infolist() if not i.is_dir()}
    except Exception:
        return ()
    find_ext = getattr(file_store, "find_extracted", None)
    out: list[str] = []
    for lib in cands:
        if len(out) >= _MAX_SIBLING_LIBS:
            break
        smem = f"{abi_dir}/{lib}"
        if (info := infos.get(smem)) is None or not (0 < info.file_size <= _MAX_SIBLING_LIB_BYTES):
            continue
        stored = find_ext(parent.file_id, smem) if callable(find_ext) else None
        if stored is None:
            try:
                ext = archives.extract(file_store, parent, [smem], max_bytes=_MAX_SIBLING_LIB_BYTES)
            except ArchiveError:
                continue
            if not ext:
                continue
            stored = ext[0].stored
        out.append(f"{mount}/{stored.file_id}/data/{stored.name}")
    return tuple(out)


def _sniff_binary_target(path: Path) -> tuple[str | None, str | None]:
    try:
        with path.open("rb") as st:
            head = st.read(4096)
    except OSError:
        return None, None
    if len(head) < 4:
        return None, None
    m = head[:4]
    if m == _ELF_MAGIC and len(head) >= 20 and head[5] in (1, 2):
        em = struct.unpack(f"{'<' if head[5] == 1 else '>'}H", head[18:20])[0]
        return ("arm32", "android") if (head[4] == 1 and em == 40) else (("arm64", "android") if (head[4] == 2 and em == 183) else (None, None))
    if m in (_MH_MAGIC_64, _MH_CIGAM_64) and len(head) >= 8:
        return ("arm64", "ios") if struct.unpack(f"{'<' if m == _MH_MAGIC_64 else '>'}I", head[4:8])[0] == 0x0100000C else (None, None)
    if m in _FAT_MAGICS and len(head) >= 8:
        endian = ">" if m in (_FAT_MAGICS[0], _FAT_MAGICS[2]) else "<"
        nfat = struct.unpack(f"{endian}I", head[4:8])[0]
        step = 32 if m in (_FAT_MAGICS[2], _FAT_MAGICS[3]) else 20
        if 1 <= nfat <= 20:
            for idx in range(nfat):
                off = 8 + idx * step
                if off + 4 <= len(head) and struct.unpack(f"{endian}I", head[off : off + 4])[0] == 0x0100000C:
                    return "arm64", "ios"
    return None, None


def _call_restorable(fn: Callable[..., Any], *args: Any) -> Any:
    try:
        return fn(*args, include_restorable=True)
    except TypeError:
        return fn(*args)


def _lookup_program_source(workspace: Any, program_id: str) -> tuple[Mapping[str, Any] | None, Mapping[str, Any] | None]:
    if not (raw_pid := program_id.strip()):
        return None, None
    rpid = raw_pid
    if callable(res := getattr(workspace, "resolve_program_id", None)):
        try:
            rpid = str(_call_restorable(res, raw_pid))
        except Exception:
            pass
    if callable(sof := getattr(workspace, "source_of", None)):
        try:
            if isinstance(src := sof(rpid), Mapping):
                return src, None
        except Exception:
            pass
    for attr in ("list_open", "list_programs"):
        if not callable(lfn := getattr(workspace, attr, None)):
            continue
        try:
            entries = _call_restorable(lfn)
        except Exception:
            continue
        if not _is_seq(entries):
            continue
        exact, prefs = None, []
        for it in entries:
            if not isinstance(it, Mapping) or not (ipid := str(it.get("program_id") or "").strip()):
                continue
            if ipid in (rpid, raw_pid):
                exact = it
                break
            if ipid.startswith(raw_pid):
                prefs.append(it)
        if (m := exact or (prefs[0] if len(prefs) == 1 else None)) is not None:
            return (m["source"] if isinstance(m.get("source"), Mapping) else None), m
    if callable(ifn := getattr(workspace, "get_program_metadata", None) or getattr(workspace, "program_metadata", None)):
        try:
            if isinstance(meta := ifn(rpid), Mapping):
                return (meta["source"] if isinstance(meta.get("source"), Mapping) else None), meta
        except Exception:
            pass
    return None, None


def _extract_archive_member(file_store: Any, parent: Any, member: str) -> Any:
    if callable(fext := getattr(file_store, "find_extracted", None)) and (ex := fext(parent.file_id, member)) is not None:
        return ex
    try:
        extracted = archives.extract(file_store, parent, [member], max_bytes=_MAX_ARCHIVE_MEMBER_EXTRACT_BYTES)
    except ArchiveError as exc:
        raise ToolInputError(f"无法提取归档成员 '{member}'") from exc
    if not extracted:
        raise ToolInputError(f"无法提取归档成员 '{member}'")
    return extracted[0].stored


def _resolve_local_target_path(*, resolved_target: str, mount: str, file_store: Any | None) -> Path | None:
    if not resolved_target:
        return None
    if resolved_target.startswith(f"{mount}/") and file_store is not None and hasattr(file_store, "root"):
        if rel := resolved_target[len(mount) + 1 :]:
            try:
                root = Path(file_store.root).resolve()
                cand = (root / rel).resolve()
                if cand.is_relative_to(root) and cand.is_file():
                    return cand
            except OSError:
                pass
    try:
        return d if (d := Path(resolved_target)).is_file() else None
    except OSError:
        return None


def _is_bare_target_name(raw: str, mount: str) -> bool:
    if not raw or "/" in raw or "\\" in raw:
        return False
    return not (mount and raw.startswith(mount))


def _match_workspace_program_by_name(workspace: Any, name: str) -> tuple[Mapping[str, Any] | None, Mapping[str, Any] | None]:
    if workspace is None or not name:
        return None, None
    matches: list[tuple[Mapping[str, Any] | None, Mapping[str, Any]]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for attr in ("list_open", "list_programs"):
        if not callable(lfn := getattr(workspace, attr, None)):
            continue
        try:
            entries = _call_restorable(lfn)
        except Exception:
            continue
        if not _is_seq(entries):
            continue
        for it in entries:
            if not isinstance(it, Mapping) or str(it.get("name") or "").strip() != name:
                continue
            src = it["source"] if isinstance(it.get("source"), Mapping) else None
            pid = str(it.get("program_id") or "").strip()
            if src is None and pid and callable(sof := getattr(workspace, "source_of", None)):
                try:
                    if isinstance(cand_src := sof(pid), Mapping):
                        src = cand_src
                except Exception:
                    pass
            sfid = str((src.get("file_id") if isinstance(src, Mapping) else None) or it.get("file_id") or "").strip()
            smem = str((src.get("member") if isinstance(src, Mapping) else None) or it.get("member") or "").strip()
            bp = str((src.get("binary_path") if isinstance(src, Mapping) else None) or it.get("binary_path") or "").strip()
            dedup = (sfid or pid, smem, bp)
            if dedup in seen_keys:
                continue
            seen_keys.add(dedup)
            matches.append((src, it))
    if not matches:
        return None, None
    if len(matches) == 1:
        return matches[0]
    active = [m for m in matches if str(m[1].get("state") or "").strip().lower() == "active"]
    if len(active) == 1:
        return active[0]
    raise ToolInputError(f"target 名称 '{name}' 匹配到多个程序，请改传 file_id 或 program_id")


def _match_file_store_by_name(file_store: Any, name: str) -> tuple[str | None, Any | None]:
    if file_store is None or not name:
        return None, None
    entries: Any = None
    for attr in ("list_files", "list"):
        if callable(lfn := getattr(file_store, attr, None)):
            try:
                entries = lfn()
            except Exception:
                entries = None
            if _is_seq(entries):
                break
    if not _is_seq(entries):
        return None, None
    matches: list[tuple[str, str, Any]] = []
    seen_fids: set[str] = set()
    for item in entries:
        if isinstance(item, Mapping):
            iname = str(item.get("name") or "").strip()
            ifid = str(item.get("file_id") or "").strip()
            isha = str(item.get("sha256") or "").strip().lower()
        else:
            iname = str(getattr(item, "name", "") or "").strip()
            ifid = str(getattr(item, "file_id", "") or "").strip()
            isha = str(getattr(item, "sha256", "") or "").strip().lower()
        if iname != name or not ifid or ifid in seen_fids:
            continue
        seen_fids.add(ifid)
        matches.append((ifid, isha, item))
    if not matches:
        return None, None
    if len(matches) == 1:
        return matches[0][0], matches[0][2]
    distinct_shas = {sha for _, sha, _ in matches if sha}
    if len(distinct_shas) == 1:
        return matches[0][0], matches[0][2]
    raise ToolInputError(f"target 名称 '{name}' 在文件存储中匹配到多个不同文件，请改传 file_id 或 program_id")


def _is_existing_local_file(path: Path | None) -> bool:
    if path is None:
        return False
    try:
        return path.is_file()
    except OSError:
        return False


def _reclassify_mount_mismatch(res: dict[str, Any], *, local_file_exists: bool) -> dict[str, Any]:
    if not local_file_exists or res.get("ok") is True:
        return res
    if str(res.get("status") or "").strip().lower() == "files_mount_mismatch" and res.get("infra_fault") is True:
        res.setdefault("next_step_hint", _MOUNT_MISMATCH_HINT)
        return res
    msg = " ".join(str(res[k]) for k in ("error", "message") if isinstance(res.get(k), str))
    if "target binary not found or unreadable" not in msg.lower():
        return res
    orig_status = res.get("status")
    if isinstance(orig_status, str) and orig_status and orig_status != "files_mount_mismatch":
        res.setdefault("original_status", orig_status)
    res["ok"] = False
    res["status"] = "files_mount_mismatch"
    res["infra_fault"] = True
    res["next_step_hint"] = _MOUNT_MISMATCH_HINT
    return res


def _resolve_apk_path_to_mount(
    *, raw_apk: str, mount: str, file_store: Any | None
) -> tuple[str, Path | None]:
    text = raw_apk.strip()
    if not text:
        return "", None
    if text == mount or text.startswith(f"{mount}/"):
        return text, _resolve_local_target_path(resolved_target=text, mount=mount, file_store=file_store)

    def _bpath(fid: str) -> Path | None:
        if file_store is None or not callable(bfn := getattr(file_store, "blob_path", None)):
            return None
        try:
            return c if (c := Path(bfn(fid))).is_file() else None
        except Exception:
            return None

    def _by_fid(fid: str) -> tuple[str, Path | None] | None:
        if file_store is None or not fid:
            return None
        if callable(gfn := getattr(file_store, "get", None)):
            try:
                st = gfn(fid)
                if st is not None:
                    return f"{mount}/{st.file_id}/data/{st.name}", _bpath(st.file_id)
            except Exception:
                pass
        if _HEX_FILE_ID_PREFIX_RE.fullmatch(fid):
            low = fid.lower()
            entries: Any = None
            for attr in ("list_files", "list"):
                if callable(lfn := getattr(file_store, attr, None)):
                    try:
                        entries = lfn()
                    except Exception:
                        entries = None
                    if _is_seq(entries):
                        break
            if _is_seq(entries):
                matched: list[tuple[str, str]] = []
                seen: set[str] = set()
                for item in entries:
                    ifid = str((item.get("file_id") if isinstance(item, Mapping) else getattr(item, "file_id", "")) or "").strip()
                    iname = str((item.get("name") if isinstance(item, Mapping) else getattr(item, "name", "")) or "").strip()
                    if ifid and ifid.lower().startswith(low) and ifid not in seen:
                        seen.add(ifid)
                        matched.append((ifid, iname))
                if len(matched) == 1:
                    mfid, mname = matched[0]
                    return f"{mount}/{mfid}/data/{mname}", _bpath(mfid)
                if len(matched) > 1:
                    raise ToolInputError("apk_path 前缀匹配到多个文件，请提供完整的 file_id")
        return None

    if text.lower().startswith("file:"):
        cand_id = text[5:].strip()
        if (hit := _by_fid(cand_id)) is not None:
            return hit
        raise ToolInputError("apk_path 指定的 file:<file_id> 在文件存储中不存在，请检查 file_id")

    if file_store is not None:
        # 1. Exact file_id or 8+ hex prefix
        if "/" not in text and "\\" not in text:
            if (hit := _by_fid(text)) is not None:
                return hit
            # 2. Bare filename in FileStore (e.g., "app.apk")
            fs_fid, fs_item = _match_file_store_by_name(file_store, text)
            if fs_fid:
                if (hit := _by_fid(fs_fid)) is not None:
                    return hit
                item_name = str((fs_item.get("name") if isinstance(fs_item, Mapping) else getattr(fs_item, "name", text)) or text).strip()
                return f"{mount}/{fs_fid}/data/{item_name}", _bpath(fs_fid)
        else:
            # 3. Host FileStore path (e.g. /data/projects/files/<id>/data/<name>) or relative files/<id>/data/... or <id>/data/...
            norm_posix = text.replace("\\", "/")
            if hasattr(file_store, "root"):
                try:
                    root = Path(file_store.root).resolve()
                    cand = Path(text).resolve()
                    if cand.is_relative_to(root):
                        rel = cand.relative_to(root).as_posix()
                        parts = [p for p in rel.split("/") if p]
                        if parts and (hit := _by_fid(parts[0])) is not None:
                            return hit
                        return f"{mount}/{rel}", cand if cand.is_file() else None
                except OSError:
                    pass
            trimmed = norm_posix.lstrip("/")
            if trimmed.startswith("files/"):
                trimmed = trimmed[len("files/"):]
            parts = [p for p in trimmed.split("/") if p]
            if parts and (hit := _by_fid(parts[0])) is not None:
                return hit
            if parts and len(parts) == 1:
                fs_fid, fs_item = _match_file_store_by_name(file_store, parts[0])
                if fs_fid and (hit := _by_fid(fs_fid)) is not None:
                    return hit
        raise ToolInputError("apk_path 无法在文件存储中解析，请传入已上传 APK 的 file_id、file:<file_id>、文件名或 /files/... 挂载路径")

    return text, _resolve_local_target_path(resolved_target=text, mount=mount, file_store=file_store)


def _resolve_target_and_sha(
    *, plugin: UnidbgPlugin, workspace: Any, file_store: Any | None, target: str | None, file_id: str | None,
    program_id: str | None, sha256: str | None, apk_path: str | None = None, member: str | None = None,
) -> _ResolvedTarget:
    mount = plugin.config.files_mount.rstrip("/")
    rt = str(target or "").strip()
    rsha = str(sha256 or "").strip().lower() or None
    rapk_raw = str(apk_path or "").strip() or None
    lpath = apk_lpath = None
    rapk: str | None = None
    if rapk_raw:
        rapk, apk_lpath = _resolve_apk_path_to_mount(raw_apk=rapk_raw, mount=mount, file_store=file_store)
    sibs: tuple[str, ...] = ()

    def _bpath(fid: str) -> Path | None:
        if file_store is None or not callable(bfn := getattr(file_store, "blob_path", None)):
            return None
        try:
            return c if (c := Path(bfn(fid))).is_file() else None
        except Exception:
            return None

    def _from_fid(fid: str, mem: str | None) -> tuple[str, str | None, Path | None, str | None, Path | None, tuple[str, ...]]:
        st = file_store.get(fid.strip())
        if mem:
            ex = _extract_archive_member(file_store, st, mem)
            el = _bpath(ex.file_id)
            return (f"{mount}/{ex.file_id}/data/{ex.name}", ex.sha256, el, f"{mount}/{st.file_id}/data/{st.name}", _bpath(st.file_id), _extract_sibling_dt_needed(file_store, parent=st, member=mem, local_path=el, mount=mount) if el else ())
        iapk = iapkl = None
        fsibs: tuple[str, ...] = ()
        sl = _bpath(st.file_id)
        if isinstance(pid := getattr(st, "parent_file_id", None), str) and pid.strip():
            try:
                par = file_store.get(pid)
                if getattr(getattr(par, "format", None), "archive", False):
                    iapk, iapkl = f"{mount}/{par.file_id}/data/{par.name}", _bpath(par.file_id)
                    sm = getattr(st, "parent_member", None) or getattr(st, "member", None)
                    if isinstance(sm, str) and sm.strip() and sl is not None:
                        fsibs = _extract_sibling_dt_needed(file_store, parent=par, member=sm.strip(), local_path=sl, mount=mount)
            except Exception:
                pass
        return f"{mount}/{st.file_id}/data/{st.name}", st.sha256, sl, iapk, iapkl, fsibs

    def _merge(info: tuple[Any, ...], *, force_sha: bool = False) -> None:
        nonlocal rt, rsha, lpath, rapk, apk_lpath, sibs
        ft, fs, fl, fa, fal, fsb = info
        if (force_sha or not rsha) and fs:
            rsha = fs
        rt = rt or ft
        lpath = lpath or fl
        if not rapk and fa:
            rapk, apk_lpath = fa, apk_lpath or fal
        elif rapk and fa and rapk == fa and apk_lpath is None and fal is not None:
            apk_lpath = fal
        sibs = sibs or fsb

    nmem = member.strip() if isinstance(member, str) and member.strip() else None
    if _is_bare_target_name(rt, mount):
        bare_name = rt
        ws_src, ws_meta = _match_workspace_program_by_name(workspace, bare_name)
        resolved_bare = False
        if ws_src is not None or ws_meta is not None:
            if isinstance(ws_meta, Mapping) and not rsha and isinstance(ws_meta.get("sha256"), str):
                rsha = ws_meta["sha256"].strip().lower() or None
            ws_fid = (ws_src.get("file_id") if isinstance(ws_src, Mapping) and isinstance(ws_src.get("file_id"), str) else None) or (ws_meta.get("file_id") if isinstance(ws_meta, Mapping) and isinstance(ws_meta.get("file_id"), str) else None)
            ws_mem_raw = (ws_src.get("member") if isinstance(ws_src, Mapping) and isinstance(ws_src.get("member"), str) else None) or (ws_meta.get("member") if isinstance(ws_meta, Mapping) and isinstance(ws_meta.get("member"), str) else None)
            ws_mem = ws_mem_raw.strip() if isinstance(ws_mem_raw, str) and ws_mem_raw.strip() else nmem
            if ws_fid and file_store is not None:
                try:
                    info = _from_fid(ws_fid, ws_mem)
                    rt = info[0]
                    _merge(info)
                    resolved_bare = True
                except FileStoreError:
                    pass
            elif isinstance(ws_src, Mapping) and isinstance(ws_src.get("binary_path"), str) and ws_src["binary_path"].strip():
                bp = ws_src["binary_path"].strip()
                rt = bp
                if lpath is None and (c := Path(bp)).is_file():
                    lpath = c
                resolved_bare = True
            elif isinstance(ws_meta, Mapping) and isinstance(ws_meta.get("binary_path"), str) and ws_meta["binary_path"].strip():
                bp = ws_meta["binary_path"].strip()
                rt = bp
                if lpath is None and (c := Path(bp)).is_file():
                    lpath = c
                resolved_bare = True
        if not resolved_bare and file_store is not None:
            fs_fid, fs_item = _match_file_store_by_name(file_store, bare_name)
            if fs_fid:
                if callable(getattr(file_store, "get", None)):
                    try:
                        info = _from_fid(fs_fid, nmem)
                        rt = info[0]
                        _merge(info)
                        resolved_bare = True
                    except FileStoreError:
                        pass
                if not resolved_bare:
                    item_name = str((fs_item.get("name") if isinstance(fs_item, Mapping) else getattr(fs_item, "name", bare_name)) or bare_name).strip()
                    item_sha = fs_item.get("sha256") if isinstance(fs_item, Mapping) else getattr(fs_item, "sha256", None)
                    rt = f"{mount}/{fs_fid}/data/{item_name}"
                    if not rsha and isinstance(item_sha, str) and item_sha.strip():
                        rsha = item_sha.strip().lower()
                    lpath = lpath or _bpath(fs_fid)

    if file_id and file_store is not None:
        info = _from_fid(str(file_id), nmem)
        if rt:
            same = rt == info[0]
            if not same and info[2] is not None and (el := _resolve_local_target_path(resolved_target=rt, mount=mount, file_store=file_store)):
                try:
                    same = el.resolve() == info[2].resolve()
                except OSError:
                    same = False
            if not same:
                raise ToolInputError("同时传入的 target 与 file_id 指向不同文件，请仅传入其中之一或确保两者一致")
        _merge(info)

    if program_id and workspace is not None and (not rt or not rsha or lpath is None):
        src, meta = _lookup_program_source(workspace, str(program_id))
        if isinstance(meta, Mapping) and not rsha and isinstance(meta.get("sha256"), str):
            rsha = meta["sha256"].strip().lower() or None
        sfid = (src.get("file_id") if isinstance(src, Mapping) and isinstance(src.get("file_id"), str) else None) or (meta.get("file_id") if isinstance(meta, Mapping) and isinstance(meta.get("file_id"), str) else None)
        sm_raw = (src.get("member") if isinstance(src, Mapping) and isinstance(src.get("member"), str) else None) or (meta.get("member") if isinstance(meta, Mapping) and isinstance(meta.get("member"), str) else None)
        smem = sm_raw.strip() if isinstance(sm_raw, str) and sm_raw.strip() else None
        if sfid and file_store is not None:
            try:
                _merge(_from_fid(sfid, smem))
            except FileStoreError as exc:
                raise ToolInputError(f"无法从文件存储解析 program_id='{program_id}' 对应的源文件") from exc
        elif isinstance(src, Mapping) and isinstance(src.get("binary_path"), str) and src["binary_path"].strip():
            bp = src["binary_path"].strip()
            rt = rt or bp
            if lpath is None and (c := Path(bp)).is_file():
                lpath = c
        elif not rt and isinstance(meta, Mapping) and isinstance(meta.get("name"), str) and meta["name"].strip():
            rt = f"{mount}/{meta['name'].strip()}"

    if not rt and rsha and file_store is not None and callable(lfn := getattr(file_store, "list", None)):
        try:
            cands = [i for i in lfn() if isinstance(getattr(i, "sha256", None), str) and i.sha256.lower() == rsha]
        except Exception:
            cands = []
        if len(cands) == 1:
            _merge(_from_fid(cands[0].file_id, nmem), force_sha=True)

    if not rt:
        raise ToolInputError("必须提供 target、file_id、sha256 或有效的 program_id")
    lpath = lpath or _resolve_local_target_path(resolved_target=rt, mount=mount, file_store=file_store)
    if apk_lpath is None and rapk:
        apk_lpath = _resolve_local_target_path(resolved_target=rapk, mount=mount, file_store=file_store)
    return _ResolvedTarget(rt, rsha, lpath, rapk, apk_lpath, sibs)


def _parse_requested_arch_platform(arch: str | None, platform: str | None) -> tuple[str | None, str | None]:
    ra = _ARCH_ALIASES.get(s := str(arch or "").strip().lower(), s)
    if ra and ra != "auto" and ra not in _SUPPORTED_ARCHES:
        available = ", ".join(sorted(_SUPPORTED_ARCHES | {"auto"}))
        raise ToolInputError(f"不支持的 arch，可选：{available}")
    rp = str(platform or "").strip().lower()
    if rp and rp != "auto" and rp not in _SUPPORTED_PLATFORMS:
        available = ", ".join(sorted(_SUPPORTED_PLATFORMS | {"auto"}))
        raise ToolInputError(f"不支持的 platform，可选：{available}")
    return (None if not ra or ra == "auto" else ra), (None if not rp or rp == "auto" else rp)


def _resolve_arch_platform(*, requested_arch: str | None, requested_platform: str | None, local_path: Path | None) -> tuple[str, str, dict[str, str] | None, dict[str, str] | None]:
    da, dp = _sniff_binary_target(local_path) if local_path is not None else (None, None)
    pick = lambda req, det, dft: (det or dft, None) if req is None else ((det, {"requested": req, "detected": det}) if det and det != req else (req, None))  # noqa: E731
    ea, ac = pick(requested_arch, da, "arm64")
    ep, pc = pick(requested_platform, dp, "android")
    return ea, ep, ac, pc


def _parse_nonneg_int(raw: Any, *, label: str, is_address: bool = False) -> int:
    if isinstance(raw, bool):
        raise ToolInputError(f"{label} 必须为非负整数或十六进制字符串")
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, str):
        if not (text := raw.strip()):
            raise ToolInputError(f"{label} 不得为空字符串")
        if text.startswith("-"):
            raise ToolInputError(f"{label} 不得为负数")
        if is_address and ":" in text and "::" not in text:
            text = text.rpartition(":")[2].strip()
            if not text:
                raise ToolInputError(f"{label} 不得为空字符串")
        try:
            if text.startswith(("0x", "0X")):
                val = int(text, 16)
            elif _HEX_ONLY_RE.fullmatch(text):
                if is_address or _HAS_HEX_LETTER_RE.search(text):
                    val = int(text, 16)
                else:
                    val = int(text, 10)
            else:
                val = int(text, 0)
        except ValueError:
            raise ToolInputError(f"{label} 必须为非负整数或十六进制字符串") from None
    else:
        raise ToolInputError(f"{label} 必须为非负整数或十六进制字符串")
    if val < 0:
        raise ToolInputError(f"{label} 不得为负数")
    return val


def _extract_offset(item: Any) -> int:
    if isinstance(item, Mapping):
        for f in ("offset", "br_offset", "address", "addr"):
            if item.get(f) is not None:
                return _parse_nonneg_int(item[f], label="br_offsets 元素", is_address=True)
        raise ToolInputError("br_offsets 对象元素必须包含 offset / br_offset / address / addr 字段")
    return _parse_nonneg_int(item, label="br_offsets 元素", is_address=True)


def _normalize_br_offsets(raw: Any, *, required: bool) -> list[str] | None:
    if raw is None:
        if required:
            raise ToolInputError("resolve_indirect 操作必须提供非空 br_offsets 偏移列表（最多 256 项）")
        return None
    if not _is_seq(raw):
        raise ToolInputError("br_offsets 必须为偏移量列表")
    if not raw:
        if required:
            raise ToolInputError("resolve_indirect 操作必须提供非空 br_offsets 偏移列表（最多 256 项）")
        return []
    if len(raw) > _MAX_BR_OFFSETS:
        raise ToolInputError("br_offsets 最多支持 256 个间接跳转站点")
    return list(dict.fromkeys(f"0x{_extract_offset(it):x}" for it in raw))


def _normalize_br_regs(raw: Any, br_offsets: Sequence[str] | None = None, raw_offsets: Any = None) -> dict[str, str] | None:
    inline: dict[str, str] = {}
    if _is_seq(raw_offsets):
        for it in raw_offsets:
            if isinstance(it, Mapping) and (rr := (it["reg"] if "reg" in it else it.get("register"))) is not None:
                if not isinstance(rr, str) or not rr.strip():
                    raise ToolInputError("br_offsets 对象元素的 reg 寄存器名必须为非空字符串")
                inline[f"0x{_extract_offset(it):x}"] = rr.strip().lower()
    norm: dict[str, str] | None = None
    if raw is not None:
        if isinstance(raw, Mapping):
            norm = {}
            for k, v in raw.items():
                if not isinstance(v, str) or not v.strip():
                    raise ToolInputError("br_regs 的寄存器名必须为非空字符串")
                norm[f"0x{_parse_nonneg_int(k, label='br_regs 偏移', is_address=True):x}"] = v.strip().lower()
        elif _is_seq(raw):
            if not raw:
                norm = {}
            else:
                regs = []
                for it in raw:
                    if not isinstance(it, str) or not it.strip():
                        raise ToolInputError("br_regs 列表元素必须为非空寄存器名字符串")
                    regs.append(it.strip().lower())
                if not br_offsets:
                    raise ToolInputError("使用列表形式 br_regs 时必须提供非空 br_offsets")
                if len(regs) == 1:
                    norm = {o: regs[0] for o in br_offsets}
                elif len(regs) == len(br_offsets):
                    norm = dict(zip(br_offsets, regs, strict=True))
                else:
                    raise ToolInputError("br_regs 列表长度必须为 1 或与 br_offsets 长度一致")
        else:
            raise ToolInputError("br_regs 必须为偏移到寄存器名的字典映射或寄存器名列表")
    if not inline:
        return norm
    return {**inline, **(norm or {})}


def _normalize_address_space(raw: Any) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or (val := raw.strip().lower()) not in _SUPPORTED_ADDRESS_SPACES:
        raise ToolInputError("不支持的 address_space，可选：auto, ghidra_va, runtime_va, offset")
    return val


def _normalize_setup_calls(raw: Any, *, warnings: list[str] | None = None) -> list[dict[str, Any]] | None:
    if raw is None:
        return None
    if not _is_seq(raw):
        raise ToolInputError("setup_calls 必须为调用配置列表（最多 64 项）")
    if len(raw) > _MAX_SETUP_CALLS:
        raise ToolInputError("setup_calls 最多支持 64 个前置初始化调用")
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, Mapping):
            raise ToolInputError("setup_calls 元素必须为包含 entry 的 JSON 对象")
        if not isinstance(re_ := item.get("entry"), str) or not re_.strip():
            raise ToolInputError("setup_calls 每项必须提供非空字符串 entry")
        spec: dict[str, Any] = {"entry": re_.strip()}
        if (rca := item["call_args"] if "call_args" in item else item.get("args")) is not None:
            if not _is_seq(rca):
                raise ToolInputError("setup_calls 元素的 call_args 必须为参数列表")
            step_is_jni = "->" in spec["entry"]
            spec["call_args"] = [_validate_call_arg(a, f"setup_calls[{idx}].call_args[{j}]", warnings=warnings, is_jni_entry=step_is_jni) for j, a in enumerate(rca)]
        if item.get("is_static") is not None:
            if not isinstance(item["is_static"], bool):
                raise ToolInputError("setup_calls 元素的 is_static 必须为布尔值")
            spec["is_static"] = item["is_static"]
        out.append(spec)
    return out


def _normalize_read_memory(raw: Any) -> list[dict[str, Any]] | None:
    if raw is None:
        return None
    if not _is_seq(raw):
        raise ToolInputError("read_memory 必须为包含 address 与 size 的对象列表（最多 16 项）")
    if len(raw) > _MAX_READ_MEMORY_ENTRIES:
        raise ToolInputError("read_memory 最多支持 16 个内存读取区间")
    out: list[dict[str, Any]] = []
    for it in raw:
        if not isinstance(it, Mapping) or it.get("address") is None:
            raise ToolInputError("read_memory 元素必须为包含 address 与 size 的 JSON 对象")
        sz = it.get("size") if it.get("size") is not None else it.get("length")
        if isinstance(sz, bool) or not isinstance(sz, int) or not (1 <= sz <= _MAX_READ_MEMORY_SIZE):
            raise ToolInputError("read_memory 元素的 size（或 length）必须为 1 到 65536 之间的整数")
        obj: dict[str, Any] = {"address": f"0x{_parse_nonneg_int(it['address'], label='read_memory.address', is_address=True):x}", "size": sz}
        if it.get("address_space") is not None:
            obj["address_space"] = _normalize_address_space(it["address_space"])
        out.append(obj)
    return out


def _append_warnings(result: dict[str, Any], warnings: Sequence[str]) -> dict[str, Any]:
    if not warnings:
        return result
    merged = [str(w) for w in result["warnings"]] if isinstance(result.get("warnings"), list) else []
    merged.extend(w for w in warnings if w not in merged)
    if merged:
        result["warnings"] = merged
    return result


def _normalize_bytes_encoding(raw: Any) -> str | None:
    if raw is None:
        return None
    norm = raw.strip().lower() if isinstance(raw, str) else ""
    if norm in {"utf-8", "utf8", "ascii"}:
        return "utf-8"
    if norm in {"hex", "base64", "b64"}:
        return "base64" if norm == "b64" else norm
    raise ToolInputError("call_args 字节描述符的 encoding 仅支持 utf-8、ascii、hex 或 base64")


def _decode_bytes_field(item: Mapping[str, Any]) -> bytes | None:
    enc = _normalize_bytes_encoding(item.get("encoding"))
    for key in _BYTES_VALUE_KEYS:
        if (raw := item.get(key)) is None:
            continue
        if isinstance(raw, (bytes, bytearray)):
            return bytes(raw)
        if not isinstance(raw, str):
            raise ToolInputError("字节预填字段必须为字符串")
        text = raw.strip()
        looks_hex = text.lower().startswith("0x") and len(text) > 2 and len(text) % 2 == 0
        if key in {"value_hex", "hex"} or (key == "value" and (enc == "hex" or (enc is None and looks_hex))):
            try:
                return bytes.fromhex(text[2:] if text.lower().startswith("0x") else text)
            except ValueError:
                raise ToolInputError("字节预填字段不是合法十六进制（hex/value_hex）") from None
        if key in {"value_b64", "base64"} or (key == "value" and enc == "base64"):
            try:
                return base64.b64decode(text, validate=True)
            except (ValueError, binascii.Error):
                raise ToolInputError("字节预填字段不是合法 base64（base64/value_b64）") from None
        return raw.encode("utf-8")
    return None


def _validate_call_arg(arg: Any, path: str, *, warnings: list[str] | None = None, is_jni_entry: bool = False) -> Any:
    if isinstance(arg, list):
        return [_validate_call_arg(e, f"{path}[{i}]", warnings=warnings, is_jni_entry=is_jni_entry) for i, e in enumerate(arg)]
    if not isinstance(arg, Mapping):
        return arg
    out = dict(arg)
    if "type" not in out:
        return out
    norm = str(out["type"]).strip().lower() if isinstance(out["type"], str) else ""
    if norm not in _ALLOWED_ARG_TYPES:
        available = ", ".join(sorted(_ALLOWED_ARG_TYPES))
        raise ToolInputError(f"call_args 描述符 type 不受支持，可选：{available}")
    if norm == "jni_env" and is_jni_entry:
        raise ToolInputError(
            "call_args 中的 type='jni_env' 仅适用于原生地址/符号入口；JNI 方法入口（含 '->'）会自动注入 JNIEnv* 与 jclass/jobject，请仅传入 Java 层参数"
        )
    out["type"] = norm
    if (norm in _INT32_ARG_TYPES or norm in _INT64_ARG_TYPES) and (rv := out.get("value")) is not None:
        if isinstance(rv, bool) or not isinstance(rv, (int, str)) or (isinstance(rv, str) and not rv.strip()):
            raise ToolInputError("数值型 call_args 描述符的 value 必须为整数或整数字符串")
        try:
            nv = rv if isinstance(rv, int) else int(rv.strip(), 0)
        except ValueError:
            raise ToolInputError("数值型 call_args 描述符的 value 不是合法整数") from None
        if norm in _INT32_ARG_TYPES and not (-0x80000000 <= nv <= 0xFFFFFFFF):
            raise ToolInputError("int/int32 参数值超出 32 位范围；64 位数值请改用 type='long'/'int64' 或 'ptr'")
        if norm in _INT64_ARG_TYPES and not (-0x8000000000000000 <= nv <= 0xFFFFFFFFFFFFFFFF):
            raise ToolInputError("long/int64/ptr 参数值超出 64 位范围")
    if norm in _BYTES_ARG_TYPES:
        enc = _normalize_bytes_encoding(out.get("encoding"))
        has_exp = any(out.get(k) is not None for k in ("value_hex", "hex", "value_b64", "base64"))
        rv = out.get("value")
        if norm in {"buffer", "bytes"} and enc is None and not has_exp and isinstance(rv, str) and not rv.lower().startswith("0x") and len(rv) >= 8 and len(rv) % 2 == 0 and _BARE_EVEN_HEX_MIN8_RE.fullmatch(rv) and warnings is not None:
            warnings.append(f"{path}: bare hex-looking value on type='{norm}' is encoded as UTF-8 bytes ({len(rv)} bytes); use value_hex / type='hex' (or encoding='hex') for raw hex bytes, or encoding='utf-8' to silence this warning.")
        data = _decode_bytes_field(out)
        if norm == "out_buf":
            size = out.get("size")
            if size is not None and (isinstance(size, bool) or not isinstance(size, int) or size <= 0):
                raise ToolInputError("out_buf.size 必须为正整数")
            if data is not None:
                for k in (*_BYTES_VALUE_KEYS, "encoding"):
                    out.pop(k, None)
                out["value_hex"] = data.hex()
                if size is None or size < len(data):
                    out["size"] = len(data)
            elif size is None:
                raise ToolInputError("out_buf 必须提供 size 或预填值")
        elif norm in {"buffer", "bytes", "hex", "base64"}:
            if data is None:
                raise ToolInputError("buffer/bytes/hex/base64 描述符必须提供 value_hex/hex/value_b64/base64/value 之一")
            if norm in {"buffer", "bytes"} and not has_exp and enc in {"hex", "base64"}:
                out.pop("value", None)
                out.pop("encoding", None)
                out["value_hex"] = data.hex()
    if isinstance(out.get("elements"), list):
        out["elements"] = [_validate_call_arg(e, f"{path}.elements[{i}]", warnings=warnings, is_jni_entry=is_jni_entry) for i, e in enumerate(out["elements"])]
    return out


def _normalize_batch_args(raw: Any, *, warnings: list[str] | None = None, is_jni_entry: bool = False) -> tuple[list[Any] | None, list[str | None]]:
    if not _is_seq(raw):
        return None, []
    rows, tags = [], []
    for i, row in enumerate(raw):
        if isinstance(row, Mapping):
            rca = row["call_args"] if "call_args" in row else row.get("args")
            if not _is_seq(rca):
                raise ToolInputError("batch_args 对象行必须提供 call_args 参数列表")
            rt = row.get("tag")
            if rt is not None and (not isinstance(rt, str) or not rt.strip()):
                raise ToolInputError("batch_args 对象行的 tag 必须为非空字符串")
            rows.append([_validate_call_arg(a, f"batch_args[{i}][{j}]", warnings=warnings, is_jni_entry=is_jni_entry) for j, a in enumerate(rca)])
            tags.append(rt.strip() if isinstance(rt, str) else None)
        elif _is_seq(row):
            rows.append([_validate_call_arg(a, f"batch_args[{i}][{j}]", warnings=warnings, is_jni_entry=is_jni_entry) for j, a in enumerate(row)])
            tags.append(None)
        else:
            rows.append(_validate_call_arg(row, f"batch_args[{i}]", warnings=warnings, is_jni_entry=is_jni_entry))
            tags.append(None)
    return rows, tags


def _normalize_memory_writes(raw: Any, *, default_auto_map: bool | None = None) -> list[dict[str, Any]] | None:
    if raw is None:
        return None
    if not _is_seq(raw) or len(raw) > 256:
        raise ToolInputError("memory_writes 必须为不超过 256 项的列表")
    allowed = {"address", "auto_map", *_BYTES_VALUE_KEYS}
    out: list[dict[str, Any]] = []
    for it in raw:
        if not isinstance(it, Mapping) or it.get("address") is None:
            raise ToolInputError("memory_writes 元素必须为包含 address 的 JSON 对象")
        if unk := sorted(str(k) for k in it if k not in allowed):
            value = ", ".join(unk)
            raise ToolInputError(f"memory_writes 元素含未知键 {value}")
        if not (data := _decode_bytes_field(it)):
            raise ToolInputError("memory_writes 元素必须提供非空字节预填值")
        entry: dict[str, Any] = {"address": f"0x{_parse_nonneg_int(it['address'], label='memory_writes.address', is_address=True):x}", "value_hex": data.hex()}
        if it.get("auto_map") is not None:
            if not isinstance(it["auto_map"], bool):
                raise ToolInputError("memory_writes.auto_map 必须为布尔值")
            entry["auto_map"] = it["auto_map"]
        elif default_auto_map is not None:
            entry["auto_map"] = default_auto_map
        out.append(entry)
    return out


def _normalize_registers(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ToolInputError("pre_state.registers 必须为对象")
    out: dict[str, Any] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not k.strip():
            raise ToolInputError("pre_state.registers 的寄存器名必须为非空字符串")
        out[k.strip().lower()] = f"0x{_parse_nonneg_int(v, label='registers 值'):x}"
    return out


def _normalize_native_hooks(raw: Any) -> list[dict[str, Any]] | None:
    if raw is None:
        return None
    flat: list[dict[str, Any]] = []
    if isinstance(raw, Mapping):
        if unk := sorted(str(k) for k in raw if k not in _NATIVE_HOOK_KINDS):
            value = ", ".join(unk)
            raise ToolInputError(f"native_hooks 含未知类别 {value}，可选：replace, tap, set, skip")
        for kind in _NATIVE_HOOK_KINDS:
            if (items := raw.get(kind)) is None:
                continue
            if not _is_seq(items):
                raise ToolInputError("native_hooks 各类别必须为列表")
            for it in items:
                if not isinstance(it, Mapping):
                    if kind == "skip":
                        it = {"address": it}
                    else:
                        raise ToolInputError("native_hooks 元素必须为包含 address 的 JSON 对象")
                flat.append({**it, "action": kind})
    elif _is_seq(raw):
        for it in raw:
            if not isinstance(it, Mapping):
                raise ToolInputError("native_hooks 列表元素必须为 JSON 对象")
            e = dict(it)
            if (act := str(e.get("action") or e.get("kind") or "").strip().lower()) not in _NATIVE_HOOK_KINDS:
                raise ToolInputError("native_hooks 元素 action 必须为 replace/tap/set/skip 之一")
            e["action"] = act
            e.pop("kind", None)
            flat.append(e)
    else:
        raise ToolInputError("native_hooks 必须为列表或 {replace|tap|set|skip: [...]} 对象")
    if len(flat) > 64:
        raise ToolInputError("native_hooks 总数超过上限（64）")
    for e in flat:
        if e.get("address") is None:
            raise ToolInputError("native_hooks 元素必须提供 address")
        e["address"] = f"0x{_parse_nonneg_int(e['address'], label='native_hooks.address', is_address=True):x}"
        if "return_value" in e and "ret_value" not in e:
            e["ret_value"] = e.pop("return_value")
        if isinstance(e.get("registers"), Mapping):
            e["registers"] = _normalize_registers(e["registers"])
    return flat


def _normalize_emulation_options(extra: Mapping[str, Any]) -> dict[str, Any]:
    opts: dict[str, Any] = {}
    top_auto_map: bool | None = None
    if extra.get("auto_map") is not None:
        if not isinstance(extra["auto_map"], bool):
            raise ToolInputError("auto_map 必须为布尔值")
        top_auto_map = extra["auto_map"]
        opts["auto_map"] = top_auto_map
    if (mw := _normalize_memory_writes(extra.get("memory_writes"), default_auto_map=top_auto_map)) is not None:
        opts["memory_writes"] = mw
    if (ps := extra.get("pre_state")) is not None:
        if not isinstance(ps, Mapping):
            raise ToolInputError("pre_state 必须为 JSON 对象（memory_writes / registers / auto_map）")
        if unk := sorted(str(k) for k in ps if k not in _PRE_STATE_KEYS):
            value = ", ".join(unk)
            raise ToolInputError(f"pre_state 含未知键 {value}，可选：auto_map, memory_writes, registers")
        ps_out: dict[str, Any] = {}
        ps_auto_map = top_auto_map
        if ps.get("auto_map") is not None:
            if not isinstance(ps["auto_map"], bool):
                raise ToolInputError("pre_state.auto_map 必须为布尔值")
            ps_auto_map = ps["auto_map"]
            ps_out["auto_map"] = ps_auto_map
        if ps.get("memory_writes") is not None:
            ps_out["memory_writes"] = _normalize_memory_writes(ps["memory_writes"], default_auto_map=ps_auto_map)
        if ps.get("registers") is not None:
            ps_out["registers"] = _normalize_registers(ps["registers"])
        opts["pre_state"] = ps_out
    if (nh := _normalize_native_hooks(extra.get("native_hooks"))) is not None:
        opts["native_hooks"] = nh
    for label in ("thumb", "dump_relocated_data", "fold_trace", "inline_overlay"):
        if (v := extra.get(label)) is not None:
            if not isinstance(v, bool):
                raise ToolInputError(f"{label} 必须为布尔值")
            if label in {"thumb", "dump_relocated_data"}:
                opts[label] = v
    if (env := extra.get("deterministic_env")) is not None:
        if not isinstance(env, (bool, Mapping)):
            raise ToolInputError("deterministic_env 必须为布尔值或配置对象")
        opts["deterministic_env"] = dict(env) if isinstance(env, Mapping) else env
    if (fml := extra.get("fold_max_lines")) is not None and (isinstance(fml, bool) or not isinstance(fml, int) or not 1 <= fml <= 500):
        raise ToolInputError("fold_max_lines 必须为 1..500 的整数")
    if (bi := extra.get("batch_isolation")) is not None:
        if not isinstance(bi, str) or bi.strip().lower() not in {"snapshot", "none"}:
            raise ToolInputError("batch_isolation 必须为 'snapshot' 或 'none'")
        opts["batch_isolation"] = bi.strip().lower()
    return opts


def _handle_rules_action(plugin: UnidbgPlugin, *, op: str | None, key: str | None, rules: Mapping[str, Any] | None, merge: bool = True) -> dict[str, Any]:
    eff_op = str(op or "").strip().lower() or ("save" if rules is not None else ("get" if key else "list"))
    if eff_op not in _RULES_OPS:
        value, available = eff_op, ", ".join(sorted(_RULES_OPS))
        raise ToolInputError(f"未知 rules 操作 '{value}'，可选：{available}")
    if eff_op == "help":
        return {"ok": True, "action": "rules", "op": "help", "schema": _build_rules_schema_doc()}
    if eff_op == "list":
        keys = plugin.list_rules()
        return {"ok": True, "action": "rules", "op": "list", "keys": keys, "count": len(keys), **({"schema_hint": _build_rules_schema_doc()} if not keys else {})}
    if not key or not (k := str(key).strip()):
        raise ToolInputError("rules 操作需要提供 key（sha256 或 package_name）")
    if eff_op in {"get", "load"}:
        return {"ok": True, "action": "rules", "op": "get", "key": k, "rules": plugin.load_rules(k)}
    if eff_op in {"save", "set"}:
        if not isinstance(rules, Mapping):
            raise ToolInputError("rules save 操作必须提供 JSON 对象格式的 rules")
        return {"ok": True, "action": "rules", "op": "save", "key": k, "rules": plugin.save_rule(k, rules, merge=merge)}
    return {"ok": True, "action": "rules", "op": "delete", "key": k, "deleted": plugin.delete_rule(k)}


def _normalize_oracle_return_type(raw: Any) -> str | None:
    if not isinstance(raw, str) or not (norm := raw.strip()):
        return None
    low = norm.lower()
    if norm in {"[B", "byte[]"} or low in {"bytes", "byte_array", "jbytearray"}:
        return "bytes"
    if norm in {"java/lang/String", "java.lang.String", "Ljava/lang/String;"} or low in {"str", "string", "jstring"}:
        return "string"
    return "bool" if low in {"boolean", "bool"} else ("int" if low in {"int", "integer"} else (low if low in {"long", "short", "byte", "char", "float", "double", "void"} else norm))


def _infer_scalar_type(val: Any) -> str | None:
    if val is None:
        return None
    return next((n for t, n in ((bool, "bool"), (int, "int"), (float, "float"), ((bytes, bytearray), "bytes"), (str, "string")) if isinstance(val, t)), type(val).__name__)


def _fmt_int_hex(val: int) -> str:
    return hex(val) if val >= 0 else f"0x{val & (0xFFFFFFFF if val >= -0x80000000 else 0xFFFFFFFFFFFFFFFF):x}"


def _decode_b64_hex(text: Any) -> str | None:
    try:
        return base64.b64decode(text.strip(), validate=False).hex() if isinstance(text, str) and text.strip() else None
    except Exception:
        return None


def _normalize_batch_oracle_item(item: Any, index: int) -> dict[str, Any]:
    if not isinstance(item, Mapping):
        if isinstance(item, (bytes, bytearray)):
            vhex, primary = item.hex(), item.hex()
        elif isinstance(item, int) and not isinstance(item, bool):
            vhex, primary = _fmt_int_hex(item), item
        else:
            vhex, primary = None, item
        return {"ok": True, "index": index, "return_type": _infer_scalar_type(item), "result": primary, "value_hex": vhex, "error": None}
    err = str(item["error"]) if item.get("error") is not None else None
    raw_idx = item.get("index")
    idx = raw_idx if isinstance(raw_idx, int) and not isinstance(raw_idx, bool) else index
    if not bool(item.get("ok", err is None)):
        return {"ok": False, "index": idx, "return_type": None, "result": None, "value_hex": None, "error": err, **({"out_buffers": item["out_buffers"]} if item.get("out_buffers") is not None else {})}

    raw_res = item["result"] if "result" in item else item.get("return_value")
    first_hex = lambda m: next((v.strip() for k in _ORACLE_HEX_KEYS if isinstance(v := m.get(k), str) and v.strip()), None)  # noqa: E731
    item_hex = first_hex(item)
    if isinstance(raw_res, Mapping):
        rhex = first_hex(raw_res) or item_hex or _decode_b64_hex(raw_res.get("base64")) or _decode_b64_hex(item.get("base64"))
        rtype = _normalize_oracle_return_type(item.get("return_type") or raw_res.get("type"))
        if rtype is None:
            has_b = any(raw_res.get(k) is not None or item.get(k) is not None for k in ("bytes_hex", "data_hex", "result_hex", "value_hex", "hex", "base64"))
            rtype = "bytes" if (has_b and "int_value" not in raw_res and "hex_value" not in raw_res) else ("int" if raw_res.get("int_value") is not None else ("string" if raw_res.get("cstr_preview") is not None else (_infer_scalar_type(raw_res["value"]) if "value" in raw_res else None)))
        vhex = None
        if rtype == "bytes":
            vhex = rhex.lower() if rhex is not None else (raw_res["value"].hex() if isinstance(raw_res.get("value"), (bytes, bytearray)) else None)
        elif rtype in {"int", "long", "short", "byte"}:
            nv = raw_res["int_value"] if "int_value" in raw_res else raw_res.get("value")
            vhex = rhex.lower() if rhex is not None else (_fmt_int_hex(nv) if isinstance(nv, int) and not isinstance(nv, bool) else None)
        elif rhex is not None and rtype not in _ORACLE_NON_HEX_TYPES:
            vhex = rhex.lower()
        primary = (raw_res["value"] if isinstance(raw_res.get("value"), str) and raw_res["value"].strip() else vhex) if rtype == "bytes" else (raw_res["value"] if "value" in raw_res else (raw_res["cstr_preview"] if raw_res.get("cstr_preview") is not None else (raw_res["int_value"] if "int_value" in raw_res else vhex)))
    else:
        item_hex = item_hex or _decode_b64_hex(item.get("base64"))
        rv = raw_res if raw_res is not None else (item["value"] if item.get("value") is not None else item.get("int_value"))
        rtype = _normalize_oracle_return_type(item.get("return_type") or item.get("type")) or (_infer_scalar_type(rv) if rv is not None else ("bytes" if item_hex is not None else None))
        vhex = item_hex.lower() if (item_hex is not None and rtype not in _ORACLE_NON_HEX_TYPES) else (rv.hex() if isinstance(rv, (bytes, bytearray)) else (_fmt_int_hex(rv) if isinstance(rv, int) and not isinstance(rv, bool) else None))
        primary = vhex if isinstance(rv, (bytes, bytearray)) else (rv if rv is not None else vhex)
    return {"ok": True, "index": idx, "return_type": rtype, "result": primary, "value_hex": vhex, "error": err, **{k: item[k] for k in ("out_buffers", "diff_from_row0", "materialized_args") if item.get(k) is not None}}


def _normalize_batch_oracle_result(resp: Mapping[str, Any], *, row_tags: Sequence[str | None] | None = None) -> dict[str, Any]:
    out = dict(resp)
    if (raw_rows := next((c for k in ("results", "batch_results", "outputs") if _is_seq(c := out.get(k))), None)) is not None:
        rows = []
        for pos, it in enumerate(raw_rows):
            row = _normalize_batch_oracle_item(it, pos)
            if row_tags:
                ridx = row.get("index")
                tidx = ridx if isinstance(ridx, int) and 0 <= ridx < len(row_tags) else pos
                if 0 <= tidx < len(row_tags) and row_tags[tidx] is not None:
                    row["tag"] = row_tags[tidx]
            rows.append(row)
        out["results"] = rows
    else:
        rows = []
        out.setdefault("results", rows)

    total_rows = len(rows)
    ok_rows = sum(1 for r in rows if isinstance(r, Mapping) and r.get("ok") is True)
    failed_rows = sum(1 for r in rows if isinstance(r, Mapping) and r.get("ok") is False)
    out["total_rows"] = total_rows
    out["ok_rows"] = ok_rows
    out["failed_rows"] = failed_rows
    out["ok_count"] = ok_rows
    out["error_count"] = failed_rows
    if total_rows > 0:
        if ok_rows == 0 and failed_rows > 0:
            out["ok"] = False
            if not out.get("status") or str(out.get("status")).strip().lower() in {"ok", "complete"}:
                out["status"] = "batch_failed"
            out["analysis_status"] = "failed"
            out["partial"] = False
            first_err = next(
                (str(r["error"]) for r in rows if isinstance(r, Mapping) and r.get("ok") is False and r.get("error")),
                None,
            )
            if not out.get("error"):
                out["error"] = (
                    f"All {failed_rows}/{total_rows} batch_oracle rows failed"
                    + (f"; first error: {first_err}" if first_err else "")
                )
        elif failed_rows > 0:
            out["partial"] = True
            out["analysis_status"] = "partial"
            if out.get("ok") is not False and str(out.get("status") or "").strip().lower() == "ok":
                out["status"] = "partial"
        else:
            if out.get("ok") is False:
                out.setdefault("analysis_status", "failed")
            else:
                out.setdefault("analysis_status", "complete")
    return out


def _record_evidence_and_compact_overlay(result: dict[str, Any], *, evidence_key: str, inline_overlay: bool = False) -> None:
    raw_ov = result.get("relocation_overlay")
    has_ov, ov_store, slots, ov_cnt, ov_trunc = False, None, [], 0, False
    if isinstance(raw_ov, Mapping) and _is_seq(raw_ov.get("slots")):
        slots = list(raw_ov["slots"])
        rc, ps = raw_ov.get("count"), raw_ov.get("pointer_size")
        ov_cnt = rc if isinstance(rc, int) and not isinstance(rc, bool) else len(slots)
        ov_trunc = bool(raw_ov.get("truncated", False) or len(slots) > 5)
        ov_store = [{**s, "size": s.get("size", ps)} if isinstance(s, Mapping) else s for s in slots] if isinstance(ps, int) and ps > 0 else slots
        has_ov = bool(slots) or ov_cnt > 0
    elif isinstance(raw_ov, Mapping) and any(isinstance(v, Mapping) for v in raw_ov.values()):
        slots = [{"va": k, **v} for k, v in raw_ov.items() if isinstance(v, Mapping)]
        ov_cnt, ov_trunc, ov_store, has_ov = len(slots), len(slots) > 5, raw_ov, bool(slots)
    elif _is_seq(raw_ov) and raw_ov:
        slots, ov_cnt, ov_trunc, ov_store, has_ov = list(raw_ov), len(raw_ov), len(raw_ov) > 5, list(raw_ov), True
    edges = next(([dict(x) if isinstance(x, Mapping) else {"target": x} for x in re_ if x is not None] for ek in ("indirect_edges", "observed_edges", "resolved_targets", "targets") if _is_seq(re_ := result.get(ek)) and re_), [])
    dirty = [dict(r) for r in rd if isinstance(r, Mapping)] if _is_seq(rd := result.get("dirty_regions")) and rd else []
    if not (has_ov or edges or dirty):
        return
    run = record_evidence_run(evidence_key, source="unidbg", evidence_level="observed_partial", relocation_overlay=ov_store if has_ov else None, indirect_edges=edges or None, dirty_regions=dirty or None)
    result["evidence_run_id"] = run.run_id
    if has_ov and not inline_overlay:
        result["relocation_overlay"] = {"evidence_run_id": run.run_id, "count": ov_cnt, "truncated": ov_trunc, "sample_slots": slots[:5], "note": _OVERLAY_HANDLE_NOTE}


def _parse_image_base_value(raw: Any) -> int:
    if raw is None or isinstance(raw, bool):
        return 0
    if isinstance(raw, int):
        return raw if raw > 0 else 0
    if hasattr(raw, "getOffset") and callable(raw.getOffset):
        try:
            v = int(raw.getOffset())
            return v if v > 0 else 0
        except Exception:
            return 0
    if isinstance(raw, str) and (text := raw.strip()):
        try:
            v = int(text, 16)
            return v if v > 0 else 0
        except ValueError:
            try:
                v = int(text, 0)
                return v if v > 0 else 0
            except ValueError:
                return 0
    return 0


def _lookup_cached_program_image_base(workspace: Any, program_id: str | None) -> int:
    """Read cached/metadata image_base without touching live JVM getCurrentProgram()."""
    if not program_id or workspace is None or not (pid := str(program_id).strip()):
        return 0
    try:
        src, meta = _lookup_program_source(workspace, pid)
        for mapping in (meta, src):
            if isinstance(mapping, Mapping):
                for key in ("image_base", "ghidra_image_base"):
                    if (v := _parse_image_base_value(mapping.get(key))) > 0:
                        return v
    except Exception:
        pass
    for attr in ("cached_image_base", "image_base_of"):
        if callable(fn := getattr(workspace, attr, None)):
            try:
                if (v := _parse_image_base_value(fn(pid))) > 0:
                    return v
            except Exception:
                pass
    return 0


def _read_live_program_image_base(workspace: Any, program_id: str) -> int:
    if not callable(cfn := getattr(workspace, "contains", None)) or cfn(program_id):
        for attr in ("get", "get_program", "program_for", "resolve_program"):
            if callable(fn := getattr(workspace, attr, None)):
                try:
                    rec = fn(program_id)
                    prog = rec.getCurrentProgram() if rec is not None and callable(getattr(rec, "getCurrentProgram", None)) else getattr(rec, "program", rec)
                    if prog is not None and hasattr(prog, "getImageBase") and (v := _parse_image_base_value(prog.getImageBase())) > 0:
                        return v
                except Exception:
                    pass
    return 0


def _lookup_program_image_base(workspace: Any, program_id: str | None) -> int:
    return _lookup_cached_program_image_base(workspace, program_id)


async def _resolve_program_image_base_async(
    workspace: Any,
    program_id: str | None,
    *,
    runner: Any | None = None,
    program_locks: Any | None = None,
) -> int:
    """Resolve a program's Ghidra image_base safely without direct unlocked JVM calls on the control lane."""
    if not program_id or workspace is None or not (pid := str(program_id).strip()):
        return 0
    if (cached := _lookup_cached_program_image_base(workspace, pid)) > 0:
        return cached
    if runner is not None:
        try:
            if callable(run_async := getattr(runner, "run_async", None)):
                info = await run_async("program_info", {"program_id": pid})
            elif callable(run_sync := getattr(runner, "run_sync", None)):
                info = await asyncio.to_thread(run_sync, "program_info", {"program_id": pid})
            else:
                info = None
            if isinstance(info, Mapping):
                for key in ("image_base", "ghidra_image_base"):
                    if (v := _parse_image_base_value(info.get(key))) > 0:
                        return v
        except Exception:
            pass
        return 0

    from ..server import current_ghidra_executor

    active_exec = current_ghidra_executor()
    if program_locks is not None:
        resolved_pid = pid
        if callable(res_fn := getattr(workspace, "resolve_program_id", None)):
            try:
                resolved_pid = str(_call_restorable(res_fn, pid))
            except Exception:
                pass
        if active_exec is None and hasattr(workspace, "runtime"):
            return 0
        rel = getattr(program_locks, "release_read", None)
        released = False

        def _release_once() -> None:
            nonlocal released
            if not released and callable(rel):
                released = True
                rel(resolved_pid)

        acquired = False
        try:
            if callable(acq_async := getattr(program_locks, "acquire_read_async", None)):
                await acq_async(resolved_pid)
                acquired = True
            elif callable(acq_sync := getattr(program_locks, "acquire_read", None)):
                await asyncio.to_thread(acq_sync, resolved_pid)
                acquired = True
        except Exception:
            return 0

        def _guarded_read() -> int:
            delegated = (
                program_locks.delegated_turn(resolved_pid, is_read=True)
                if callable(getattr(program_locks, "delegated_turn", None))
                else nullcontext()
            )
            with delegated:
                return _read_live_program_image_base(workspace, pid)

        if active_exec is not None and callable(getattr(active_exec, "submit", None)):
            try:
                future = active_exec.submit(_guarded_read)
            except Exception:
                if acquired:
                    _release_once()
                return 0
            except BaseException:
                if acquired:
                    _release_once()
                raise
            if acquired:
                future.add_done_callback(lambda _fut: _release_once())
            try:
                return await asyncio.wrap_future(future)
            except Exception:
                return 0

        def _guarded_read_and_release() -> int:
            try:
                return _guarded_read()
            finally:
                if acquired:
                    _release_once()

        try:
            if active_exec is not None and callable(getattr(active_exec, "run", None)):
                return await active_exec.run(_guarded_read_and_release)
            return await asyncio.to_thread(_guarded_read_and_release)
        except Exception:
            if acquired:
                _release_once()
            return 0

    if active_exec is not None and callable(getattr(active_exec, "run", None)):
        try:
            return await active_exec.run(_read_live_program_image_base, workspace, pid)
        except Exception:
            return 0

    # Never invoke live JVM ProgramWorkspace.getCurrentProgram().getImageBase()
    # directly on the control lane outside lock/executor.
    if hasattr(workspace, "runtime"):
        return 0
    return _read_live_program_image_base(workspace, pid)


def _normalize_coverage_probe_options(
    extra: Mapping[str, Any],
    base_lim: Mapping[str, Any],
    *,
    warnings: list[str] | None = None,
    base_entry: str | None = None,
) -> tuple[
    CoverageProbeConfig,
    list[dict[str, Any]] | None,
    dict[str, Any] | None,
    bool | None,
    StaticProgramMap | None,
    dict[int, list[dict[str, Any]]] | None,
    tuple[tuple[int, int], ...],
]:
    def _pick(key: str, default: Any) -> Any:
        if extra.get(key) is not None:
            return extra[key]
        if base_lim.get(key) is not None:
            return base_lim[key]
        return default

    raw_snap = _pick("snapshot_mode", "auto")
    snap_mode = raw_snap.strip().lower() if isinstance(raw_snap, str) else raw_snap
    raw_sym = _pick("symexec_mode", "auto")
    sym_mode = raw_sym.strip().lower() if isinstance(raw_sym, str) else raw_sym
    cfg = CoverageProbeConfig(
        max_rounds=_pick("max_rounds", DEFAULT_MAX_ROUNDS),
        stall_rounds=_pick("stall_rounds", DEFAULT_STALL_ROUNDS),
        max_blocks=_pick("max_blocks", DEFAULT_MAX_BLOCKS),
        max_edges=_pick("max_edges", DEFAULT_MAX_EDGES),
        max_env_blocks=_pick("max_env_blocks", DEFAULT_MAX_ENV_BLOCKS),
        snapshot_mode=snap_mode,
        snapshot_mb=_pick("snapshot_mb", DEFAULT_SNAPSHOT_MB),
        coverage_include_init=_pick("coverage_include_init", True),
        max_frontier_solves=_pick("max_frontier_solves", DEFAULT_MAX_FRONTIER_SOLVES),
        solve_timeout_ms=_pick("solve_timeout_ms", DEFAULT_SOLVE_TIMEOUT_MS),
        total_budget_ms=_pick("total_budget_ms", DEFAULT_TOTAL_BUDGET_MS),
        enable_seed_mutations=_pick("enable_seed_mutations", True),
        symexec_mode=sym_mode,
    )

    norm_inputs: list[dict[str, Any]] | None = None
    if (raw_inputs := extra.get("inputs")) is not None:
        if not _is_seq(raw_inputs):
            raise ToolInputError("inputs 必须为输入配置列表")
        norm_inputs = []
        for idx, item in enumerate(raw_inputs):
            entry = normalize_probe_input_item(item, idx)
            if "args" in entry:
                inp_entry = entry.get("entry") or base_entry
                inp_is_jni = isinstance(inp_entry, str) and "->" in inp_entry
                entry["args"] = [
                    _validate_call_arg(a, f"inputs[{idx}].args[{j}]", warnings=warnings, is_jni_entry=inp_is_jni)
                    for j, a in enumerate(entry["args"])
                ]
            if "pre_state" in entry:
                ps_extra: dict[str, Any] = {"pre_state": entry["pre_state"]}
                if extra.get("auto_map") is not None:
                    ps_extra["auto_map"] = extra["auto_map"]
                entry["pre_state"] = _normalize_emulation_options(ps_extra)["pre_state"]
            norm_inputs.append(entry)

    env_overrides: dict[str, Any] | None = None
    if (raw_env := extra.get("env_overrides")) is not None:
        if not isinstance(raw_env, Mapping):
            raise ToolInputError("env_overrides 必须为 JSON 对象")
        env_overrides = copy.deepcopy(dict(raw_env))

    is_static: bool | None = None
    if (raw_static := extra.get("is_static")) is not None:
        if not isinstance(raw_static, bool):
            raise ToolInputError("is_static 必须为布尔值")
        is_static = raw_static

    parsed_map: StaticProgramMap | None = None
    if (raw_map := extra.get("static_map")) is not None:
        if isinstance(raw_map, StaticProgramMap):
            parsed_map = raw_map
        elif isinstance(raw_map, Mapping):
            parsed_map = StaticProgramMap.from_dict(raw_map)
        else:
            raise ToolInputError("static_map 必须为 JSON 对象")

    norm_traces: dict[int, list[dict[str, Any]]] | None = None
    if (raw_traces := extra.get("frontier_traces")) is not None:
        if not isinstance(raw_traces, Mapping):
            raise ToolInputError("frontier_traces 必须为偏移到指令追踪列表的映射对象")
        norm_traces = {}
        for k, v in raw_traces.items():
            if not _is_seq(v) or not all(isinstance(it, Mapping) for it in v):
                raise ToolInputError("frontier_traces 的每项值必须为指令对象列表")
            norm_traces[_parse_frontier_offset(k)] = [dict(it) for it in v]

    norm_dyn_edges: list[tuple[int, int]] = []
    if (raw_dyn := extra.get("dynamic_call_edges")) is not None:
        if not _is_seq(raw_dyn):
            raise ToolInputError("dynamic_call_edges 必须为调用边列表")
        for edge in raw_dyn:
            if isinstance(edge, Mapping):
                s_raw, d_raw = edge.get("from", edge.get("caller")), edge.get("to", edge.get("callee"))
            elif _is_seq(edge) and len(edge) == 2:
                s_raw, d_raw = edge[0], edge[1]
            else:
                raise ToolInputError("dynamic_call_edges 元素必须为二元组或包含 from/to 的对象")
            norm_dyn_edges.append((_parse_frontier_offset(s_raw), _parse_frontier_offset(d_raw)))

    return cfg, norm_inputs, env_overrides, is_static, parsed_map, norm_traces, tuple(norm_dyn_edges)


def _normalize_limits(base_lim: dict[str, Any]) -> None:
    if any(k not in _ALLOWED_LIMITS_KEYS for k in base_lim):
        raise ToolInputError(
            "limits 含未知键，仅支持 timeout_ms, max_insns, max_instructions, init_max_insns, init_max_instructions, max_dump_mb, max_trace_entries, batch_snapshot_mb"
        )
    for alias_k, canon_k, label in (
        ("max_instructions", "max_insns", "limits.max_instructions / limits.max_insns"),
        ("init_max_instructions", "init_max_insns", "limits.init_max_instructions / limits.init_max_insns"),
    ):
        has_alias = base_lim.get(alias_k) is not None
        has_canon = base_lim.get(canon_k) is not None
        if has_alias and has_canon:
            va = _parse_nonneg_int(base_lim[alias_k], label=label)
            vc = _parse_nonneg_int(base_lim[canon_k], label=label)
            if va != vc:
                raise ToolInputError(f"{label} 值冲突，请仅传入其中一个")
            base_lim[canon_k] = vc
            base_lim.pop(alias_k, None)
        elif has_alias:
            base_lim[canon_k] = _parse_nonneg_int(base_lim.pop(alias_k), label=label)
        elif has_canon:
            base_lim[canon_k] = _parse_nonneg_int(base_lim[canon_k], label=label)
        elif alias_k in base_lim:
            base_lim.pop(alias_k, None)
    for pos_k, label in (("max_dump_mb", "limits.max_dump_mb"), ("batch_snapshot_mb", "limits.batch_snapshot_mb")):
        if base_lim.get(pos_k) is not None:
            v = _parse_nonneg_int(base_lim[pos_k], label=label)
            if v <= 0:
                raise ToolInputError(f"{label} 必须为正整数")
            base_lim[pos_k] = v


def _sync_timeout_limits(timeout_seconds: Any, base_lim: dict[str, Any]) -> float | None:
    eff_outer: float | None = None
    if timeout_seconds is not None:
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ToolInputError("timeout_seconds 必须为正数（秒）")
        eff_outer = max(0.5, min(float(timeout_seconds), MAX_TIMEOUT_SECONDS))
    raw_tms = base_lim.get("timeout_ms")
    if raw_tms is not None:
        if isinstance(raw_tms, bool):
            raise ToolInputError("limits.timeout_ms 必须为正数（毫秒）")
        if isinstance(raw_tms, (int, float)):
            if not math.isfinite(raw_tms) or raw_tms <= 0:
                raise ToolInputError("limits.timeout_ms 必须为正数（毫秒）")
            tms_ms = float(raw_tms)
        elif isinstance(raw_tms, str) and (text := raw_tms.strip()):
            try:
                tms_ms = float(int(text, 0)) if text.lower().startswith("0x") else float(text)
            except ValueError:
                raise ToolInputError("limits.timeout_ms 必须为正数（毫秒）") from None
            if not math.isfinite(tms_ms) or tms_ms <= 0:
                raise ToolInputError("limits.timeout_ms 必须为正数（毫秒）")
        else:
            raise ToolInputError("limits.timeout_ms 必须为正数（毫秒）")
        if eff_outer is None:
            eff_outer = max(0.5, min(tms_ms / 1000.0, MAX_TIMEOUT_SECONDS))
        outer_ms = max(500, int(round(eff_outer * 1000)))
        base_lim["timeout_ms"] = max(500, min(int(round(tms_ms)), outer_ms))
    return eff_outer


async def _dispatch_unidbg_action(
    *, plugin: UnidbgPlugin, workspace: Any, file_store: Any | None, program_open: Callable[..., Any] | None,
    action: str, args: dict[str, Any] | None = None, symexec_plugin: Any | None = None,
    symexec_runner: Callable[..., Any] | None = None, runner: Any | None = None,
    program_locks: Any | None = None, **kw: Any,
) -> dict[str, Any]:
    act = str(action or "").strip().lower()
    if act not in _UNIDBG_ACTIONS:
        value, available = action, ", ".join(sorted(_UNIDBG_ACTIONS))
        raise ToolInputError(f"未知 unidbg_emulate action '{value}'，可选：{available}")
    extra: dict[str, Any] = dict(args) if isinstance(args, Mapping) else {}
    for k in _ALLOWED_EXTRA_KEYS:
        if kw.get(k) is not None and k not in extra:
            extra[k] = kw[k]
    warnings: list[str] = [_FOLD_TRACE_NON_TRACE_WARNING] if (extra.get("fold_trace") is True and act != "trace") else []

    if act == "help":
        return _append_warnings(_build_help_payload(plugin, topic=str(extra["topic"]) if extra.get("topic") is not None else None), warnings)
    if act == "status":
        return _append_warnings(dict(await plugin.health_check(file_store=file_store)), warnings)
    if act == "unquarantine":
        eff_sha = kw.get("sha256") or (str(extra["sha256"]) if extra.get("sha256") else None)
        if eff_sha and str(eff_sha).strip():
            return _append_warnings(dict(plugin.unquarantine(str(eff_sha))), warnings)
        if bool(extra.get("all", False)):
            return _append_warnings(dict(plugin.unquarantine(None)), warnings)
        raise ToolInputError("unquarantine 操作需要提供 sha256 或 args={'all': True}")
    if act == "rules":
        key = extra.get("key") or kw.get("sha256") or kw.get("package_name")
        rbody = kw.get("rules") if kw.get("rules") is not None else (extra.get("rules") or extra.get("rule"))
        return _append_warnings(_handle_rules_action(plugin, op=extra.get("op"), key=str(key) if key is not None else None, rules=rbody if isinstance(rbody, Mapping) else None, merge=bool(extra.get("merge", True))), warnings)

    if unk := sorted(str(k) for k in extra if k not in _ALLOWED_EXTRA_KEYS):
        value, available = ", ".join(unk), ", ".join(sorted(_ALLOWED_EXTRA_KEYS))
        raise ToolInputError(f"args 含未知键 {value}，可选：{available}")

    eff_entry = kw.get("entry") or (str(extra["entry"]) if extra.get("entry") else None)
    eff_entry_is_jni = bool(eff_entry and "->" in str(eff_entry))
    raw_ca = kw["call_args"] if kw.get("call_args") is not None else extra.get("call_args")
    eff_ca = [_validate_call_arg(a, f"call_args[{i}]", warnings=warnings, is_jni_entry=eff_entry_is_jni) for i, a in enumerate(raw_ca)] if _is_seq(raw_ca) else None
    eff_ba, batch_tags = _normalize_batch_args(kw["batch_args"] if kw.get("batch_args") is not None else extra.get("batch_args"), warnings=warnings, is_jni_entry=eff_entry_is_jni)
    if act in {"call", "batch_oracle", "trace"} and not (eff_entry and str(eff_entry).strip()):
        raise ToolInputError("call / batch_oracle / trace 操作必须提供非空 entry（符号名、JNI 方法或偏移）")
    if act == "batch_oracle" and (not _is_seq(eff_ba) or not eff_ba):
        raise ToolInputError("batch_oracle 操作必须提供非空 batch_args 参数列表")

    norm_br_off = norm_br_regs = norm_max_hits = norm_trace_mode = norm_setup = norm_stop_setup = None
    if act in _SETUP_CALL_ACTIONS:
        if extra.get("setup_calls") is not None:
            norm_setup = _normalize_setup_calls(extra["setup_calls"], warnings=warnings)
        if extra.get("stop_on_setup_error") is not None or norm_setup:
            if (rs := extra.get("stop_on_setup_error")) is not None and not isinstance(rs, bool):
                raise ToolInputError("stop_on_setup_error 必须为布尔值")
            norm_stop_setup = True if rs is None else rs
    if act in {"resolve_indirect", "trace"}:
        if act == "trace" and (rtm := extra.get("trace_mode")) is not None:
            if not isinstance(rtm, str) or not rtm.strip():
                raise ToolInputError("trace_mode 必须为非空字符串")
            norm_trace_mode = rtm.strip()
        raw_bo, raw_br, raw_mh = extra.get("br_offsets"), extra.get("br_regs"), extra.get("max_hits_per_site")
        if act == "resolve_indirect" or raw_bo is not None:
            norm_br_off = _normalize_br_offsets(raw_bo, required=(act == "resolve_indirect"))
        if act == "resolve_indirect" or raw_br is not None or raw_bo is not None:
            norm_br_regs = _normalize_br_regs(raw_br, br_offsets=norm_br_off, raw_offsets=raw_bo)
        if raw_mh is not None:
            if isinstance(raw_mh, bool) or not isinstance(raw_mh, int) or not (1 <= raw_mh <= _MAX_HITS_PER_SITE):
                raise ToolInputError("max_hits_per_site 必须为 1 到 4096 之间的整数")
            norm_max_hits = raw_mh

    norm_as = _normalize_address_space(extra.get("address_space"))
    pid = kw.get("program_id") or (str(extra["program_id"]).strip() if extra.get("program_id") else None)
    if extra.get("ghidra_image_base") is not None:
        img_base: int | None = _parse_nonneg_int(extra["ghidra_image_base"], label="ghidra_image_base", is_address=True)
    elif pid:
        b = await _resolve_program_image_base_async(workspace, pid, runner=runner, program_locks=program_locks)
        img_base = b if b > 0 else None
    else:
        img_base = None
    for label in ("capture_dirty", "trace_include_init", "is_static"):
        if (bv := extra.get(label)) is not None and not isinstance(bv, bool):
            raise ToolInputError(f"{label} 必须为布尔值")
    norm_rm = _normalize_read_memory(extra.get("read_memory"))
    base_lim = dict(kw["limits"]) if isinstance(kw.get("limits"), Mapping) else (dict(extra["limits"]) if isinstance(extra.get("limits"), Mapping) else {})
    _normalize_limits(base_lim)
    if (rmte := extra["max_trace_entries"] if extra.get("max_trace_entries") is not None else base_lim.get("max_trace_entries")) is not None:
        if isinstance(rmte, bool) or not isinstance(rmte, int) or not (1 <= rmte <= _MAX_TRACE_ENTRIES):
            raise ToolInputError("max_trace_entries 必须为 1 到 16384 之间的整数")
        base_lim["max_trace_entries"] = rmte
    emu_opts = _normalize_emulation_options(extra)
    raw_da = extra["address"] if extra.get("address") is not None else extra.get("dump_address")
    raw_ds = extra["size"] if extra.get("size") is not None else extra.get("dump_size")
    eff_da = f"0x{_parse_nonneg_int(raw_da, label='dump address', is_address=True):x}" if raw_da is not None else None
    if raw_ds is not None and (isinstance(raw_ds, bool) or not isinstance(raw_ds, int) or raw_ds <= 0):
        raise ToolInputError("dump size/dump_size 必须为正整数")
    if eff_da is not None:
        extra["address"] = eff_da
    if raw_ds is not None:
        extra["size"] = raw_ds

    arch_kw, plat_kw = kw.get("arch", "auto"), kw.get("platform", "auto")
    timeout_seconds = _sync_timeout_limits(kw.get("timeout_seconds"), base_lim)
    if act == "snippet":
        raw_ch = extra.get("code_hex")
        if not isinstance(raw_ch, str) or not raw_ch.strip():
            raise ToolInputError("snippet 操作必须提供非空十六进制字符串 code_hex（2..16384 字节）")
        cleaned = "".join(raw_ch.split())
        cleaned = cleaned[2:] if cleaned.lower().startswith("0x") else cleaned
        if not cleaned or len(cleaned) % 2 != 0:
            raise ToolInputError("code_hex 必须为偶数长度的合法十六进制字符串")
        try:
            decoded = bytes.fromhex(cleaned)
        except ValueError:
            raise ToolInputError("code_hex 不是合法十六进制字符串") from None
        if not (2 <= len(decoded) <= 16384):
            raise ToolInputError("code_hex 长度必须在 2 到 16384 字节之间")
        cand_a = extra.get("arch") if (not arch_kw or str(arch_kw).strip().lower() == "auto") and extra.get("arch") else arch_kw
        na = str(cand_a or "").strip().lower()
        snip_arch = ("thumb" if extra.get("thumb") is True else "arm64") if (not na or na == "auto") else ("thumb" if na in {"thumb", "thumb2"} else ("thumb" if _ARCH_ALIASES.get(na, na) == "arm32" and extra.get("thumb") is True else _ARCH_ALIASES.get(na, na)))
        if snip_arch not in _SNIPPET_ARCHES:
            raise ToolInputError("snippet 不支持的 arch，可选：arm64, arm32, thumb")
        sspec: dict[str, Any] = {"action": "snippet", "code_hex": decoded.hex(), "arch": snip_arch}
        if extra.get("base_address") is not None:
            addr = _parse_nonneg_int(extra["base_address"], label="snippet base_address", is_address=True)
            align_mask = 0x1 if snip_arch == "thumb" else 0x3
            if addr == 0 or (addr & align_mask) != 0:
                raise ToolInputError("snippet base_address 必须为非零且按指令对齐的地址（arm64/arm32 4 字节对齐，thumb 2 字节对齐）")
            sspec["base_address"] = f"0x{addr:x}"
        if eff_ca is not None:
            sspec["call_args"] = sspec["args"] = list(eff_ca)
        if norm_rm:
            sspec["read_memory"] = [dict(x) for x in norm_rm]
        if base_lim:
            sspec["limits"] = dict(base_lim)
        sspec.update(copy.deepcopy(emu_opts))
        res = await plugin.execute_job(sspec, sha256=None, package_name=None, timeout_seconds=timeout_seconds)
        for rk in ("materialized_args", "hook_events"):
            if rk in res and not isinstance(res[rk], list):
                res[rk] = [res[rk]]
        return _append_warnings(res, warnings)

    req_arch, req_plat = _parse_requested_arch_platform(
        str(extra["arch"]) if (not arch_kw or str(arch_kw).strip().lower() == "auto") and extra.get("arch") else arch_kw,
        str(extra["platform"]) if (not plat_kw or str(plat_kw).strip().lower() == "auto") and extra.get("platform") else plat_kw,
    )
    resolved = await asyncio.to_thread(
        _resolve_target_and_sha, plugin=plugin, workspace=workspace, file_store=file_store,
        target=kw.get("target") or (str(extra["target"]) if extra.get("target") else None),
        file_id=kw.get("file_id") or (str(extra["file_id"]) if extra.get("file_id") else None), program_id=pid,
        sha256=kw.get("sha256") or (str(extra["sha256"]) if extra.get("sha256") else None),
        apk_path=kw.get("apk_path") or (str(extra["apk_path"]) if extra.get("apk_path") else None),
        member=str(extra["member"]) if extra.get("member") else None,
    )
    norm_arch, norm_plat, arch_corr, plat_corr = _resolve_arch_platform(requested_arch=req_arch, requested_platform=req_plat, local_path=resolved.local_path)

    rules_m = kw.get("rules") if isinstance(kw.get("rules"), Mapping) else (extra.get("rules") if isinstance(extra.get("rules"), Mapping) else None)
    prof = kw.get("profile") or (str(extra["profile"]) if extra.get("profile") else None)
    spec: dict[str, Any] = {
        "action": act, "target": resolved.target, "arch": norm_arch, "platform": norm_plat,
        "profile": str(prof or ("generic_a10" if norm_plat == "android" else "ios_default")).strip(),
        "auto_stub": bool(kw.get("auto_stub", True)),
    }
    for k, v in (
        ("apk_path", resolved.apk_path), ("sibling_libs", list(resolved.sibling_libs) if resolved.sibling_libs else None),
        ("entry", str(eff_entry).strip() if eff_entry else None), ("args", list(eff_ca) if eff_ca is not None else None),
        ("batch_args", list(eff_ba) if eff_ba is not None else None), ("br_offsets", norm_br_off),
        ("br_regs", norm_br_regs or None), ("max_hits_per_site", norm_max_hits), ("trace_mode", norm_trace_mode),
        ("capture_dirty", extra.get("capture_dirty")), ("read_memory", [dict(x) for x in norm_rm] if norm_rm else None),
        ("trace_include_init", extra.get("trace_include_init")), ("address_space", norm_as),
        ("ghidra_image_base", f"0x{img_base:x}" if img_base and img_base > 0 else None),
        ("rules", dict(rules_m) if rules_m else None), ("limits", dict(base_lim) if base_lim else None),
    ):
        if v is not None:
            spec[k] = v
    if norm_setup:
        spec.update({"setup_calls": [dict(x) for x in norm_setup], "stop_on_setup_error": True if norm_stop_setup is None else bool(norm_stop_setup)})
    if act == "resolve_indirect":
        spec["backend"] = "unicorn2"
    elif act == "coverage_probe":
        if (rb := extra.get("backend")) is not None and str(rb).strip():
            nb = str(rb).strip().lower()
            if nb == "dynarmic":
                raise ToolInputError("coverage_probe 需要 BlockHook 支持，不支持 dynarmic 后端，请使用 unicorn2 或 auto")
            if nb not in {"auto", "unicorn2"}:
                raise ToolInputError("coverage_probe 不支持的 backend，可选：auto, unicorn2")
        spec["backend"] = "unicorn2"
    elif (rb := extra.get("backend")) is not None and str(rb).strip():
        if (nb := str(rb).strip().lower()) not in _SUPPORTED_BACKENDS:
            available = ", ".join(sorted(_SUPPORTED_BACKENDS))
            raise ToolInputError(f"不支持的 backend，可选：{available}")
        spec["backend"] = nb
    for pk in ("address", "size", "module", "jni_class", "jni_method", "is_static"):
        if extra.get(pk) is not None:
            spec[pk] = extra[pk]
    spec.update(copy.deepcopy(emu_opts))
    if act == "dump":
        if "address" not in spec and eff_da is not None:
            spec["address"] = eff_da
        if "size" not in spec and raw_ds is not None:
            spec["size"] = raw_ds
    elif act == "call":
        if eff_da is not None:
            spec["dump_address"] = eff_da
        if raw_ds is not None:
            spec["dump_size"] = raw_ds

    pkg_in = kw.get("package_name")
    eff_pkg = pkg_in.strip() if isinstance(pkg_in, str) and pkg_in.strip() else (str(extra["package_name"]).strip() if isinstance(extra.get("package_name"), str) and str(extra["package_name"]).strip() else None)
    if eff_pkg is None and resolved.apk_local_path is not None:
        eff_pkg = await asyncio.to_thread(_extract_apk_package_name, resolved.apk_local_path)
    if eff_pkg:
        spec.setdefault("package_name", eff_pkg)

    ingest_on_err = bool(extra.get("ingest_on_error", False))
    should_ingest = lambda r: (not r.get("quarantined")) and ((bool(r.get("ok")) and str(r.get("status") or "").strip().lower() not in _FAILED_JOB_STATUSES) or ingest_on_err)  # noqa: E731

    local_file_exists = _is_existing_local_file(resolved.local_path)

    if act == "coverage_probe":
        (
            probe_cfg,
            norm_inputs,
            env_overrides,
            is_static_flag,
            parsed_map,
            norm_traces,
            norm_dyn_edges,
        ) = await asyncio.to_thread(
            _normalize_coverage_probe_options,
            extra,
            base_lim,
            warnings=warnings,
            base_entry=eff_entry,
        )
        if env_overrides is not None:
            spec["env_overrides"] = env_overrides
        if is_static_flag is not None:
            spec["is_static"] = is_static_flag

        async def _unidbg_cov_runner(job_spec: dict[str, Any]) -> dict[str, Any]:
            job_lim = job_spec.get("limits")
            job_tms = job_lim.get("timeout_ms") if isinstance(job_lim, Mapping) else None
            eff_job_timeout = timeout_seconds
            if isinstance(job_tms, (int, float)) and not isinstance(job_tms, bool) and job_tms > 0:
                tms_s = max(0.5, float(job_tms) / 1000.0)
                eff_job_timeout = min(eff_job_timeout, tms_s) if eff_job_timeout is not None else tms_s
            res = await plugin.execute_job(
                job_spec, sha256=resolved.sha256, package_name=eff_pkg, timeout_seconds=eff_job_timeout
            )
            _reclassify_mount_mismatch(res, local_file_exists=local_file_exists)
            annotate_backend_fallback_degraded(job_spec, res)
            return res

        eff_sym_runner = symexec_runner if symexec_runner is not None else make_symexec_plugin_runner(symexec_plugin)
        report = await run_coverage_frontier_probe(
            unidbg_runner=_unidbg_cov_runner,
            base_spec=spec,
            static_map=parsed_map,
            symexec_runner=eff_sym_runner,
            config=probe_cfg,
            explicit_inputs=norm_inputs,
            base_call_args=eff_ca,
            frontier_traces=norm_traces,
            dynamic_call_edges=norm_dyn_edges,
        )
        cov_result = await asyncio.to_thread(report.to_dict)
        if arch_corr is not None:
            cov_result["arch_auto_corrected"] = arch_corr
        if plat_corr is not None:
            cov_result["platform_auto_corrected"] = plat_corr
        if _is_seq(cov_result.get("missing_jni")) and cov_result["missing_jni"]:
            cov_result.setdefault("next_step_hint", "检测到缺失的 Java/JNI 回调（missing_jni）：可先调用 analyze(engine='jadx', action='source', ...) 查看 Java 层实现，再用 emulate(action='rules', op='save', key=..., rules=...) 持久化声明式 stub 规则。")
        return _append_warnings(cov_result, warnings)

    async def _transform_result(res: dict[str, Any]) -> dict[str, Any]:
        _reclassify_mount_mismatch(res, local_file_exists=local_file_exists)
        if act == "unpack" and should_ingest(res) and not res.get("ingested_files") and (stored := await asyncio.to_thread(_ingest_outbox_files, plugin, file_store, res)):
            res["ingested_files"], res["file_id"] = stored, stored[0]["file_id"]
        return res

    result = await plugin.execute_job(spec, sha256=resolved.sha256, package_name=eff_pkg, timeout_seconds=timeout_seconds, result_transform=_transform_result)
    _reclassify_mount_mismatch(result, local_file_exists=local_file_exists)
    annotate_backend_fallback_degraded(spec, result)
    for rk in ("materialized_args", "hook_events"):
        if rk in result and not isinstance(result[rk], list):
            result[rk] = [result[rk]]
    if arch_corr is not None:
        result["arch_auto_corrected"] = arch_corr
    if plat_corr is not None:
        result["platform_auto_corrected"] = plat_corr
    if _is_seq(result.get("missing_jni")) and result["missing_jni"]:
        result.setdefault("next_step_hint", "检测到缺失的 Java/JNI 回调（missing_jni）：可先调用 analyze(engine='jadx', action='source', ...) 查看 Java 层实现，再用 emulate(action='rules', op='save', key=..., rules=...) 持久化声明式 stub 规则。")

    if act == "batch_oracle":
        result = _normalize_batch_oracle_result(result, row_tags=batch_tags)
    elif act == "trace" and extra.get("fold_trace") is True and isinstance(rt := result.get("trace"), list) and rt:
        try:
            result["folded_trace"] = fold_trace_to_pseudocode(rt, hook_events=result.get("hook_events"), arch=norm_arch, max_lines=int(extra.get("fold_max_lines") or 200))
        except Exception as exc:  # noqa: BLE001
            result["folded_trace"] = {"error": type(exc).__name__, "lines": [], "truncated": False}
    elif act == "resolve_indirect":
        obs = result["observed_edges"] if isinstance(result.get("observed_edges"), list) else []
        result["observed_edges"] = obs
        result.setdefault("sites_hit", len({str(e.get("br_offset")) for e in obs if isinstance(e, Mapping) and e.get("br_offset") is not None}))
        result.setdefault("next_step_hint", "未成功挂载任何间接跳转钩子（sites_hooked=0）；请检查 site_resolutions 中的 rejected_reason 并确认 address_space" if result.get("sites_hooked") == 0 else "可将 observed_edges 传入 edit(action='apply_deobfuscation') 写回 Ghidra 间接跳转引用（RefType.COMPUTED_JUMP）")

    if act in {"dump", "unpack", "call"} and should_ingest(result):
        if ingested := (result.get("ingested_files") or await asyncio.to_thread(_ingest_outbox_files, plugin, file_store, result)):
            result["ingested_files"], result["file_id"] = ingested, ingested[0]["file_id"]
            if bool(kw.get("open", False) or extra.get("open", False)) and program_open is not None:
                fid = ingested[0]["file_id"]
                opened = await program_open(file_id=fid) if inspect.iscoroutinefunction(program_open) else await asyncio.to_thread(program_open, file_id=fid)
                if inspect.isawaitable(opened):
                    opened = await opened
                if opened is not None:
                    result["opened_program"] = opened
                    if isinstance(opened, Mapping) and "program_id" in opened:
                        result["program_id"] = opened["program_id"]

    ev_key = next((s for c in (pid, result.get("program_id"), kw.get("file_id") or extra.get("file_id"), result.get("file_id"), resolved.sha256, resolved.target) if isinstance(c, str) and (s := c.strip())), resolved.target)
    _record_evidence_and_compact_overlay(result, evidence_key=ev_key, inline_overlay=bool(extra.get("inline_overlay", False)))
    return _append_warnings(result, warnings)


def build_emu_sandbox_api(
    plugin: UnidbgPlugin, workspace: Any, *, file_store: Any | None = None,
    program_open: Callable[..., Any] | None = None, symexec_plugin: Any | None = None,
    runner: Any | None = None, program_locks: Any | None = None,
) -> dict[str, Callable[..., Any]]:
    def _call(action: str, **kwargs: Any) -> dict[str, Any]:
        return _run_coro_sync(
            _dispatch_unidbg_action(
                plugin=plugin, workspace=workspace, file_store=file_store,
                program_open=program_open, symexec_plugin=symexec_plugin,
                runner=runner, program_locks=program_locks, action=action, **kwargs,
            ),
            plugin=plugin,
        )

    def _bind_action(act: str) -> Callable[..., dict[str, Any]]:
        def _fn(*, args: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
            return _call(act, args=args, **kw)

        _fn.__name__ = act
        return _fn

    def _status(*, args: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
        return _call("status", args=args, **kw)

    def _help(topic: str | None = None, *, args: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
        merged = dict(args) if isinstance(args, Mapping) else {}
        if topic is not None:
            merged.setdefault("topic", topic)
        return _call("help", args=merged or args, **kw)

    return {
        **{
            a: _bind_action(a)
            for a in (
                "unpack", "call", "batch_oracle", "dump", "trace",
                "resolve_indirect", "coverage_probe", "snippet", "rules", "unquarantine",
            )
        },
        "status": _status,
        "help": _help,
    }


def register_unidbg_plugin_tools(
    registry: ToolRegistry, workspace: Any, unidbg_plugin: UnidbgPlugin, *, file_store: Any | None = None,
    program_open: Callable[..., Any] | None = None, program_locks: Any | None = None,
    internal_registry: ToolRegistry | None = None, runner: Any | None = None,
    symexec_plugin: Any | None = None,
) -> None:
    _ = internal_registry

    async def unidbg_emulate(
        action: str, target: str | None = None, file_id: str | None = None, program_id: str | None = None,
        entry: str | None = None, arch: str | None = "auto", platform: str | None = "auto", profile: str | None = None,
        apk_path: str | None = None, call_args: list[Any] | None = None, batch_args: list[Any] | None = None,
        rules: dict[str, Any] | None = None, auto_stub: bool = True, limits: dict[str, Any] | None = None,
        open: bool = False, sha256: str | None = None, package_name: str | None = None,
        timeout_seconds: float | None = None, br_offsets: list[Any] | None = None,
        br_regs: dict[str, Any] | list[str] | None = None, max_hits_per_site: int | None = None,
        trace_mode: str | None = None, setup_calls: list[dict[str, Any]] | None = None,
        stop_on_setup_error: bool | None = None, capture_dirty: bool | None = None,
        read_memory: list[dict[str, Any]] | None = None, trace_include_init: bool | None = None,
        max_trace_entries: int | None = None, dump_address: str | int | None = None,
        dump_size: int | None = None, address_space: str | None = None,
        auto_map: bool | None = None, is_static: bool | None = None, args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return await _dispatch_unidbg_action(
            plugin=unidbg_plugin, workspace=workspace, file_store=file_store, program_open=program_open,
            symexec_plugin=symexec_plugin, runner=runner, program_locks=program_locks,
            **{k: v for k, v in locals().items() if k not in {"unidbg_plugin", "workspace", "file_store", "program_open", "symexec_plugin", "runner", "program_locks"}},
        )

    registry.register(ToolDefinition(
        name="unidbg_emulate", group="unidbg", scope="workspace", execution_lane="control",
        description="输入输出与副作用：可选隔离 unidbg 仿真侧车工具（通过 UDS/HTTP 调用无网容器池，严格锁外执行）；按 action 分发：unpack、call、batch_oracle、dump、trace、resolve_indirect、coverage_probe、snippet、rules、unquarantine、status、help。\n何时使用：静态反编译遇到加壳/加密字符串/复杂原生签名算法或需要动态验证函数输入输出与基本块覆盖率前沿时调用，亦可在 ghidra_exec 中直接调用 emu.* 沙箱接口。",
        handler=unidbg_emulate, annotations=_EMULATE_ANNOTATIONS,
    ))
