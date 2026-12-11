"""可选 `unidbg-sidecar` 隔离仿真插件工具注册（group="unidbg"，仅显式启用后挂载）。

支持 action：
- `unpack`：在隔离容器中执行 `.init_array` / `JNI_OnLoad` 脱壳与字符串/内存增量提取（支持 `open=True` 自动入库并打开）
- `call`：单次调用指定 native 导出函数 / JNI 方法 / 偏移地址
- `batch_oracle`：对同一目标函数批量喂入 `batch_args` 作为差分/明文预言机
- `dump`：执行并转储指定内存区间到共享 outbox（支持 `open=True` 自动入库为 `file_id` 并打开）
- `trace`：指令级 / 函数级轻量追踪（强制 Unicorn2 后端与 `max_insns` 上限）
- `rules`：按 `sha256` 或 `package_name` 读写声明式 JSON JNI/syscall stub 规则（零 Java 代码生成）
- `status`：探测全部已发现 worker 的健康状态、断路器与毒样本隔离统计
- `help`：返回工具参数说明与插件状态
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import inspect
from pathlib import Path, PurePosixPath
import struct
from typing import Any

from mcp.types import ToolAnnotations

from .. import apk, archives
from ..archives import ArchiveError
from ..files import FileStoreError
from .navigation import ToolInputError
from ..registry import ToolDefinition, ToolRegistry
from ..unidbg_plugin import UnidbgPlugin

_EMULATE_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
)

_UNIDBG_ACTIONS = frozenset(
    {
        "unpack",
        "call",
        "batch_oracle",
        "dump",
        "trace",
        "resolve_indirect",
        "rules",
        "unquarantine",
        "status",
        "help",
    }
)
_SUPPORTED_ARCHES = frozenset({"arm64", "arm32"})
_ARCH_ALIASES: dict[str, str] = {
    "arm": "arm32",
    "armv7": "arm32",
    "armv7a": "arm32",
    "armeabi": "arm32",
    "armeabi-v7a": "arm32",
    "thumb": "arm32",
    "thumb2": "arm32",
    "aarch64": "arm64",
    "arm64-v8a": "arm64",
    "arm64e": "arm64",
}
_SUPPORTED_PLATFORMS = frozenset({"android", "ios"})
_SUPPORTED_BACKENDS = frozenset({"dynarmic", "unicorn2"})
_RULES_OPS = frozenset({"get", "load", "save", "set", "delete", "list"})
_MAX_ARCHIVE_MEMBER_EXTRACT_BYTES = 512 * 1024 * 1024
_MAX_BR_OFFSETS = 256
_MAX_HITS_PER_SITE = 4096
_MAX_SETUP_CALLS = 64
_MAX_READ_MEMORY_ENTRIES = 16
_MAX_READ_MEMORY_SIZE = 65536
_MAX_TRACE_ENTRIES = 16384
_SETUP_CALL_ACTIONS = frozenset({"call", "batch_oracle", "trace", "resolve_indirect"})
_MAX_SIBLING_LIBS = 8
_MAX_SIBLING_LIB_BYTES = 32 * 1024 * 1024
_MAX_ELF_DYNAMIC_BYTES = 256 * 1024
_MAX_ELF_STRTAB_BYTES = 4 * 1024 * 1024
_ANDROID_SYSTEM_LIBS = frozenset(
    {
        "libc.so",
        "libm.so",
        "libdl.so",
        "liblog.so",
        "libz.so",
        "libandroid.so",
        "libEGL.so",
        "libOpenSLES.so",
        "libjnigraphics.so",
        "libmediandk.so",
        "libcamera2ndk.so",
        "libaaudio.so",
        "libnativewindow.so",
        "libsync.so",
        "libvulkan.so",
        "libstdc++.so",
        "libneuralnetworks.so",
        "libbinder_ndk.so",
        "libicuuc.so",
        "libicui18n.so",
    }
)
_ANDROID_SYSTEM_LIB_PREFIXES = ("libGLES",)
_ELF_MAGIC = b"\x7fELF"
_ELFCLASS32 = 1
_ELFCLASS64 = 2
_ELFDATA2LSB = 1
_ELFDATA2MSB = 2
_EM_ARM = 40
_EM_AARCH64 = 183
_CPU_TYPE_ARM64 = 0x0100000C
_MH_MAGIC_64 = b"\xcf\xfa\xed\xfe"  # little-endian 64-bit Mach-O
_MH_CIGAM_64 = b"\xfe\xed\xfa\xcf"  # big-endian 64-bit Mach-O
_FAT_MAGIC = b"\xca\xfe\xba\xbe"  # big-endian 32-bit Fat Mach-O (shared magic with Java .class)
_FAT_CIGAM = b"\xbe\xba\xfe\xca"  # little-endian 32-bit Fat Mach-O
_FAT_MAGIC_64 = b"\xca\xfe\xba\xbf"  # big-endian 64-bit Fat Mach-O
_FAT_CIGAM_64 = b"\xbf\xba\xfe\xca"  # little-endian 64-bit Fat Mach-O
_MAX_FAT_ARCH_SLICES = 20


def _run_coro_sync(coro: Any) -> Any:
    """在同步上下文（如 ghidra_exec 沙箱线程）中安全执行协程。"""

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


def _build_help_payload(plugin: UnidbgPlugin) -> dict[str, Any]:
    return {
        "tool": "unidbg_emulate",
        "status": plugin.stats(),
        "actions": {
            "unpack": {
                "required": ["target OR file_id OR program_id"],
                "optional": [
                    "arch(auto|arm64|arm32)",
                    "platform(auto|android|ios)",
                    "profile",
                    "apk_path",
                    "rules",
                    "auto_stub",
                    "limits",
                    "capture_dirty",
                    "read_memory",
                    "open",
                    "sha256",
                    "package_name",
                ],
                "summary": "在隔离 unidbg 容器中加载并脱壳，提取 .init_array/JNI_OnLoad 脏内存与解密字符串；open=True 时自动入库 outbox 产物。",
            },
            "call": {
                "required": ["(target OR file_id OR program_id)", "entry"],
                "optional": [
                    "call_args",
                    "args.setup_calls",
                    "args.stop_on_setup_error",
                    "capture_dirty",
                    "read_memory",
                    "arch",
                    "platform",
                    "profile",
                    "apk_path",
                    "rules",
                    "auto_stub",
                    "limits",
                ],
                "summary": "调用指定 native 导出函数、JNI 方法或偏移地址并返回返回值与缺失 JNI 列表；支持 args.setup_calls 前置初始化链与嵌套 JSON 数组自动装箱为 jobjectArray。",
            },
            "batch_oracle": {
                "required": ["(target OR file_id OR program_id)", "entry", "batch_args"],
                "optional": [
                    "args.setup_calls",
                    "args.stop_on_setup_error",
                    "arch",
                    "platform",
                    "profile",
                    "apk_path",
                    "rules",
                    "auto_stub",
                    "limits",
                ],
                "summary": "批量输入多组参数调用同一目标函数（适用于签名/加密预言机差分测试）；支持 args.setup_calls 前置初始化链。",
            },
            "dump": {
                "required": ["target OR file_id OR program_id"],
                "optional": [
                    "entry",
                    "call_args",
                    "address",
                    "size",
                    "dump_address",
                    "dump_size",
                    "capture_dirty",
                    "read_memory",
                    "open",
                    "arch",
                    "platform",
                    "profile",
                    "rules",
                    "limits",
                ],
                "summary": "执行后将内存转储写入共享 outbox；自动通过 file_store.add_export 入库并返回 file_id（open=True 时可直接打开）。",
            },
            "trace": {
                "required": ["(target OR file_id OR program_id)", "entry"],
                "optional": [
                    "call_args",
                    "args.setup_calls",
                    "args.stop_on_setup_error",
                    "trace_mode",
                    "trace_include_init",
                    "max_trace_entries",
                    "br_offsets",
                    "br_regs",
                    "max_hits_per_site",
                    "capture_dirty",
                    "read_memory",
                    "arch",
                    "platform",
                    "profile",
                    "rules",
                    "auto_stub",
                    "limits(max_insns,max_trace_entries,timeout_ms)",
                ],
                "summary": "启用 Unicorn2 后端执行带指令上限的轻量追踪（支持 trace_mode、trace_include_init、定向 br_offsets 与 args.setup_calls）。",
            },
            "resolve_indirect": {
                "required": ["(target OR file_id OR program_id)", "br_offsets(1..256)"],
                "optional": [
                    "br_regs",
                    "entry",
                    "call_args",
                    "args.setup_calls",
                    "args.stop_on_setup_error",
                    "max_hits_per_site",
                    "arch",
                    "platform",
                    "profile",
                    "apk_path",
                    "rules",
                    "auto_stub",
                    "limits",
                ],
                "summary": "在 Unicorn2 后端针对指定 br_offsets 注册单指令钩子，动态采集间接跳转目标 observed_edges，可回灌 edit(action='apply_deobfuscation')；支持 args.setup_calls。",
            },
            "rules": {
                "required": [],
                "optional": ["op(get|save|delete|list)", "key(sha256|package_name)", "rules", "merge"],
                "summary": "读写声明式 JSON JNI/syscall stub 规则库（零 Java 代码生成）。",
            },
            "unquarantine": {
                "required": [],
                "optional": ["sha256", "args.all(bool)"],
                "summary": "手动解除指定 sha256 或全部样本的毒样本隔离状态。",
            },
            "status": {
                "required": [],
                "optional": [],
                "summary": "探测全部已发现 worker 的 /health 状态、断路器与毒样本隔离信息。",
            },
            "help": {
                "required": [],
                "optional": [],
                "summary": "返回 unidbg_emulate 参数说明与插件统计。",
            },
        },
        "call_args_descriptors": {
            "jni_env": {
                "shape": {"type": "jni_env"},
                "description": "自动传入当前 Emulator 的 JNIEnv* 指针（用于以 0x... 偏移直接调用 JNI 函数实现）。",
            },
            "jstring": {
                "shape": {"type": "jstring", "value": "hello"},
                "description": "显式构造 JNI jstring 参数（普通 JSON 字符串也会按需自动包装）。",
            },
            "jbytearray": {
                "shape": {"type": "jbytearray", "value_b64": "AQID"},
                "description": "构造 JNI jbyteArray（byte[]），支持 value_b64 / value_hex / value。",
            },
            "jintarray": {
                "shape": {"type": "jintarray", "values": [1, 2, 3]},
                "description": "构造 JNI jintArray（int[]）。",
            },
            "jobjectarray": {
                "shape": {"type": "jobjectarray", "elements": ["a", {"type": "jbytearray", "value_hex": "deadbeef"}]},
                "description": "显式构造 JNI jobjectArray（Object[]），支持嵌套元素递归装箱。",
            },
            "jstringarray": {
                "shape": {"type": "jstringarray", "elements": ["POST", "host", "/api"]},
                "description": "显式构造 JNI String[]（jobjectArray）。",
            },
            "out_buf": {
                "shape": {"type": "out_buf", "size": 64},
                "description": "在仿真器堆上分配可写输出缓冲区，调用结束后自动回读其字节内容。",
            },
            "nested_array_autoboxing": {
                "shape": ["POST", "host", "/api"],
                "description": "call_args 中的嵌套 JSON 数组会自动递归装箱为 JNI jobjectArray（String[]/Object[]）。",
            },
        },
        "argument_conventions": {
            "setup_calls": (
                "可选 args.setup_calls（列表，最多 64 项，每项为 {entry, call_args?, is_static?}）与 "
                "args.stop_on_setup_error（bool，默认 True）；在 call/batch_oracle/trace/resolve_indirect "
                "主动作之前，于同一 Emulator 实例内按序执行（紧随 JNI_OnLoad 之后），实现单请求内有状态初始化且零跨请求污染。"
            ),
            "jobjectArray_autoboxing": (
                "call_args 中的嵌套 JSON 数组（如 ['POST', 'host', '/api']）会自动递归装箱为 JNI jobjectArray"
                "（String[]/Object[]）；亦支持显式描述符 {type: 'jobjectarray'|'jstringarray', elements: [...]} "
                "与 {type: 'jbytearray', value_b64|value_hex|value}。"
            ),
            "capture_dirty": (
                "可选 capture_dirty（bool）：开启后在执行期间捕获目标模块脏内存页与变更摘要。"
            ),
            "read_memory": (
                "可选 read_memory（列表，最多 16 项，每项 {address, size}，单次 size 1..65536 字节）："
                "执行结束后读取指定内存区间；若已打开 program_id，会自动减去 image_base 将 Ghidra VA 换算为模块相对偏移。"
            ),
        },
    }


def _extract_dump_entries(result: Mapping[str, Any]) -> list[tuple[str, str]]:
    """从 sidecar 响应中提取待入库的 outbox 文件名列表，返回 [(relative_name, display_name)]。"""

    entries: list[tuple[str, str]] = []
    seen: set[str] = set()

    def _add(raw_name: Any, preferred_name: Any = None) -> None:
        if not isinstance(raw_name, str) or not raw_name.strip():
            return
        rel = raw_name.strip()
        if rel in seen:
            return
        seen.add(rel)
        disp = (
            str(preferred_name).strip()
            if isinstance(preferred_name, str) and preferred_name.strip()
            else Path(rel).name
        )
        entries.append((rel, disp or "unidbg_dump.bin"))

    for key in ("dump_path", "dump_file", "outbox_file", "unpacked_file"):
        _add(result.get(key))

    for list_key in ("dump_paths", "dump_files", "dumps", "outbox_files", "unpacked_files"):
        raw_list = result.get(list_key)
        if not isinstance(raw_list, Sequence) or isinstance(raw_list, (str, bytes)):
            continue
        for item in raw_list:
            if isinstance(item, str):
                _add(item)
            elif isinstance(item, Mapping):
                _add(
                    item.get("dump_path")
                    or item.get("outbox_file")
                    or item.get("filename")
                    or item.get("file")
                    or item.get("path"),
                    preferred_name=item.get("name") or item.get("filename"),
                )
    return entries


def _ingest_outbox_files(
    plugin: UnidbgPlugin,
    file_store: Any | None,
    result: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """将 sidecar 写入共享 outbox 的脱壳/转储字节安全导入 FileStore，返回元数据列表。"""

    outbox_dir = plugin.config.outbox_dir
    if outbox_dir is None or file_store is None:
        return []
    entries = _extract_dump_entries(result)
    if not entries:
        return []

    outbox_root = outbox_dir.resolve()
    ingested: list[dict[str, Any]] = []
    for rel_name, display_name in entries:
        # 仅接受相对路径或单段文件名，防止路径穿越
        candidate = (outbox_root / Path(rel_name).name) if Path(rel_name).is_absolute() else (outbox_root / rel_name)
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            continue
        if not resolved.is_relative_to(outbox_root) or not resolved.is_file():
            continue
        try:
            data = resolved.read_bytes()
        except OSError:
            continue

        def _writer(stream: Any, payload: bytes = data) -> None:
            stream.write(payload)

        stored = file_store.add_export(display_name, _writer, kind="export")
        try:
            resolved.unlink(missing_ok=True)
        except OSError:
            pass
        ingested.append(
            {
                "file_id": stored.file_id,
                "name": stored.name,
                "size_bytes": stored.size_bytes,
                "sha256": stored.sha256,
            }
        )
    return ingested


@dataclass(frozen=True, slots=True)
class _ResolvedTarget:
    target: str
    sha256: str | None = None
    local_path: Path | None = None
    apk_path: str | None = None
    apk_local_path: Path | None = None
    sibling_libs: tuple[str, ...] = ()


def _extract_apk_package_name(apk_local_path: Path | None) -> str | None:
    """用纯 Python AXML 解析器从 APK 中快速提取 AndroidManifest.xml 的 package 名（<1ms）。"""

    if apk_local_path is None or not apk_local_path.is_file():
        return None
    try:
        with archives.open_zip(apk_local_path) as archive:
            if "AndroidManifest.xml" not in archive.namelist():
                return None
            raw = archives.read_member(archive, "AndroidManifest.xml", 8 * 1024 * 1024)
        root = apk.parse_axml(raw)
        pkg = root.attributes.get("package")
        if isinstance(pkg, str) and pkg.strip():
            return pkg.strip()
    except Exception:
        return None
    return None


def _is_system_android_lib(name: str) -> bool:
    """判断库名是否为 Android 标准系统库（无需从 APK 同目录提取）。"""

    if name in _ANDROID_SYSTEM_LIBS:
        return True
    return any(name.startswith(prefix) for prefix in _ANDROID_SYSTEM_LIB_PREFIXES)


def _read_cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    raw = blob[offset:] if end == -1 else blob[offset:end]
    if not raw or len(raw) > 256:
        return ""
    return raw.decode("utf-8", errors="ignore").strip()


def _parse_elf_dt_needed(path: Path) -> list[str]:
    """轻量纯 Python ELF DT_NEEDED 解析器（零外部依赖，支持 ELF32/64 LE/BE，严格有界 <1ms）。"""

    try:
        file_size = path.stat().st_size
    except OSError:
        return []
    if file_size < 52:
        return []

    try:
        with path.open("rb") as stream:
            ehdr = stream.read(64)
            if len(ehdr) < 52 or ehdr[:4] != _ELF_MAGIC:
                return []
            ei_class = ehdr[4]
            ei_data = ehdr[5]
            if ei_data == _ELFDATA2LSB:
                endian = "<"
            elif ei_data == _ELFDATA2MSB:
                endian = ">"
            else:
                return []

            if ei_class == _ELFCLASS32:
                e_phoff, e_shoff = struct.unpack_from(f"{endian}II", ehdr, 28)
                e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(f"{endian}HHHH", ehdr, 42)
                is_64 = False
            elif ei_class == _ELFCLASS64 and len(ehdr) >= 64:
                e_phoff, e_shoff = struct.unpack_from(f"{endian}QQ", ehdr, 32)
                e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(f"{endian}HHHH", ehdr, 54)
                is_64 = True
            else:
                return []

            needed_offsets: list[int] = []
            strtab_bytes: bytes = b""

            # 1. 优先通过 Program Headers (PT_DYNAMIC + PT_LOAD) 解析（兼容无节头表的 stripped .so）
            if e_phoff > 0 and 0 < e_phnum <= 256 and e_phentsize >= (56 if is_64 else 32):
                ph_total = e_phnum * e_phentsize
                if e_phoff + ph_total <= file_size:
                    stream.seek(e_phoff)
                    ph_data = stream.read(ph_total)
                    pt_loads: list[tuple[int, int, int]] = []
                    dyn_off = 0
                    dyn_filesz = 0
                    for i in range(e_phnum):
                        off = i * e_phentsize
                        if is_64:
                            p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz = struct.unpack_from(
                                f"{endian}IIQQQQ", ph_data, off
                            )
                        else:
                            p_type, p_offset, p_vaddr, _p_paddr, p_filesz = struct.unpack_from(
                                f"{endian}IIIII", ph_data, off
                            )
                        if p_type == 1 and p_filesz > 0:  # PT_LOAD
                            pt_loads.append((p_vaddr, p_vaddr + p_filesz, p_offset))
                        elif p_type == 2 and p_filesz > 0:  # PT_DYNAMIC
                            dyn_off = p_offset
                            dyn_filesz = p_filesz

                    if dyn_off > 0 and dyn_filesz > 0 and dyn_off < file_size:
                        read_dyn = min(dyn_filesz, _MAX_ELF_DYNAMIC_BYTES, file_size - dyn_off)
                        stream.seek(dyn_off)
                        dyn_data = stream.read(read_dyn)
                        entry_sz = 16 if is_64 else 8
                        fmt = f"{endian}qQ" if is_64 else f"{endian}iI"
                        strtab_vaddr: int | None = None
                        strsz: int | None = None
                        max_entries = min(len(dyn_data) // entry_sz, 4096)
                        for i in range(max_entries):
                            d_tag, d_val = struct.unpack_from(fmt, dyn_data, i * entry_sz)
                            if d_tag == 0:  # DT_NULL
                                break
                            if d_tag == 1:  # DT_NEEDED
                                needed_offsets.append(d_val)
                            elif d_tag == 5:  # DT_STRTAB
                                strtab_vaddr = d_val
                            elif d_tag == 10:  # DT_STRSZ
                                strsz = d_val

                        if needed_offsets and strtab_vaddr is not None:
                            strtab_file_off: int | None = None
                            for v_start, v_end, f_off in pt_loads:
                                if v_start <= strtab_vaddr < v_end:
                                    strtab_file_off = f_off + (strtab_vaddr - v_start)
                                    break
                            if strtab_file_off is None and strtab_vaddr < file_size:
                                strtab_file_off = strtab_vaddr
                            if strtab_file_off is not None and 0 <= strtab_file_off < file_size:
                                limit = strsz if (strsz is not None and strsz > 0) else (file_size - strtab_file_off)
                                read_str = min(limit, _MAX_ELF_STRTAB_BYTES, file_size - strtab_file_off)
                                stream.seek(strtab_file_off)
                                strtab_bytes = stream.read(read_str)

            # 2. 回退：通过 Section Headers (SHT_DYNAMIC + sh_link -> .dynstr) 解析
            if (not needed_offsets or not strtab_bytes) and (
                e_shoff > 0 and 0 < e_shnum <= 4096 and e_shentsize >= (64 if is_64 else 40)
            ):
                sh_total = e_shnum * e_shentsize
                if e_shoff + sh_total <= file_size:
                    stream.seek(e_shoff)
                    sh_data = stream.read(sh_total)
                    for i in range(e_shnum):
                        off = i * e_shentsize
                        if is_64:
                            sh_type = struct.unpack_from(f"{endian}I", sh_data, off + 4)[0]
                            if sh_type != 6:  # SHT_DYNAMIC
                                continue
                            sh_offset, sh_size, sh_link = struct.unpack_from(f"{endian}QQI", sh_data, off + 24)
                        else:
                            sh_type = struct.unpack_from(f"{endian}I", sh_data, off + 4)[0]
                            if sh_type != 6:  # SHT_DYNAMIC
                                continue
                            sh_offset, sh_size, sh_link = struct.unpack_from(f"{endian}III", sh_data, off + 16)

                        if not (0 <= sh_link < e_shnum) or sh_offset >= file_size or sh_size <= 0:
                            continue
                        link_off = sh_link * e_shentsize
                        if is_64:
                            str_offset, str_size = struct.unpack_from(f"{endian}QQ", sh_data, link_off + 24)
                        else:
                            str_offset, str_size = struct.unpack_from(f"{endian}II", sh_data, link_off + 16)
                        if str_offset >= file_size or str_size <= 0:
                            continue

                        read_dyn = min(sh_size, _MAX_ELF_DYNAMIC_BYTES, file_size - sh_offset)
                        stream.seek(sh_offset)
                        dyn_data = stream.read(read_dyn)
                        entry_sz = 16 if is_64 else 8
                        fmt = f"{endian}qQ" if is_64 else f"{endian}iI"
                        needed_offsets = []
                        for j in range(min(len(dyn_data) // entry_sz, 4096)):
                            d_tag, d_val = struct.unpack_from(fmt, dyn_data, j * entry_sz)
                            if d_tag == 0:
                                break
                            if d_tag == 1:
                                needed_offsets.append(d_val)

                        if needed_offsets:
                            read_str = min(str_size, _MAX_ELF_STRTAB_BYTES, file_size - str_offset)
                            stream.seek(str_offset)
                            strtab_bytes = stream.read(read_str)
                            break
    except (OSError, struct.error):
        return []

    if not needed_offsets or not strtab_bytes:
        return []

    libs: list[str] = []
    seen: set[str] = set()
    for str_off in needed_offsets:
        lib_name = _read_cstr(strtab_bytes, str_off)
        if not lib_name or "/" in lib_name or "\\" in lib_name or ".." in lib_name:
            continue
        if lib_name not in seen:
            seen.add(lib_name)
            libs.append(lib_name)
    return libs


def _extract_sibling_dt_needed(
    file_store: Any,
    *,
    parent: Any,
    member: str,
    local_path: Path,
    mount: str,
) -> tuple[str, ...]:
    """从同一归档 ABI 目录自动幂等提取 ELF 依赖的非系统 DT_NEEDED 兄弟库（上限 8 个、单个 <=32 MiB）。"""

    posix = PurePosixPath(member)
    abi_dir = posix.parent.as_posix()
    if not abi_dir or abi_dir == ".":
        return ()
    self_name = posix.name

    needed = _parse_elf_dt_needed(local_path)
    candidates = [
        lib for lib in needed if lib != self_name and not _is_system_android_lib(lib)
    ]
    if not candidates:
        return ()

    blob_fn = getattr(file_store, "blob_path", None)
    if not callable(blob_fn):
        return ()
    try:
        parent_blob = Path(blob_fn(parent.file_id))
    except Exception:
        return ()
    if not parent_blob.is_file():
        return ()

    try:
        with archives.open_zip(parent_blob) as zf:
            info_by_name = {info.filename: info for info in zf.infolist() if not info.is_dir()}
    except (ArchiveError, OSError):
        return ()

    find_extracted = getattr(file_store, "find_extracted", None)
    sibling_mounts: list[str] = []
    for lib in candidates:
        if len(sibling_mounts) >= _MAX_SIBLING_LIBS:
            break
        sibling_member = f"{abi_dir}/{lib}"
        info = info_by_name.get(sibling_member)
        if info is None or info.file_size <= 0 or info.file_size > _MAX_SIBLING_LIB_BYTES:
            continue

        stored_sibling = find_extracted(parent.file_id, sibling_member) if callable(find_extracted) else None
        if stored_sibling is None:
            try:
                extracted_list = archives.extract(
                    file_store,
                    parent,
                    [sibling_member],
                    max_bytes=_MAX_SIBLING_LIB_BYTES,
                )
            except ArchiveError:
                continue
            if not extracted_list:
                continue
            stored_sibling = extracted_list[0].stored

        sibling_mounts.append(f"{mount}/{stored_sibling.file_id}/data/{stored_sibling.name}")

    return tuple(sibling_mounts)


def _sniff_binary_target(path: Path) -> tuple[str | None, str | None]:
    """轻量嗅探目标二进制头部（<4 KB），返回 `(arch, platform)`；无法识别时返回 `(None, None)`。"""

    try:
        with path.open("rb") as stream:
            head = stream.read(4096)
    except OSError:
        return None, None
    if len(head) < 4:
        return None, None

    magic = head[:4]
    if magic == _ELF_MAGIC:
        if len(head) < 20:
            return None, None
        ei_class = head[4]
        ei_data = head[5]
        if ei_data == _ELFDATA2LSB:
            endian = "<"
        elif ei_data == _ELFDATA2MSB:
            endian = ">"
        else:
            return None, None
        e_machine = struct.unpack(f"{endian}H", head[18:20])[0]
        if ei_class == _ELFCLASS32 and e_machine == _EM_ARM:
            return "arm32", "android"
        if ei_class == _ELFCLASS64 and e_machine == _EM_AARCH64:
            return "arm64", "android"
        return None, None

    if magic in (_MH_MAGIC_64, _MH_CIGAM_64):
        if len(head) < 8:
            return None, None
        endian = "<" if magic == _MH_MAGIC_64 else ">"
        cputype = struct.unpack(f"{endian}I", head[4:8])[0]
        if cputype == _CPU_TYPE_ARM64:
            return "arm64", "ios"
        return None, None

    if magic in (_FAT_MAGIC, _FAT_CIGAM, _FAT_MAGIC_64, _FAT_CIGAM_64):
        if len(head) < 8:
            return None, None
        endian = ">" if magic in (_FAT_MAGIC, _FAT_MAGIC_64) else "<"
        nfat_arch = struct.unpack(f"{endian}I", head[4:8])[0]
        # Java .class 同样以 0xCAFEBABE 开头，但 bytes[4:8] 为 class 版本号（如 0x00000034 = 52 > 20）
        if not (1 <= nfat_arch <= _MAX_FAT_ARCH_SLICES):
            return None, None
        entry_size = 32 if magic in (_FAT_MAGIC_64, _FAT_CIGAM_64) else 20
        for idx in range(nfat_arch):
            offset = 8 + idx * entry_size
            if offset + 4 > len(head):
                break
            slice_cputype = struct.unpack(f"{endian}I", head[offset : offset + 4])[0]
            if slice_cputype == _CPU_TYPE_ARM64:
                return "arm64", "ios"
        return None, None

    return None, None


def _lookup_program_source(
    workspace: Any,
    program_id: str,
) -> tuple[Mapping[str, Any] | None, Mapping[str, Any] | None]:
    """按 program_id（含前缀）依次查询已打开会话、可恢复会话清单与元数据钩子。"""

    raw_pid = program_id.strip()
    if not raw_pid:
        return None, None

    resolved_pid = raw_pid
    resolver = getattr(workspace, "resolve_program_id", None)
    if callable(resolver):
        try:
            resolved_pid = str(resolver(raw_pid, include_restorable=True))
        except TypeError:
            try:
                resolved_pid = str(resolver(raw_pid))
            except Exception:
                resolved_pid = raw_pid
        except Exception:
            resolved_pid = raw_pid

    # 1. 优先查询已打开会话
    source_of = getattr(workspace, "source_of", None)
    if callable(source_of):
        try:
            src = source_of(resolved_pid)
        except Exception:
            src = None
        if isinstance(src, Mapping):
            return src, None

    # 2. 查询全部会话（含磁盘上尚未打开的 restorable 清单）
    for list_attr in ("list_open", "list_programs"):
        list_fn = getattr(workspace, list_attr, None)
        if not callable(list_fn):
            continue
        try:
            entries = list_fn(include_restorable=True)
        except TypeError:
            try:
                entries = list_fn()
            except Exception:
                continue
        except Exception:
            continue
        if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)):
            continue

        exact_match: Mapping[str, Any] | None = None
        prefix_matches: list[Mapping[str, Any]] = []
        for item in entries:
            if not isinstance(item, Mapping):
                continue
            item_pid = str(item.get("program_id") or "").strip()
            if not item_pid:
                continue
            if item_pid == resolved_pid or item_pid == raw_pid:
                exact_match = item
                break
            if item_pid.startswith(raw_pid):
                prefix_matches.append(item)

        matched = exact_match or (prefix_matches[0] if len(prefix_matches) == 1 else None)
        if matched is not None:
            src = matched.get("source") if isinstance(matched.get("source"), Mapping) else None
            return src, matched

    # 3. 兼容自定义 / mock workspace 的元数据查询接口
    info_fn = getattr(workspace, "get_program_metadata", None) or getattr(
        workspace, "program_metadata", None
    )
    if callable(info_fn):
        try:
            meta = info_fn(resolved_pid)
        except Exception:
            meta = None
        if isinstance(meta, Mapping):
            src = meta.get("source") if isinstance(meta.get("source"), Mapping) else None
            return src, meta

    return None, None


def _extract_archive_member(file_store: Any, parent: Any, member: str) -> Any:
    """将归档（APK/ZIP/IPA 等）内的成员安全提取并缓存在 FileStore 中，供 sidecar /files 挂载读取。"""

    find_extracted = getattr(file_store, "find_extracted", None)
    if callable(find_extracted):
        existing = find_extracted(parent.file_id, member)
        if existing is not None:
            return existing
    try:
        extracted = archives.extract(
            file_store,
            parent,
            [member],
            max_bytes=_MAX_ARCHIVE_MEMBER_EXTRACT_BYTES,
        )
    except ArchiveError as exc:
        raise ToolInputError(f"无法提取归档成员 '{member}'") from exc
    if not extracted:
        raise ToolInputError(f"无法提取归档成员 '{member}'")
    return extracted[0].stored


def _resolve_local_target_path(
    *,
    resolved_target: str,
    mount: str,
    file_store: Any | None,
) -> Path | None:
    """尝试将 sidecar 目标路径映射回宿主机可读路径以执行头部嗅探。"""

    if not resolved_target:
        return None
    prefix = f"{mount}/"
    if resolved_target.startswith(prefix) and file_store is not None and hasattr(file_store, "root"):
        rel = resolved_target[len(prefix) :]
        if rel:
            try:
                store_root = Path(file_store.root).resolve()
                candidate = (store_root / rel).resolve()
                if candidate.is_relative_to(store_root) and candidate.is_file():
                    return candidate
            except OSError:
                pass
    try:
        direct = Path(resolved_target)
        if direct.is_file():
            return direct
    except OSError:
        pass
    return None


def _resolve_target_and_sha(
    *,
    plugin: UnidbgPlugin,
    workspace: Any,
    file_store: Any | None,
    target: str | None,
    file_id: str | None,
    program_id: str | None,
    sha256: str | None,
    apk_path: str | None = None,
    member: str | None = None,
) -> _ResolvedTarget:
    """解析 sidecar 侧的 target 路径、样本 sha256、宿主机路径与自动推导的 apk_path（无锁只读/幂等提取）。"""

    mount = plugin.config.files_mount.rstrip("/")
    resolved_target = str(target or "").strip()
    resolved_sha = str(sha256 or "").strip().lower() or None
    resolved_apk_path = str(apk_path or "").strip() or None
    apk_local_path: Path | None = None
    local_path: Path | None = None
    resolved_siblings: tuple[str, ...] = ()

    def _mount_path(stored: Any) -> str:
        return f"{mount}/{stored.file_id}/data/{stored.name}"

    def _blob_path(stored_file_id: str) -> Path | None:
        if file_store is None:
            return None
        blob_fn = getattr(file_store, "blob_path", None)
        if not callable(blob_fn):
            return None
        try:
            candidate = Path(blob_fn(stored_file_id))
            return candidate if candidate.is_file() else None
        except Exception:
            return None

    def _resolve_from_file_id(
        fid: str,
        mem: str | None,
    ) -> tuple[str, str | None, Path | None, str | None, Path | None, tuple[str, ...]]:
        stored = file_store.get(fid.strip())
        if mem:
            inferred_apk = _mount_path(stored)
            inferred_apk_local = _blob_path(stored.file_id)
            extracted = _extract_archive_member(file_store, stored, mem)
            extracted_local = _blob_path(extracted.file_id)
            siblings: tuple[str, ...] = ()
            if extracted_local is not None:
                siblings = _extract_sibling_dt_needed(
                    file_store,
                    parent=stored,
                    member=mem,
                    local_path=extracted_local,
                    mount=mount,
                )
            return (
                _mount_path(extracted),
                extracted.sha256,
                extracted_local,
                inferred_apk,
                inferred_apk_local,
                siblings,
            )
        inferred_apk: str | None = None
        inferred_apk_local: Path | None = None
        siblings = ()
        parent_id = getattr(stored, "parent_file_id", None)
        stored_local = _blob_path(stored.file_id)
        if isinstance(parent_id, str) and parent_id.strip():
            try:
                parent = file_store.get(parent_id)
                if getattr(getattr(parent, "format", None), "archive", False):
                    inferred_apk = _mount_path(parent)
                    inferred_apk_local = _blob_path(parent.file_id)
                    stored_member = getattr(stored, "parent_member", None) or getattr(stored, "member", None)
                    if isinstance(stored_member, str) and stored_member.strip() and stored_local is not None:
                        siblings = _extract_sibling_dt_needed(
                            file_store,
                            parent=parent,
                            member=stored_member.strip(),
                            local_path=stored_local,
                            mount=mount,
                        )
            except Exception:
                pass
        return (
            _mount_path(stored),
            stored.sha256,
            stored_local,
            inferred_apk,
            inferred_apk_local,
            siblings,
        )

    norm_member = str(member).strip() if isinstance(member, str) and member.strip() else None

    if file_id and file_store is not None:
        fid_target, fid_sha, fid_local, fid_apk, fid_apk_local, fid_siblings = _resolve_from_file_id(
            str(file_id), norm_member
        )
        if resolved_target:
            same_target = resolved_target == fid_target
            if not same_target and fid_local is not None:
                explicit_local = _resolve_local_target_path(
                    resolved_target=resolved_target,
                    mount=mount,
                    file_store=file_store,
                )
                if explicit_local is not None:
                    try:
                        same_target = explicit_local.resolve() == fid_local.resolve()
                    except OSError:
                        same_target = False
            if not same_target:
                raise ToolInputError(
                    "同时传入的 target 与 file_id 指向不同文件，请仅传入其中之一或确保两者一致"
                )
        if not resolved_sha and fid_sha:
            resolved_sha = fid_sha
        if not resolved_target:
            resolved_target = fid_target
        if local_path is None and fid_local is not None:
            local_path = fid_local
        if not resolved_apk_path and fid_apk:
            resolved_apk_path = fid_apk
            if apk_local_path is None and fid_apk_local is not None:
                apk_local_path = fid_apk_local
        elif (
            resolved_apk_path
            and fid_apk
            and resolved_apk_path == fid_apk
            and apk_local_path is None
            and fid_apk_local is not None
        ):
            apk_local_path = fid_apk_local
        if not resolved_siblings and fid_siblings:
            resolved_siblings = fid_siblings

    if program_id and workspace is not None and (not resolved_target or not resolved_sha or local_path is None):
        source, meta = _lookup_program_source(workspace, str(program_id))
        if isinstance(meta, Mapping) and not resolved_sha and isinstance(meta.get("sha256"), str):
            resolved_sha = meta["sha256"].strip().lower() or None

        src_file_id = (
            source.get("file_id")
            if isinstance(source, Mapping) and isinstance(source.get("file_id"), str)
            else (meta.get("file_id") if isinstance(meta, Mapping) and isinstance(meta.get("file_id"), str) else None)
        )
        src_member_raw = (
            source.get("member")
            if isinstance(source, Mapping) and isinstance(source.get("member"), str)
            else (meta.get("member") if isinstance(meta, Mapping) and isinstance(meta.get("member"), str) else None)
        )
        src_member = src_member_raw.strip() if isinstance(src_member_raw, str) and src_member_raw.strip() else None

        if src_file_id and file_store is not None:
            try:
                fid_target, fid_sha, fid_local, fid_apk, fid_apk_local, fid_siblings = _resolve_from_file_id(
                    src_file_id, src_member
                )
            except FileStoreError as exc:
                raise ToolInputError(
                    f"无法从文件存储解析 program_id='{program_id}' 对应的源文件"
                ) from exc
            if not resolved_sha and fid_sha:
                resolved_sha = fid_sha
            if not resolved_target:
                resolved_target = fid_target
            if local_path is None and fid_local is not None:
                local_path = fid_local
            if not resolved_apk_path and fid_apk:
                resolved_apk_path = fid_apk
                if apk_local_path is None and fid_apk_local is not None:
                    apk_local_path = fid_apk_local
            elif (
                resolved_apk_path
                and fid_apk
                and resolved_apk_path == fid_apk
                and apk_local_path is None
                and fid_apk_local is not None
            ):
                apk_local_path = fid_apk_local
            if not resolved_siblings and fid_siblings:
                resolved_siblings = fid_siblings
        elif isinstance(source, Mapping) and isinstance(source.get("binary_path"), str) and source["binary_path"].strip():
            binary_path = source["binary_path"].strip()
            if not resolved_target:
                resolved_target = binary_path
            if local_path is None:
                candidate = Path(binary_path)
                if candidate.is_file():
                    local_path = candidate
        elif not resolved_target and isinstance(meta, Mapping) and isinstance(meta.get("name"), str) and meta["name"].strip():
            resolved_target = f"{mount}/{meta['name'].strip()}"

    if not resolved_target:
        raise ToolInputError("必须提供 target、file_id 或有效的 program_id")

    if local_path is None:
        local_path = _resolve_local_target_path(
            resolved_target=resolved_target,
            mount=mount,
            file_store=file_store,
        )
    if apk_local_path is None and resolved_apk_path:
        apk_local_path = _resolve_local_target_path(
            resolved_target=resolved_apk_path,
            mount=mount,
            file_store=file_store,
        )

    return _ResolvedTarget(
        target=resolved_target,
        sha256=resolved_sha,
        local_path=local_path,
        apk_path=resolved_apk_path,
        apk_local_path=apk_local_path,
        sibling_libs=resolved_siblings,
    )


def _parse_requested_arch_platform(
    arch: str | None,
    platform: str | None,
) -> tuple[str | None, str | None]:
    """校验并规范化调用方请求的 arch / platform；省略、None 或 'auto' 返回 None 表示自动嗅探。"""

    raw_arch = str(arch or "").strip().lower()
    if raw_arch in _ARCH_ALIASES:
        raw_arch = _ARCH_ALIASES[raw_arch]
    if not raw_arch or raw_arch == "auto":
        requested_arch: str | None = None
    elif raw_arch in _SUPPORTED_ARCHES:
        requested_arch = raw_arch
    else:
        available = ", ".join(sorted(_SUPPORTED_ARCHES | {"auto"}))
        raise ToolInputError(f"不支持的 arch，可选：{available}")

    raw_platform = str(platform or "").strip().lower()
    if not raw_platform or raw_platform == "auto":
        requested_platform: str | None = None
    elif raw_platform in _SUPPORTED_PLATFORMS:
        requested_platform = raw_platform
    else:
        available = ", ".join(sorted(_SUPPORTED_PLATFORMS | {"auto"}))
        raise ToolInputError(f"不支持的 platform，可选：{available}")

    return requested_arch, requested_platform


def _resolve_arch_platform(
    *,
    requested_arch: str | None,
    requested_platform: str | None,
    local_path: Path | None,
) -> tuple[str, str, dict[str, str] | None, dict[str, str] | None]:
    """结合二进制头嗅探解析最终 (arch, platform) 及可能发生的自动纠偏记录。"""

    detected_arch, detected_platform = (
        _sniff_binary_target(local_path) if local_path is not None else (None, None)
    )

    arch_auto_corrected: dict[str, str] | None = None
    if requested_arch is None:
        eff_arch = detected_arch or "arm64"
    elif detected_arch is not None and detected_arch != requested_arch:
        eff_arch = detected_arch
        arch_auto_corrected = {"requested": requested_arch, "detected": detected_arch}
    else:
        eff_arch = requested_arch

    platform_auto_corrected: dict[str, str] | None = None
    if requested_platform is None:
        eff_platform = detected_platform or "android"
    elif detected_platform is not None and detected_platform != requested_platform:
        eff_platform = detected_platform
        platform_auto_corrected = {"requested": requested_platform, "detected": detected_platform}
    else:
        eff_platform = requested_platform

    return eff_arch, eff_platform, arch_auto_corrected, platform_auto_corrected


def _parse_offset_value(raw: Any) -> int:
    """解析非负偏移量（int 或 0x 十六进制/十进制字符串），非法时抛 ToolInputError。"""

    if isinstance(raw, bool):
        raise ToolInputError("br_offsets 元素必须为非负整数或十六进制偏移字符串")
    if isinstance(raw, int):
        if raw < 0:
            raise ToolInputError("br_offsets 元素不得为负数")
        return raw
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise ToolInputError("br_offsets 元素不得为空字符串")
        try:
            val = int(text, 0)
        except ValueError:
            raise ToolInputError("br_offsets 元素必须为非负整数或十六进制偏移字符串") from None
        if val < 0:
            raise ToolInputError("br_offsets 元素不得为负数")
        return val
    raise ToolInputError("br_offsets 元素必须为非负整数或十六进制偏移字符串")


def _normalize_br_offsets(raw: Any, *, required: bool) -> list[str] | None:
    """校验并规范化间接跳转偏移列表为去重后的 0x 小写十六进制字符串（最多 256 项）。"""

    if raw is None:
        if required:
            raise ToolInputError("resolve_indirect 操作必须提供非空 br_offsets 偏移列表（最多 256 项）")
        return None
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        raise ToolInputError("br_offsets 必须为偏移量列表（例如 ['0x1234', 0x5678]）")
    if not raw:
        if required:
            raise ToolInputError("resolve_indirect 操作必须提供非空 br_offsets 偏移列表（最多 256 项）")
        return []
    if len(raw) > _MAX_BR_OFFSETS:
        raise ToolInputError("br_offsets 最多支持 256 个间接跳转站点")

    normalized: list[str] = []
    seen: set[str] = set()
    for item in raw:
        off = _parse_offset_value(item)
        key = f"0x{off:x}"
        if key not in seen:
            seen.add(key)
            normalized.append(key)
    return normalized


def _normalize_br_regs(raw: Any) -> dict[str, str] | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise ToolInputError("br_regs 必须为偏移到寄存器名的字典映射")
    out: dict[str, str] = {}
    for k, v in raw.items():
        off = _parse_offset_value(k)
        if not isinstance(v, str) or not v.strip():
            raise ToolInputError("br_regs 的寄存器名必须为非空字符串")
        out[f"0x{off:x}"] = v.strip().lower()
    return out


def _normalize_max_hits_per_site(raw: Any) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int) or not (1 <= raw <= _MAX_HITS_PER_SITE):
        raise ToolInputError("max_hits_per_site 必须为 1 到 4096 之间的整数")
    return raw


def _normalize_setup_calls(raw: Any) -> list[dict[str, Any]] | None:
    """校验并规范化单请求前置初始化调用链（最多 64 项）。"""

    if raw is None:
        return None
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        raise ToolInputError("setup_calls 必须为调用配置列表（最多 64 项）")
    if len(raw) > _MAX_SETUP_CALLS:
        raise ToolInputError("setup_calls 最多支持 64 条前置初始化调用")
    if not raw:
        return []

    normalized: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            raise ToolInputError("setup_calls 元素必须为包含 entry 的 JSON 对象")
        raw_entry = item.get("entry")
        if not isinstance(raw_entry, str) or not raw_entry.strip():
            raise ToolInputError("setup_calls 每项必须提供非空字符串 entry")
        entry_spec: dict[str, Any] = {"entry": raw_entry.strip()}
        raw_call_args = item.get("call_args") if "call_args" in item else item.get("args")
        if raw_call_args is not None:
            if not isinstance(raw_call_args, Sequence) or isinstance(raw_call_args, (str, bytes)):
                raise ToolInputError("setup_calls 元素的 call_args 必须为参数列表")
            entry_spec["call_args"] = list(raw_call_args)
        if "is_static" in item and item["is_static"] is not None:
            if not isinstance(item["is_static"], bool):
                raise ToolInputError("setup_calls 元素的 is_static 必须为布尔值")
            entry_spec["is_static"] = item["is_static"]
        normalized.append(entry_spec)
    return normalized


def _normalize_stop_on_setup_error(raw: Any) -> bool:
    if raw is None:
        return True
    if not isinstance(raw, bool):
        raise ToolInputError("stop_on_setup_error 必须为布尔值")
    return raw


def _parse_memory_address(raw: Any) -> int:
    if isinstance(raw, bool):
        raise ToolInputError("read_memory 元素的 address 必须为非负整数或十六进制地址字符串")
    if isinstance(raw, int):
        if raw < 0:
            raise ToolInputError("read_memory 元素的 address 不得为负数")
        return raw
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise ToolInputError("read_memory 元素的 address 不得为空字符串")
        try:
            val = int(text, 0)
        except ValueError:
            raise ToolInputError("read_memory 元素的 address 必须为非负整数或十六进制地址字符串") from None
        if val < 0:
            raise ToolInputError("read_memory 元素的 address 不得为负数")
        return val
    raise ToolInputError("read_memory 元素的 address 必须为非负整数或十六进制地址字符串")


def _normalize_read_memory(raw: Any) -> list[dict[str, Any]] | None:
    """校验并规范化 read_memory 区间列表（最多 16 项，单次 size 1..65536 字节）。"""

    if raw is None:
        return None
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        raise ToolInputError("read_memory 必须为包含 address 与 size 的对象列表（最多 16 项）")
    if len(raw) > _MAX_READ_MEMORY_ENTRIES:
        raise ToolInputError("read_memory 最多支持 16 个内存读取区间")
    if not raw:
        return []

    normalized: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            raise ToolInputError("read_memory 元素必须为包含 address 与 size 的 JSON 对象")
        if "address" not in item or item["address"] is None:
            raise ToolInputError("read_memory 元素必须提供 address")
        addr_val = _parse_memory_address(item["address"])
        raw_size = item.get("size")
        if (
            isinstance(raw_size, bool)
            or not isinstance(raw_size, int)
            or not (1 <= raw_size <= _MAX_READ_MEMORY_SIZE)
        ):
            raise ToolInputError("read_memory 元素的 size 必须为 1 到 65536 之间的整数")
        normalized.append({"address": f"0x{addr_val:x}", "size": raw_size})
    return normalized


def _rebase_read_memory_for_program(
    read_memory: list[dict[str, Any]] | None,
    workspace: Any,
    program_id: str | None,
) -> tuple[list[dict[str, Any]] | None, int]:
    """若 read_memory 传入 Ghidra VA（>= image_base），自动减去 image_base 转为模块相对偏移。"""

    if not read_memory or not program_id:
        return read_memory, 0
    image_base = _lookup_program_image_base(workspace, program_id)
    if image_base <= 0:
        return read_memory, 0

    rebased: list[dict[str, Any]] = []
    rebased_count = 0
    for item in read_memory:
        addr_str = str(item["address"])
        try:
            val = int(addr_str, 16)
        except ValueError:
            rebased.append(dict(item))
            continue
        if val >= image_base:
            rebased.append({"address": hex(val - image_base), "size": item["size"]})
            rebased_count += 1
        else:
            rebased.append(dict(item))
    return rebased, rebased_count


def _normalize_max_trace_entries(raw: Any) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int) or not (1 <= raw <= _MAX_TRACE_ENTRIES):
        raise ToolInputError("max_trace_entries 必须为 1 到 16384 之间的整数")
    return raw


def _build_job_spec(
    *,
    action: str,
    target: str,
    arch: str,
    platform: str,
    profile: str | None,
    apk_path: str | None,
    entry: str | None,
    call_args: Sequence[Any] | None,
    batch_args: Sequence[Any] | None,
    rules: Mapping[str, Any] | None,
    auto_stub: bool,
    limits: Mapping[str, Any] | None,
    extra: Mapping[str, Any],
    outbox_dir: Path | None,
    sibling_libs: Sequence[str] | None = None,
    br_offsets: Sequence[str] | None = None,
    br_regs: Mapping[str, str] | None = None,
    max_hits_per_site: int | None = None,
    trace_mode: str | None = None,
    setup_calls: Sequence[Mapping[str, Any]] | None = None,
    stop_on_setup_error: bool | None = None,
    capture_dirty: bool | None = None,
    read_memory: Sequence[Mapping[str, Any]] | None = None,
    trace_include_init: bool | None = None,
    dump_address: str | int | None = None,
    dump_size: int | None = None,
) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "action": action,
        "target": target,
        "arch": arch,
        "platform": platform,
        "profile": str(profile or ("generic_a10" if platform == "android" else "ios_default")).strip(),
        "auto_stub": bool(auto_stub),
    }
    if apk_path:
        spec["apk_path"] = str(apk_path).strip()
    if sibling_libs:
        spec["sibling_libs"] = list(sibling_libs)
    if entry:
        spec["entry"] = str(entry).strip()
    if call_args is not None:
        spec["args"] = list(call_args)
    if batch_args is not None:
        spec["batch_args"] = list(batch_args)
    if setup_calls:
        spec["setup_calls"] = [dict(item) for item in setup_calls]
        spec["stop_on_setup_error"] = True if stop_on_setup_error is None else bool(stop_on_setup_error)
    if br_offsets is not None:
        spec["br_offsets"] = list(br_offsets)
    if br_regs:
        spec["br_regs"] = dict(br_regs)
    if max_hits_per_site is not None:
        spec["max_hits_per_site"] = max_hits_per_site
    if trace_mode:
        spec["trace_mode"] = trace_mode
    if capture_dirty is not None:
        spec["capture_dirty"] = capture_dirty
    if read_memory:
        spec["read_memory"] = [dict(item) for item in read_memory]
    if trace_include_init is not None:
        spec["trace_include_init"] = trace_include_init
    if isinstance(rules, Mapping) and rules:
        spec["rules"] = dict(rules)
    if isinstance(limits, Mapping) and limits:
        spec["limits"] = dict(limits)
    if outbox_dir is not None:
        spec["outbox_dir"] = "/outbox"
    if action == "resolve_indirect":
        spec["backend"] = "unicorn2"
    else:
        raw_backend = extra.get("backend")
        if raw_backend is not None and str(raw_backend).strip():
            norm_backend = str(raw_backend).strip().lower()
            if norm_backend not in _SUPPORTED_BACKENDS:
                available = ", ".join(sorted(_SUPPORTED_BACKENDS))
                raise ToolInputError(f"不支持的 backend，可选：{available}")
            spec["backend"] = norm_backend
    for passthrough in ("address", "size", "module", "jni_class", "jni_method"):
        if passthrough in extra and extra[passthrough] is not None:
            spec[passthrough] = extra[passthrough]
    if action == "dump":
        if "address" not in spec and dump_address is not None:
            spec["address"] = dump_address
        if "size" not in spec and dump_size is not None:
            spec["size"] = dump_size
    return spec


async def _maybe_open_ingested(
    *,
    open_flag: bool,
    ingested: list[dict[str, Any]],
    program_open: Callable[..., Any] | None,
) -> Any:
    if not open_flag or not ingested or program_open is None:
        return None
    first_file_id = ingested[0]["file_id"]
    if inspect.iscoroutinefunction(program_open):
        return await program_open(file_id=first_file_id)
    res = await asyncio.to_thread(program_open, file_id=first_file_id)
    if inspect.isawaitable(res):
        return await res
    return res


def _handle_rules_action(
    plugin: UnidbgPlugin,
    *,
    op: str | None,
    key: str | None,
    rules: Mapping[str, Any] | None,
    merge: bool = True,
) -> dict[str, Any]:
    eff_op = str(op or "").strip().lower()
    if not eff_op:
        if rules is not None:
            eff_op = "save"
        elif key:
            eff_op = "get"
        else:
            eff_op = "list"

    if eff_op not in _RULES_OPS:
        value = eff_op
        available = ", ".join(sorted(_RULES_OPS))
        raise ToolInputError(f"未知 rules 操作 '{value}'，可选：{available}")

    if eff_op == "list":
        keys = plugin.list_rules()
        return {"ok": True, "action": "rules", "op": "list", "keys": keys, "count": len(keys)}

    if not key or not str(key).strip():
        raise ToolInputError("rules 操作需要提供 key（sha256 或 package_name）")

    if eff_op in {"get", "load"}:
        loaded = plugin.load_rules(str(key))
        return {"ok": True, "action": "rules", "op": "get", "key": str(key).strip(), "rules": loaded}

    if eff_op in {"save", "set"}:
        if not isinstance(rules, Mapping):
            raise ToolInputError("rules save 操作必须提供 JSON 对象格式的 rules")
        saved = plugin.save_rule(str(key), rules, merge=merge)
        return {"ok": True, "action": "rules", "op": "save", "key": str(key).strip(), "rules": saved}

    deleted = plugin.delete_rule(str(key))
    return {"ok": True, "action": "rules", "op": "delete", "key": str(key).strip(), "deleted": deleted}


def _lookup_program_image_base(workspace: Any, program_id: str | None) -> int:
    """获取 Ghidra 程序的 image_base（用于将 Ghidra VA 自动换算为模块相对偏移）。"""

    if not program_id or workspace is None:
        return 0
    pid = str(program_id).strip()
    if not pid:
        return 0
    # 1. Open program fast path (FlatProgramAPI or Program)
    contains_fn = getattr(workspace, "contains", None)
    if not callable(contains_fn) or contains_fn(pid):
        for attr in ("get", "get_program", "program_for", "resolve_program"):
            fn = getattr(workspace, attr, None)
            if callable(fn):
                try:
                    rec = fn(pid)
                    if rec is not None and callable(getattr(rec, "getCurrentProgram", None)):
                        prog = rec.getCurrentProgram()
                    else:
                        prog = getattr(rec, "program", rec)
                    if prog is not None and hasattr(prog, "getImageBase"):
                        base = prog.getImageBase()
                        if base is not None and hasattr(base, "getOffset"):
                            val = int(base.getOffset())
                            if val > 0:
                                return val
                except Exception:
                    pass
    # 2. Restorable metadata fallback
    try:
        _, meta = _lookup_program_source(workspace, pid)
        if isinstance(meta, Mapping) and meta.get("image_base") is not None:
            raw = str(meta["image_base"]).strip()
            if raw:
                val = int(raw, 16) if not raw.lower().startswith("0x") else int(raw, 16)
                if val > 0:
                    return val
    except Exception:
        pass
    return 0


def _rebase_br_offsets_for_program(
    br_offsets: list[str] | None,
    br_regs: dict[str, str] | None,
    workspace: Any,
    program_id: str | None,
) -> tuple[list[str] | None, dict[str, str] | None, int]:
    """若调用方传入 Ghidra VA（>= image_base），自动减去 image_base 转为模块相对偏移。"""

    if not br_offsets or not program_id:
        return br_offsets, br_regs, 0
    image_base = _lookup_program_image_base(workspace, program_id)
    if image_base <= 0:
        return br_offsets, br_regs, 0

    rebased_offsets: list[str] = []
    rebased_count = 0
    remap: dict[str, str] = {}
    for item in br_offsets:
        try:
            val = int(item, 16)
        except ValueError:
            rebased_offsets.append(item)
            continue
        if val >= image_base:
            rel = hex(val - image_base)
            rebased_offsets.append(rel)
            remap[item] = rel
            rebased_count += 1
        else:
            rebased_offsets.append(item)

    rebased_regs = br_regs
    if br_regs and remap:
        rebased_regs = {remap.get(k, k): v for k, v in br_regs.items()}
    return rebased_offsets, rebased_regs, rebased_count


async def _dispatch_unidbg_action(
    *,
    plugin: UnidbgPlugin,
    workspace: Any,
    file_store: Any | None,
    program_open: Callable[..., Any] | None,
    action: str,
    target: str | None = None,
    file_id: str | None = None,
    program_id: str | None = None,
    entry: str | None = None,
    arch: str | None = "auto",
    platform: str | None = "auto",
    profile: str | None = None,
    apk_path: str | None = None,
    call_args: list[Any] | None = None,
    batch_args: list[Any] | None = None,
    rules: dict[str, Any] | None = None,
    auto_stub: bool = True,
    limits: dict[str, Any] | None = None,
    open: bool = False,
    sha256: str | None = None,
    package_name: str | None = None,
    timeout_seconds: float | None = None,
    br_offsets: list[Any] | None = None,
    br_regs: dict[str, Any] | None = None,
    max_hits_per_site: int | None = None,
    trace_mode: str | None = None,
    setup_calls: list[dict[str, Any]] | None = None,
    stop_on_setup_error: bool | None = None,
    capture_dirty: bool | None = None,
    read_memory: list[dict[str, Any]] | None = None,
    trace_include_init: bool | None = None,
    max_trace_entries: int | None = None,
    dump_address: str | int | None = None,
    dump_size: int | None = None,
    args: dict[str, Any] | None = None,
) -> dict[str, Any]:
    act = str(action or "").strip().lower()
    if act not in _UNIDBG_ACTIONS:
        value = action
        available = ", ".join(sorted(_UNIDBG_ACTIONS))
        raise ToolInputError(f"未知 unidbg_emulate action '{value}'，可选：{available}")

    extra: dict[str, Any] = dict(args) if isinstance(args, Mapping) else {}

    if act == "help":
        return _build_help_payload(plugin)

    if act == "status":
        return await plugin.health_check()

    if act == "unquarantine":
        clear_all = bool(extra.get("all", False))
        eff_sha = sha256 or (str(extra["sha256"]) if extra.get("sha256") else None)
        if eff_sha and str(eff_sha).strip():
            return plugin.unquarantine(str(eff_sha))
        if clear_all:
            return plugin.unquarantine(None)
        raise ToolInputError("unquarantine 操作需要提供 sha256 或 args={'all': True}")

    if act == "rules":
        key = extra.get("key") or sha256 or package_name
        rule_body = rules if rules is not None else extra.get("rules") or extra.get("rule")
        merge_flag = bool(extra.get("merge", True))
        return _handle_rules_action(
            plugin,
            op=extra.get("op"),
            key=str(key) if key is not None else None,
            rules=rule_body if isinstance(rule_body, Mapping) else None,
            merge=merge_flag,
        )

    eff_entry = entry or (str(extra["entry"]) if extra.get("entry") else None)
    eff_call_args = call_args if call_args is not None else extra.get("call_args")
    eff_batch_args = batch_args if batch_args is not None else extra.get("batch_args")
    eff_open = bool(open or extra.get("open", False))
    eff_br_offsets_raw = br_offsets if br_offsets is not None else extra.get("br_offsets")
    eff_br_regs_raw = br_regs if br_regs is not None else extra.get("br_regs")
    eff_max_hits_raw = max_hits_per_site if max_hits_per_site is not None else extra.get("max_hits_per_site")
    eff_trace_mode_raw = trace_mode if trace_mode is not None else extra.get("trace_mode")

    if act in {"call", "batch_oracle", "trace"} and not (eff_entry and str(eff_entry).strip()):
        raise ToolInputError("call / batch_oracle / trace 操作必须提供非空 entry（符号名、JNI 方法或偏移）")

    if act == "batch_oracle":
        if not isinstance(eff_batch_args, Sequence) or isinstance(eff_batch_args, (str, bytes)) or not eff_batch_args:
            raise ToolInputError("batch_oracle 操作必须提供非空 batch_args 参数列表")

    norm_br_offsets: list[str] | None = None
    norm_br_regs: dict[str, str] | None = None
    norm_max_hits: int | None = None
    norm_trace_mode: str | None = None
    norm_setup_calls: list[dict[str, Any]] | None = None
    norm_stop_on_setup_error: bool | None = None

    if act in _SETUP_CALL_ACTIONS:
        eff_setup_calls_raw = setup_calls if setup_calls is not None else extra.get("setup_calls")
        eff_stop_on_setup_error_raw = (
            stop_on_setup_error
            if stop_on_setup_error is not None
            else extra.get("stop_on_setup_error")
        )
        if eff_setup_calls_raw is not None:
            norm_setup_calls = _normalize_setup_calls(eff_setup_calls_raw)
        if eff_stop_on_setup_error_raw is not None or norm_setup_calls:
            norm_stop_on_setup_error = _normalize_stop_on_setup_error(eff_stop_on_setup_error_raw)

    if act == "resolve_indirect":
        norm_br_offsets = _normalize_br_offsets(eff_br_offsets_raw, required=True)
        norm_br_regs = _normalize_br_regs(eff_br_regs_raw)
        norm_max_hits = _normalize_max_hits_per_site(eff_max_hits_raw)
    elif act == "trace":
        if eff_trace_mode_raw is not None:
            if not isinstance(eff_trace_mode_raw, str) or not eff_trace_mode_raw.strip():
                raise ToolInputError("trace_mode 必须为非空字符串")
            norm_trace_mode = eff_trace_mode_raw.strip()
        if eff_br_offsets_raw is not None:
            norm_br_offsets = _normalize_br_offsets(eff_br_offsets_raw, required=False)
        if eff_br_regs_raw is not None:
            norm_br_regs = _normalize_br_regs(eff_br_regs_raw)
        if eff_max_hits_raw is not None:
            norm_max_hits = _normalize_max_hits_per_site(eff_max_hits_raw)

    if norm_br_offsets and program_id:
        norm_br_offsets, norm_br_regs, _ = _rebase_br_offsets_for_program(
            norm_br_offsets,
            norm_br_regs,
            workspace,
            program_id,
        )

    eff_capture_dirty_raw = capture_dirty if capture_dirty is not None else extra.get("capture_dirty")
    norm_capture_dirty: bool | None = None
    if eff_capture_dirty_raw is not None:
        if not isinstance(eff_capture_dirty_raw, bool):
            raise ToolInputError("capture_dirty 必须为布尔值")
        norm_capture_dirty = eff_capture_dirty_raw

    eff_read_memory_raw = read_memory if read_memory is not None else extra.get("read_memory")
    norm_read_memory = _normalize_read_memory(eff_read_memory_raw)
    if norm_read_memory and program_id:
        norm_read_memory, _ = _rebase_read_memory_for_program(
            norm_read_memory,
            workspace,
            program_id,
        )

    eff_trace_include_init_raw = (
        trace_include_init if trace_include_init is not None else extra.get("trace_include_init")
    )
    norm_trace_include_init: bool | None = None
    if eff_trace_include_init_raw is not None:
        if not isinstance(eff_trace_include_init_raw, bool):
            raise ToolInputError("trace_include_init 必须为布尔值")
        norm_trace_include_init = eff_trace_include_init_raw

    base_limits = (
        dict(limits)
        if isinstance(limits, Mapping)
        else (dict(extra["limits"]) if isinstance(extra.get("limits"), Mapping) else {})
    )
    eff_max_trace_entries_raw = (
        max_trace_entries
        if max_trace_entries is not None
        else (
            extra.get("max_trace_entries")
            if extra.get("max_trace_entries") is not None
            else base_limits.get("max_trace_entries")
        )
    )
    norm_max_trace_entries = _normalize_max_trace_entries(eff_max_trace_entries_raw)
    if norm_max_trace_entries is not None:
        base_limits["max_trace_entries"] = norm_max_trace_entries
    eff_limits: dict[str, Any] | None = base_limits if base_limits else None

    eff_dump_address = dump_address if dump_address is not None else extra.get("dump_address")
    eff_dump_size = dump_size if dump_size is not None else extra.get("dump_size")

    raw_arch_input = arch
    if (not raw_arch_input or str(raw_arch_input).strip().lower() == "auto") and extra.get("arch"):
        raw_arch_input = str(extra["arch"])
    raw_platform_input = platform
    if (not raw_platform_input or str(raw_platform_input).strip().lower() == "auto") and extra.get("platform"):
        raw_platform_input = str(extra["platform"])

    requested_arch, requested_platform = _parse_requested_arch_platform(
        raw_arch_input,
        raw_platform_input,
    )
    resolved = await asyncio.to_thread(
        _resolve_target_and_sha,
        plugin=plugin,
        workspace=workspace,
        file_store=file_store,
        target=target or (str(extra["target"]) if extra.get("target") else None),
        file_id=file_id or (str(extra["file_id"]) if extra.get("file_id") else None),
        program_id=program_id,
        sha256=sha256 or (str(extra["sha256"]) if extra.get("sha256") else None),
        apk_path=apk_path or (str(extra["apk_path"]) if extra.get("apk_path") else None),
        member=str(extra["member"]) if extra.get("member") else None,
    )
    norm_arch, norm_platform, arch_auto_corrected, platform_auto_corrected = _resolve_arch_platform(
        requested_arch=requested_arch,
        requested_platform=requested_platform,
        local_path=resolved.local_path,
    )

    spec = _build_job_spec(
        action=act,
        target=resolved.target,
        arch=norm_arch,
        platform=norm_platform,
        profile=profile or (str(extra["profile"]) if extra.get("profile") else None),
        apk_path=resolved.apk_path,
        entry=eff_entry,
        call_args=eff_call_args if isinstance(eff_call_args, Sequence) and not isinstance(eff_call_args, (str, bytes)) else None,
        batch_args=eff_batch_args if isinstance(eff_batch_args, Sequence) and not isinstance(eff_batch_args, (str, bytes)) else None,
        rules=rules if isinstance(rules, Mapping) else (extra.get("rules") if isinstance(extra.get("rules"), Mapping) else None),
        auto_stub=auto_stub,
        limits=eff_limits,
        extra=extra,
        outbox_dir=plugin.config.outbox_dir,
        sibling_libs=resolved.sibling_libs or None,
        br_offsets=norm_br_offsets,
        br_regs=norm_br_regs,
        max_hits_per_site=norm_max_hits,
        trace_mode=norm_trace_mode,
        setup_calls=norm_setup_calls,
        stop_on_setup_error=norm_stop_on_setup_error,
        capture_dirty=norm_capture_dirty,
        read_memory=norm_read_memory,
        trace_include_init=norm_trace_include_init,
        dump_address=eff_dump_address,
        dump_size=eff_dump_size,
    )

    eff_package_name = (
        str(package_name).strip()
        if isinstance(package_name, str) and package_name.strip()
        else (
            str(extra["package_name"]).strip()
            if isinstance(extra.get("package_name"), str) and str(extra["package_name"]).strip()
            else None
        )
    )
    if eff_package_name is None and resolved.apk_local_path is not None:
        eff_package_name = await asyncio.to_thread(_extract_apk_package_name, resolved.apk_local_path)
    if eff_package_name and "package_name" not in spec:
        spec["package_name"] = eff_package_name

    # 严格锁外：此处绝不持有任何 ProgramLocks！
    result = await plugin.execute_job(
        spec,
        sha256=resolved.sha256,
        package_name=eff_package_name,
        timeout_seconds=timeout_seconds,
    )
    if arch_auto_corrected is not None:
        result["arch_auto_corrected"] = arch_auto_corrected
    if platform_auto_corrected is not None:
        result["platform_auto_corrected"] = platform_auto_corrected

    missing_jni = result.get("missing_jni")
    if isinstance(missing_jni, Sequence) and not isinstance(missing_jni, (str, bytes)) and len(missing_jni) > 0:
        result.setdefault(
            "next_step_hint",
            "检测到缺失的 Java/JNI 回调（missing_jni）：可先调用 jadx_analyze(action='source', ...) 查看 Java 层实现，再用 emulate(action='rules', op='save', key=..., rules=...) 持久化声明式 stub 规则。",
        )

    if act == "resolve_indirect":
        observed = result.get("observed_edges")
        if not isinstance(observed, list):
            observed = []
            result["observed_edges"] = observed
        if "sites_hooked" not in result:
            result["sites_hooked"] = len(norm_br_offsets or ())
        if "sites_hit" not in result:
            hit_sites = {
                str(edge.get("br_offset"))
                for edge in observed
                if isinstance(edge, Mapping) and edge.get("br_offset") is not None
            }
            result["sites_hit"] = len(hit_sites)
        result.setdefault(
            "next_step_hint",
            "可将 observed_edges 传入 edit(action='apply_deobfuscation') 写回 Ghidra 间接跳转引用（RefType.COMPUTED_JUMP）",
        )

    ingest_on_error = bool(extra.get("ingest_on_error", False))
    status_lower = str(result.get("status") or "").strip().lower()
    job_succeeded = bool(result.get("ok")) and status_lower not in {
        "timeout",
        "quarantined",
        "crash",
        "segfault",
        "sigsegv",
        "worker_crash",
        "oom",
        "client_error",
    }
    if act in {"dump", "unpack"} and not result.get("quarantined") and (job_succeeded or ingest_on_error):
        ingested = await asyncio.to_thread(_ingest_outbox_files, plugin, file_store, result)
        if ingested:
            result["ingested_files"] = ingested
            result["file_id"] = ingested[0]["file_id"]
            opened = await _maybe_open_ingested(
                open_flag=eff_open,
                ingested=ingested,
                program_open=program_open,
            )
            if opened is not None:
                result["opened_program"] = opened
                if isinstance(opened, Mapping) and "program_id" in opened:
                    result["program_id"] = opened["program_id"]

    return result


def build_emu_sandbox_api(
    plugin: UnidbgPlugin,
    workspace: Any,
    *,
    file_store: Any | None = None,
    program_open: Callable[..., Any] | None = None,
) -> dict[str, Callable[..., Any]]:
    """构造供 `ghidra_exec` 沙箱直接暴露的同步 `emu.*` 方法字典（严格锁外执行）。"""

    def _call(action: str, **kwargs: Any) -> dict[str, Any]:
        return _run_coro_sync(
            _dispatch_unidbg_action(
                plugin=plugin,
                workspace=workspace,
                file_store=file_store,
                program_open=program_open,
                action=action,
                **kwargs,
            )
        )

    def unpack(**kwargs: Any) -> dict[str, Any]:
        return _call("unpack", **kwargs)

    def call(**kwargs: Any) -> dict[str, Any]:
        return _call("call", **kwargs)

    def batch_oracle(**kwargs: Any) -> dict[str, Any]:
        return _call("batch_oracle", **kwargs)

    def dump(**kwargs: Any) -> dict[str, Any]:
        return _call("dump", **kwargs)

    def trace(**kwargs: Any) -> dict[str, Any]:
        return _call("trace", **kwargs)

    def resolve_indirect(**kwargs: Any) -> dict[str, Any]:
        return _call("resolve_indirect", **kwargs)

    def rules(**kwargs: Any) -> dict[str, Any]:
        return _call("rules", **kwargs)

    def status() -> dict[str, Any]:
        return _call("status")

    def help_info() -> dict[str, Any]:
        return _call("help")

    return {
        "unpack": unpack,
        "call": call,
        "batch_oracle": batch_oracle,
        "dump": dump,
        "trace": trace,
        "resolve_indirect": resolve_indirect,
        "rules": rules,
        "status": status,
        "help": help_info,
    }


def register_unidbg_plugin_tools(
    registry: ToolRegistry,
    workspace: Any,
    unidbg_plugin: UnidbgPlugin,
    *,
    file_store: Any | None = None,
    program_open: Callable[..., Any] | None = None,
    program_locks: Any | None = None,
    internal_registry: ToolRegistry | None = None,
    runner: Any | None = None,
) -> None:
    """将可选 `unidbg_emulate` 工具注册到 group='unidbg'（仅显式启用时挂载）。"""

    # program_locks / internal_registry / runner 保留参数位以与 triage 插件注册签名对齐；
    # unidbg_emulate 严格锁外执行，不持有 ProgramLocks。
    _ = (program_locks, internal_registry, runner)

    async def unidbg_emulate(
        action: str,
        target: str | None = None,
        file_id: str | None = None,
        program_id: str | None = None,
        entry: str | None = None,
        arch: str | None = "auto",
        platform: str | None = "auto",
        profile: str | None = None,
        apk_path: str | None = None,
        call_args: list[Any] | None = None,
        batch_args: list[Any] | None = None,
        rules: dict[str, Any] | None = None,
        auto_stub: bool = True,
        limits: dict[str, Any] | None = None,
        open: bool = False,
        sha256: str | None = None,
        package_name: str | None = None,
        timeout_seconds: float | None = None,
        br_offsets: list[Any] | None = None,
        br_regs: dict[str, Any] | None = None,
        max_hits_per_site: int | None = None,
        trace_mode: str | None = None,
        capture_dirty: bool | None = None,
        read_memory: list[dict[str, Any]] | None = None,
        trace_include_init: bool | None = None,
        max_trace_entries: int | None = None,
        dump_address: str | int | None = None,
        dump_size: int | None = None,
        args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return await _dispatch_unidbg_action(
            plugin=unidbg_plugin,
            workspace=workspace,
            file_store=file_store,
            program_open=program_open,
            action=action,
            target=target,
            file_id=file_id,
            program_id=program_id,
            entry=entry,
            arch=arch,
            platform=platform,
            profile=profile,
            apk_path=apk_path,
            call_args=call_args,
            batch_args=batch_args,
            rules=rules,
            auto_stub=auto_stub,
            limits=limits,
            open=open,
            sha256=sha256,
            package_name=package_name,
            timeout_seconds=timeout_seconds,
            br_offsets=br_offsets,
            br_regs=br_regs,
            max_hits_per_site=max_hits_per_site,
            trace_mode=trace_mode,
            capture_dirty=capture_dirty,
            read_memory=read_memory,
            trace_include_init=trace_include_init,
            max_trace_entries=max_trace_entries,
            dump_address=dump_address,
            dump_size=dump_size,
            args=args,
        )

    registry.register(
        ToolDefinition(
            name="unidbg_emulate",
            group="unidbg",
            scope="workspace",
            execution_lane="control",
            description=(
                "输入输出与副作用：可选隔离 unidbg 仿真侧车工具（通过 UDS/HTTP 调用无网容器池，严格锁外执行）；"
                "按 action 分发：unpack（执行 .init_array/JNI_OnLoad 脱壳并提取解密内存与字符串）、"
                "call（调用指定导出函数/JNI 方法/偏移）、batch_oracle（批量参数预言机）、"
                "dump（转储内存到共享 outbox 并自动入库返回 file_id，open=True 时自动打开）、"
                "trace（Unicorn2 指令上限追踪，支持 trace_mode 与 br_offsets）、"
                "resolve_indirect（Unicorn2 单指令 br_offsets 钩子动态采集间接跳转目标 observed_edges）、"
                "rules（按 sha256/package_name 持久化声明式 JSON JNI stub 规则）、"
                "unquarantine（解除指定 sha256 或全部毒样本隔离）、"
                "status（探测 worker 池与断路器/隔离状态）、help（查看说明）。\n"
                "何时使用：静态反编译遇到加壳/加密字符串/复杂原生签名算法或需要动态验证函数输入输出时调用，"
                "亦可在 ghidra_exec 中直接调用 emu.* 沙箱接口。"
            ),
            handler=unidbg_emulate,
            annotations=_EMULATE_ANNOTATIONS,
        )
    )
