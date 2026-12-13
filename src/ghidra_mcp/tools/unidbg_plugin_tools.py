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
import base64
import binascii
import copy
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import inspect
from pathlib import Path, PurePosixPath
import re
import struct
from typing import Any

from mcp.types import ToolAnnotations

from .. import apk, archives
from ..archives import ArchiveError
from ..evidence_store import record_evidence_run
from ..files import FileStoreError
from .navigation import ToolInputError
from ..registry import ToolDefinition, ToolRegistry
from ..trace_folder import fold_trace_to_pseudocode
from ..unidbg_plugin import UnidbgPlugin, annotate_backend_fallback_degraded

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
        "snippet",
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
_SUPPORTED_ADDRESS_SPACES = frozenset({"auto", "ghidra_va", "runtime_va", "offset"})
_RULES_OPS = frozenset({"get", "load", "save", "set", "delete", "list", "help"})
_MAX_ARCHIVE_MEMBER_EXTRACT_BYTES = 512 * 1024 * 1024
_FAILED_JOB_STATUSES = frozenset(
    {"timeout", "quarantined", "crash", "segfault", "sigsegv", "worker_crash", "oom", "client_error"}
)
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


def _build_rules_schema_doc() -> dict[str, Any]:
    """返回声明式 JNI stub 规则库的完整自描述 schema 与可复制示例（对齐 RuleJni.java）。"""

    return {
        "ops": {
            "list": "列出规则库中已保存的全部 key（sha256 / package_name）；空库时自动附带本 schema_hint。",
            "get": "读取指定 key 的规则 JSON（别名 load）。",
            "save": "保存/更新指定 key 的规则 JSON（别名 set）；默认 merge=True 深度合并，merge=False 全量覆盖。",
            "delete": "删除指定 key 的持久化规则文件。",
            "help": "返回本声明式规则 schema 与调用示例。",
        },
        "storage_and_precedence": (
            "规则按 key（target 二进制 sha256 或 Android package_name）持久化为 JSON；"
            "执行仿真时按 package_name -> sha256 -> 本次请求内联 rules 顺序深度合并（后者覆盖前者）。"
        ),
        "match_keys": {
            "format": "规则 JSON 顶层键为精确 JNI 回调 signature 字符串（与 missing_jni / auto_stubbed_calls 输出一致）。",
            "method_signature": "<class/Path>-><methodName>(<paramDescriptors>)<returnDescriptor>，例如 't/b->a(I[B)[B' 或 'com/example/App->getToken(I)Ljava/lang/String;'",
            "field_signature": "<class/Path>-><fieldName>:<fieldDescriptor>，例如 'android/os/Build->MODEL:Ljava/lang/String;'",
            "constructor_signature": "<class/Path>-><init>(<paramDescriptors>)V",
        },
        "return_types_and_value_formats": {
            "string": "直接传字符串 'Pixel 7' 或 {'kind': 'const', 'value': 'Pixel 7'}（对齐 Ljava/lang/String; 返回描述符）。",
            "int": "直接传整数 42 或 {'kind': 'const', 'value': 42}（对齐 I 返回描述符；也支持十六进制字符串 '0x2a'）。",
            "long": "直接传整数 123456789 或 {'kind': 'const', 'value': 123456789}（对齐 J 返回描述符）。",
            "bool": "直接传布尔值 true/false 或 {'kind': 'const', 'value': true}（对齐 Z 返回描述符）。",
            "bytes_hex": "传 {'kind': 'byte_array', 'hex': 'deadbeef'}（或简写 {'hex': 'deadbeef'} / {'base64': '3q2+7w=='} / {'kind': 'byte_array', 'value': 'utf8'}，对齐 [B 返回描述符）。",
            "int_array": "传整数列表或逗号分隔字符串（对齐 [I 返回描述符）。",
            "null": "直接传 null 或 {'kind': 'null'}（返回 Java null）。",
            "profile_var": "传 {'kind': 'profile_var', 'key': 'android_id'} 读取仿真器设备画像变量。",
            "apk_field": "传 {'kind': 'apk_field', 'field': 'package_name'} 读取 APK 元数据（package_name / apk_path / apk_name）。",
        },
        "example_save_call": {
            "action": "rules",
            "package_name": "com.example.app",
            "args": {"op": "save", "merge": True},
            "rules": {
                "android/os/Build->MODEL:Ljava/lang/String;": "Pixel 7",
                "com/example/App->getBuildVersion()I": {"kind": "const", "value": 34},
                "com/example/App->getTimestamp()J": 1700000000000,
                "com/example/App->isDebug()Z": False,
                "t/b->a(I[B)[B": {"kind": "byte_array", "hex": "deadbeef01020304"},
                "com/example/App->getOptionalTag()Ljava/lang/String;": {"kind": "null"},
            },
        },
    }


def _build_batch_oracle_schema_doc() -> dict[str, Any]:
    """返回 batch_oracle 归一化输出结构说明。"""

    return {
        "top_level_field": "results",
        "description": (
            "每次 batch_oracle 调用都会将 sidecar 返回的 batch_results / results / outputs "
            "确定性归一化到顶层 results 列表（同时保留原始字段以向后兼容）。"
        ),
        "item_schema": {
            "ok": "bool — 该组输入调用是否成功。",
            "index": "int — 对应 batch_args 的 0-based 下标。",
            "return_type": "str | None — 归一化返回类型（bytes / int / long / string / bool / float / double / void / object 等，失败时为 None）。",
            "result": "Any — 主解码值（bytes 返回小写 hex 字符串；int/long 返回整数；string 返回字符串；bool 返回布尔；失败或 null 为 None）。",
            "value_hex": "str | None — 当返回值为 bytes / int / long 时保证为十六进制字符串（统一归并 bytes_hex / data_hex / result_hex / hex / hex_value / base64 / int_value），其他类型或失败时为 None。",
            "error": "str | None — 失败时的错误信息，成功时为 None。",
        },
        "example_results": [
            {
                "ok": True,
                "index": 0,
                "return_type": "bytes",
                "result": "deadbeef",
                "value_hex": "deadbeef",
                "error": None,
            },
            {
                "ok": True,
                "index": 1,
                "return_type": "int",
                "result": 42,
                "value_hex": "0x2a",
                "error": None,
            },
            {
                "ok": False,
                "index": 2,
                "return_type": None,
                "result": None,
                "value_hex": None,
                "error": "NullPointerException",
            },
        ],
    }


def _build_help_payload(plugin: UnidbgPlugin, *, topic: str | None = None) -> dict[str, Any]:
    rules_schema = _build_rules_schema_doc()
    batch_oracle_schema = _build_batch_oracle_schema_doc()
    payload: dict[str, Any] = {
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
                    "dump_address",
                    "dump_size",
                    "read_memory",
                    "arch",
                    "platform",
                    "profile",
                    "apk_path",
                    "rules",
                    "auto_stub",
                    "limits",
                ],
                "summary": "调用指定 native 导出函数、JNI 方法或偏移地址并返回返回值与缺失 JNI 列表；支持 args.setup_calls 前置初始化链、capture_dirty 脏内存捕获、dump_address/dump_size 调用后转储与嵌套 JSON 数组自动装箱为 jobjectArray。",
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
                "summary": (
                    "批量输入多组参数调用同一目标函数（适用于签名/加密预言机差分测试）；"
                    "支持 args.setup_calls 前置初始化链；返回确定性归一化的 results 列表"
                    "（每项固定含 ok, index, return_type, result, value_hex, error，详见 batch_oracle_output_schema）。"
                ),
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
            "snippet": {
                "required": ["args.code_hex(2..16384 bytes)"],
                "optional": [
                    "arch(arm64|arm32|thumb)",
                    "args.base_address",
                    "args.pre_state",
                    "call_args",
                    "read_memory",
                    "limits(max_instructions)",
                ],
                "summary": "零镜像加载微执行：直接启动轻量 Unicorn2 引擎执行原始 ARM64/ARM32/Thumb 机器码片段（无需 target/file_id/program_id），返回 instructions_executed、ret_hex、registers_out、out_buffers 与 read_memory。",
            },
            "rules": {
                "required": [],
                "optional": ["op(list|get|save|delete|help)", "key(sha256|package_name)", "rules", "merge"],
                "summary": "读写声明式 JSON JNI/syscall stub 规则库（零 Java 代码生成；详见 rules_schema 或调用 op='help'）。",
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
                "optional": ["args.topic(rules|batch_oracle|<action>)"],
                "summary": (
                    "返回 unidbg_emulate 参数说明、规则/输出 schema 与插件统计；可传 args={'topic': 'rules'} 查看专项说明。"
                    "iOS Mach-O 示例：emulate(action='call', program_id='<pid>', platform='ios', entry='0x10362c848', call_args=[...]) "
                    "（或传已提取 Mach-O 的 file_id / sha256）。"
                ),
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
            "schema": {
                "call_args_types": sorted(_ALLOWED_ARG_TYPES),
                "args_keys": sorted(_ALLOWED_EXTRA_KEYS),
                "pre_state_keys": sorted(_PRE_STATE_KEYS),
                "native_hooks_kinds": list(_NATIVE_HOOK_KINDS),
                "bytes_prefill_keys": list(_BYTES_VALUE_KEYS),
                "note": (
                    "未知 args 键 / call_args type 会被显式拒绝；memory_writes=[{address, value_hex|value_b64}]，"
                    "pre_state={memory_writes, registers}，native_hooks={replace|tap|set|skip:[{address,...}]}，"
                    "thumb/deterministic_env/dump_relocated_data 透传；trace 加 fold_trace=true(可选 fold_max_lines) 返回折叠伪代码 folded_trace；dump 支持 address/size 或 dump_address/dump_size；"
                    "响应含 materialized_args / hook_events。"
                ),
            },
            "top_level_secondary_args": (
                "br_offsets / br_regs / max_hits_per_site / setup_calls / stop_on_setup_error / "
                "dump_address / dump_size / read_memory / capture_dirty 均支持直接置顶层或置于 args 字典内；"
                "br_offsets 支持整数、十六进制字符串（'0x1234'）或对象（{'offset': '0x1234', 'reg'?: 'x8'}）。"
            ),
            "setup_calls": (
                "可选 setup_calls / args.setup_calls（列表，最多 64 项，每项为 {entry, call_args?, is_static?}）与 "
                "stop_on_setup_error / args.stop_on_setup_error（bool，默认 True）；在 call/batch_oracle/trace/resolve_indirect "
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
        "rules_schema": rules_schema,
        "batch_oracle_output_schema": batch_oracle_schema,
    }

    if isinstance(topic, str) and topic.strip():
        norm_topic = topic.strip().lower()
        if norm_topic == "rules":
            return {
                "tool": "unidbg_emulate",
                "topic": "rules",
                "status": payload["status"],
                "action_spec": payload["actions"]["rules"],
                "rules_schema": rules_schema,
            }
        if norm_topic == "batch_oracle":
            return {
                "tool": "unidbg_emulate",
                "topic": "batch_oracle",
                "status": payload["status"],
                "action_spec": payload["actions"]["batch_oracle"],
                "batch_oracle_output_schema": batch_oracle_schema,
            }
        if norm_topic in payload["actions"]:
            return {
                "tool": "unidbg_emulate",
                "topic": norm_topic,
                "status": payload["status"],
                "action_spec": payload["actions"][norm_topic],
            }
        payload["topic"] = norm_topic
        payload["available_topics"] = sorted(payload["actions"].keys())
    return payload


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

    if not resolved_target and resolved_sha and file_store is not None:
        list_fn = getattr(file_store, "list", None)
        if callable(list_fn):
            try:
                candidates = [
                    item
                    for item in list_fn()
                    if isinstance(getattr(item, "sha256", None), str)
                    and item.sha256.lower() == resolved_sha
                ]
            except Exception:
                candidates = []
            if len(candidates) == 1:
                fid_target, fid_sha, fid_local, fid_apk, fid_apk_local, fid_siblings = _resolve_from_file_id(
                    candidates[0].file_id, norm_member
                )
                resolved_target = fid_target
                if fid_sha:
                    resolved_sha = fid_sha
                if local_path is None and fid_local is not None:
                    local_path = fid_local
                if not resolved_apk_path and fid_apk:
                    resolved_apk_path = fid_apk
                    if apk_local_path is None and fid_apk_local is not None:
                        apk_local_path = fid_apk_local
                if not resolved_siblings and fid_siblings:
                    resolved_siblings = fid_siblings

    if not resolved_target:
        raise ToolInputError("必须提供 target、file_id、sha256 或有效的 program_id")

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
        raise ToolInputError(
            "br_offsets 元素必须为非负整数、十六进制偏移字符串（如 '0x1234'）或包含 offset 字段的对象（如 {'offset': '0x1234'}）"
        )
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
            raise ToolInputError(
                "br_offsets 元素必须为非负整数、十六进制偏移字符串（如 '0x1234'）或包含 offset 字段的对象（如 {'offset': '0x1234'}）"
            ) from None
        if val < 0:
            raise ToolInputError("br_offsets 元素不得为负数")
        return val
    raise ToolInputError(
        "br_offsets 元素必须为非负整数、十六进制偏移字符串（如 '0x1234'）或包含 offset 字段的对象（如 {'offset': '0x1234'}）"
    )


def _extract_offset_from_item(item: Any) -> int:
    """从单个 br_offsets 元素（int / hex 字符串 / {'offset'|'br_offset'|'address'|'addr': ...}）提取偏移量。"""

    if isinstance(item, Mapping):
        for field in ("offset", "br_offset", "address", "addr"):
            if field in item and item[field] is not None:
                return _parse_offset_value(item[field])
        raise ToolInputError(
            "br_offsets 对象元素必须包含 offset / br_offset / address / addr 字段（例如 {'offset': '0x1234'}）"
        )
    return _parse_offset_value(item)


def _extract_br_regs_from_offsets(raw: Any) -> dict[str, str]:
    """从 br_offsets 中的对象元素（如 {'offset': '0x1234', 'reg': 'x8'}）提取寄存器映射。"""

    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        return {}
    out: dict[str, str] = {}
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        raw_reg = item.get("reg") if "reg" in item else item.get("register")
        if raw_reg is None:
            continue
        if not isinstance(raw_reg, str) or not raw_reg.strip():
            raise ToolInputError("br_offsets 对象元素的 reg 寄存器名必须为非空字符串")
        off = _extract_offset_from_item(item)
        out[f"0x{off:x}"] = raw_reg.strip().lower()
    return out


def _normalize_br_offsets(raw: Any, *, required: bool) -> list[str] | None:
    """校验并规范化间接跳转偏移列表为去重后的 0x 小写十六进制字符串（最多 256 项）。"""

    if raw is None:
        if required:
            raise ToolInputError("resolve_indirect 操作必须提供非空 br_offsets 偏移列表（最多 256 项）")
        return None
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        raise ToolInputError(
            "br_offsets 必须为偏移量列表（例如 ['0x1234', 0x5678] 或 [{'offset': '0x1234'}]）"
        )
    if not raw:
        if required:
            raise ToolInputError("resolve_indirect 操作必须提供非空 br_offsets 偏移列表（最多 256 项）")
        return []
    if len(raw) > _MAX_BR_OFFSETS:
        raise ToolInputError("br_offsets 最多支持 256 个间接跳转站点")

    normalized: list[str] = []
    seen: set[str] = set()
    for item in raw:
        off = _extract_offset_from_item(item)
        key = f"0x{off:x}"
        if key not in seen:
            seen.add(key)
            normalized.append(key)
    return normalized


def _normalize_address_space(raw: Any) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.strip():
        raise ToolInputError("address_space 必须为非空字符串，可选：auto, ghidra_va, runtime_va, offset")
    val = raw.strip().lower()
    if val not in _SUPPORTED_ADDRESS_SPACES:
        raise ToolInputError("不支持的 address_space，可选：auto, ghidra_va, runtime_va, offset")
    return val


def _normalize_br_regs(
    raw: Any,
    br_offsets: Sequence[str] | None = None,
) -> dict[str, str] | None:
    if raw is None:
        return None
    if isinstance(raw, Mapping):
        out: dict[str, str] = {}
        for k, v in raw.items():
            off = _parse_offset_value(k)
            if not isinstance(v, str) or not v.strip():
                raise ToolInputError("br_regs 的寄存器名必须为非空字符串")
            out[f"0x{off:x}"] = v.strip().lower()
        return out
    if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        if not raw:
            return {}
        regs: list[str] = []
        for item in raw:
            if not isinstance(item, str) or not item.strip():
                raise ToolInputError("br_regs 列表元素必须为非空寄存器名字符串")
            regs.append(item.strip().lower())
        if not br_offsets:
            raise ToolInputError("使用列表形式 br_regs 时必须提供非空 br_offsets")
        if len(regs) == 1:
            return {off: regs[0] for off in br_offsets}
        if len(regs) != len(br_offsets):
            raise ToolInputError("br_regs 列表长度必须为 1 或与 br_offsets 长度一致")
        return {off: reg for off, reg in zip(br_offsets, regs)}
    raise ToolInputError("br_regs 必须为偏移到寄存器名的字典映射或寄存器名列表")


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

def _normalize_setup_calls(
    raw: Any,
    *,
    warnings: list[str] | None = None,
) -> list[dict[str, Any]] | None:
    """校验并规范化 setup_calls 列表（最多 64 项，每项必含非空 entry）。"""

    if raw is None:
        return None
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        raise ToolInputError("setup_calls 必须为调用项列表（最多 64 项）")
    if len(raw) > _MAX_SETUP_CALLS:
        raise ToolInputError("setup_calls 最多支持 64 个前置初始化调用")
    if not raw:
        return []

    normalized: list[dict[str, Any]] = []
    for idx, item in enumerate(raw):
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
            entry_spec["call_args"] = [
                _validate_call_arg(a, f"setup_calls[{idx}].call_args[{j}]", warnings=warnings)
                for j, a in enumerate(raw_call_args)
            ]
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
        raw_size = item.get("size") if item.get("size") is not None else item.get("length")
        if (
            isinstance(raw_size, bool)
            or not isinstance(raw_size, int)
            or not (1 <= raw_size <= _MAX_READ_MEMORY_SIZE)
        ):
            raise ToolInputError("read_memory 元素的 size（或 length）必须为 1 到 65536 之间的整数")
        entry_obj: dict[str, Any] = {"address": f"0x{addr_val:x}", "size": raw_size}
        if item.get("address_space") is not None:
            entry_obj["address_space"] = _normalize_address_space(item.get("address_space"))
        normalized.append(entry_obj)
    return normalized


def _normalize_max_trace_entries(raw: Any) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int) or not (1 <= raw <= _MAX_TRACE_ENTRIES):
        raise ToolInputError("max_trace_entries 必须为 1 到 16384 之间的整数")
    return raw


_ALLOWED_ARG_TYPES = frozenset(
    {
        "int", "int32", "int64", "long", "ptr", "str", "cstr", "cstring",
        "buffer", "bytes", "hex", "base64", "out_buf", "null",
        "jni_env", "jstring", "jbytearray", "jintarray", "jobjectarray", "jstringarray",
    }
)
_BYTES_ARG_TYPES = frozenset({"buffer", "bytes", "hex", "base64", "out_buf", "jbytearray"})
_BYTES_VALUE_KEYS = ("value_hex", "hex", "value_b64", "base64", "value")
_ALLOWED_EXTRA_KEYS = frozenset(
    {
        "topic", "all", "sha256", "key", "op", "rules", "rule", "merge", "entry", "call_args", "batch_args",
        "open", "br_offsets", "br_regs", "max_hits_per_site", "setup_calls", "stop_on_setup_error",
        "dump_address", "dump_size", "read_memory", "capture_dirty", "trace_mode", "trace_include_init",
        "max_trace_entries", "address_space", "ghidra_image_base", "arch", "platform", "target", "file_id",
        "apk_path", "member", "package_name", "profile", "limits", "backend", "ingest_on_error",
        "address", "size", "module", "jni_class", "jni_method",
        "memory_writes", "pre_state", "native_hooks", "thumb", "deterministic_env", "batch_isolation",
        "fold_trace", "fold_max_lines", "dump_relocated_data",
        "inline_overlay", "code_hex", "base_address",
    }
)
_INT32_ARG_TYPES = frozenset({"int", "int32"})
_INT64_ARG_TYPES = frozenset({"long", "int64", "ptr"})
_SNIPPET_ARCHES = frozenset({"arm64", "arm32", "thumb"})
_MIN_SNIPPET_BYTES = 2
_MAX_SNIPPET_BYTES = 16384
_PRE_STATE_KEYS = frozenset({"memory_writes", "registers"})
_NATIVE_HOOK_KINDS = ("replace", "tap", "set", "skip")
_MAX_MEMORY_WRITES = 256
_MAX_NATIVE_HOOKS = 64


_BARE_EVEN_HEX_MIN8_RE = re.compile(r"^[0-9a-fA-F]{8,}$")
_FOLD_TRACE_NON_TRACE_WARNING = "fold_trace is only active when action='trace'"


def _append_warnings(result: dict[str, Any], warnings: Sequence[str]) -> dict[str, Any]:
    if not warnings:
        return result
    existing = result.get("warnings")
    merged: list[str] = [str(w) for w in existing] if isinstance(existing, list) else []
    for w in warnings:
        if w not in merged:
            merged.append(w)
    if merged:
        result["warnings"] = merged
    return result


def _normalize_bytes_encoding(raw_encoding: Any) -> str | None:
    if raw_encoding is None:
        return None
    if not isinstance(raw_encoding, str) or not raw_encoding.strip():
        raise ToolInputError("call_args 字节描述符的 encoding 仅支持 utf-8、ascii、hex 或 base64")
    norm = raw_encoding.strip().lower()
    if norm in {"utf-8", "utf8", "ascii"}:
        return "utf-8"
    if norm == "hex":
        return "hex"
    if norm in {"base64", "b64"}:
        return "base64"
    raise ToolInputError("call_args 字节描述符的 encoding 仅支持 utf-8、ascii、hex 或 base64")


def _decode_bytes_field(item: Mapping[str, Any], where: str) -> bytes | None:
    """从 value_hex/hex/value_b64/base64/value 中解出字节；均缺省返回 None。"""

    explicit_enc = _normalize_bytes_encoding(item.get("encoding"))
    for key in _BYTES_VALUE_KEYS:
        raw = item.get(key)
        if raw is None:
            continue
        if isinstance(raw, (bytes, bytearray)):
            return bytes(raw)
        if not isinstance(raw, str):
            raise ToolInputError("字节预填字段必须为字符串")
        text = raw.strip()
        if key in {"value_hex", "hex"} or (
            key == "value"
            and (explicit_enc == "hex" or (explicit_enc is None and _looks_hex(text)))
        ):
            body = text[2:] if text.lower().startswith("0x") else text
            try:
                return bytes.fromhex(body)
            except ValueError:
                raise ToolInputError("字节预填字段不是合法十六进制（hex/value_hex）") from None
        if key in {"value_b64", "base64"} or (key == "value" and explicit_enc == "base64"):
            try:
                return base64.b64decode(text, validate=True)
            except (ValueError, binascii.Error):
                raise ToolInputError("字节预填字段不是合法 base64（base64/value_b64）") from None
        return raw.encode("utf-8")
    return None


def _looks_hex(text: str) -> bool:
    return text.lower().startswith("0x") and len(text) > 2 and len(text) % 2 == 0


def _is_bare_even_hex_min8(raw_val: Any) -> bool:
    if not isinstance(raw_val, str):
        return False
    if raw_val.lower().startswith("0x"):
        return False
    return len(raw_val) >= 8 and len(raw_val) % 2 == 0 and _BARE_EVEN_HEX_MIN8_RE.fullmatch(raw_val) is not None


def _validate_call_arg(
    arg: Any,
    path: str,
    *,
    warnings: list[str] | None = None,
) -> Any:
    """递归校验 call_args 描述符：未知 type / 非法预填一律显式拒绝，不静默丢弃。"""

    if isinstance(arg, Mapping):
        if "type" in arg:
            raw_type = arg.get("type")
            norm = str(raw_type).strip().lower() if isinstance(raw_type, str) else ""
            if norm not in _ALLOWED_ARG_TYPES:
                available = ", ".join(sorted(_ALLOWED_ARG_TYPES))
                raise ToolInputError(f"call_args 描述符 type 不受支持，可选：{available}")
            out = dict(arg)
            out["type"] = norm
            if norm in _INT32_ARG_TYPES or norm in _INT64_ARG_TYPES:
                raw_val = out.get("value")
                if raw_val is not None:
                    if isinstance(raw_val, bool):
                        raise ToolInputError("数值型 call_args 描述符的 value 必须为整数或整数字符串")
                    if isinstance(raw_val, int):
                        num_val = raw_val
                    elif isinstance(raw_val, str) and raw_val.strip():
                        try:
                            num_val = int(raw_val.strip(), 0)
                        except ValueError:
                            raise ToolInputError("数值型 call_args 描述符的 value 不是合法整数") from None
                    else:
                        raise ToolInputError("数值型 call_args 描述符的 value 必须为整数或整数字符串")
                    if norm in _INT32_ARG_TYPES and not (-0x80000000 <= num_val <= 0xFFFFFFFF):
                        raise ToolInputError(
                            "int/int32 参数值超出 32 位范围（-0x80000000..0xFFFFFFFF）；64 位数值请改用 type='long'/'int64' 或 'ptr'"
                        )
                    if norm in _INT64_ARG_TYPES and not (-0x8000000000000000 <= num_val <= 0xFFFFFFFFFFFFFFFF):
                        raise ToolInputError(
                            "long/int64/ptr 参数值超出 64 位范围（-0x8000000000000000..0xFFFFFFFFFFFFFFFF）"
                        )
            if norm in _BYTES_ARG_TYPES:
                explicit_enc = _normalize_bytes_encoding(out.get("encoding"))
                has_explicit_byte_key = any(
                    out.get(k) is not None for k in ("value_hex", "hex", "value_b64", "base64")
                )
                if (
                    norm in {"buffer", "bytes"}
                    and explicit_enc is None
                    and not has_explicit_byte_key
                    and _is_bare_even_hex_min8(out.get("value"))
                    and warnings is not None
                ):
                    raw_v = str(out["value"])
                    warnings.append(
                        f"{path}: bare hex-looking value on type='{norm}' is encoded as UTF-8 bytes "
                        f"({len(raw_v)} bytes); use value_hex / type='hex' (or encoding='hex') for raw hex bytes, "
                        f"or encoding='utf-8' to silence this warning."
                    )
                data = _decode_bytes_field(out, path)
                if norm == "out_buf":
                    size = out.get("size")
                    if size is not None and (isinstance(size, bool) or not isinstance(size, int) or size <= 0):
                        raise ToolInputError("out_buf.size 必须为正整数")
                    if data is not None:
                        for k in _BYTES_VALUE_KEYS:
                            out.pop(k, None)
                        out.pop("encoding", None)
                        out["value_hex"] = data.hex()
                        if size is None or size < len(data):
                            out["size"] = len(data)
                    elif size is None:
                        raise ToolInputError("out_buf 必须提供 size 或预填值（value_hex/hex/value_b64/base64/value）")
                elif norm in {"buffer", "bytes", "hex", "base64"}:
                    if data is None:
                        raise ToolInputError("buffer/bytes/hex/base64 描述符必须提供 value_hex/hex/value_b64/base64/value 之一")
                    if norm in {"buffer", "bytes"} and not has_explicit_byte_key and explicit_enc in {"hex", "base64"}:
                        out.pop("value", None)
                        out.pop("encoding", None)
                        out["value_hex"] = data.hex()
            for ek in ("elements", "values"):
                if isinstance(out.get(ek), list) and ek == "elements":
                    out[ek] = [
                        _validate_call_arg(e, f"{path}.elements[{i}]", warnings=warnings)
                        for i, e in enumerate(out[ek])
                    ]
            return out
        return dict(arg)
    if isinstance(arg, list):
        return [_validate_call_arg(e, f"{path}[{i}]", warnings=warnings) for i, e in enumerate(arg)]
    return arg


def _normalize_call_args(
    raw: Any,
    *,
    warnings: list[str] | None = None,
) -> list[Any] | None:
    if raw is None:
        return None
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        return None
    return [_validate_call_arg(a, f"call_args[{i}]", warnings=warnings) for i, a in enumerate(raw)]


def _normalize_batch_args(
    raw: Any,
    *,
    warnings: list[str] | None = None,
) -> tuple[list[Any] | None, list[str | None]]:
    """统一校验顶层或 args.batch_args，支持普通参数列表行与带 tag 的命名对象行。"""

    if raw is None:
        return None, []
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        return None, []
    plain_rows: list[Any] = []
    row_tags: list[str | None] = []
    for i, row in enumerate(raw):
        if isinstance(row, Mapping):
            raw_row_args = row.get("call_args") if "call_args" in row else row.get("args")
            if raw_row_args is None:
                raise ToolInputError("batch_args 对象行必须提供 call_args 参数列表")
            if not isinstance(raw_row_args, Sequence) or isinstance(raw_row_args, (str, bytes)):
                raise ToolInputError("batch_args 对象行的 call_args 必须为参数列表")
            raw_tag = row.get("tag")
            tag_val: str | None = None
            if raw_tag is not None:
                if not isinstance(raw_tag, str) or not raw_tag.strip():
                    raise ToolInputError("batch_args 对象行的 tag 必须为非空字符串")
                tag_val = raw_tag.strip()
            plain_rows.append(
                [
                    _validate_call_arg(a, f"batch_args[{i}][{j}]", warnings=warnings)
                    for j, a in enumerate(raw_row_args)
                ]
            )
            row_tags.append(tag_val)
        elif isinstance(row, Sequence) and not isinstance(row, (str, bytes)):
            plain_rows.append(
                [_validate_call_arg(a, f"batch_args[{i}][{j}]", warnings=warnings) for j, a in enumerate(row)]
            )
            row_tags.append(None)
        else:
            plain_rows.append(_validate_call_arg(row, f"batch_args[{i}]", warnings=warnings))
            row_tags.append(None)
    return plain_rows, row_tags


def _normalize_snippet_code_hex(raw: Any) -> str:
    """校验 snippet 机器码十六进制字符串（2..16384 字节）。"""

    if not isinstance(raw, str) or not raw.strip():
        raise ToolInputError("snippet 操作必须提供非空十六进制字符串 code_hex（2..16384 字节）")
    cleaned = "".join(raw.split())
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned or len(cleaned) % 2 != 0:
        raise ToolInputError("code_hex 必须为偶数长度的合法十六进制字符串")
    try:
        decoded = bytes.fromhex(cleaned)
    except ValueError:
        raise ToolInputError("code_hex 不是合法十六进制字符串") from None
    if not (_MIN_SNIPPET_BYTES <= len(decoded) <= _MAX_SNIPPET_BYTES):
        raise ToolInputError("code_hex 长度必须在 2 到 16384 字节之间")
    return decoded.hex()


def _normalize_snippet_arch(raw_arch: Any, extra: Mapping[str, Any]) -> str:
    """规范化 snippet 架构（arm64 | arm32 | thumb，默认 arm64）。"""

    candidate = raw_arch
    if (not candidate or str(candidate).strip().lower() == "auto") and extra.get("arch"):
        candidate = extra.get("arch")
    norm = str(candidate or "").strip().lower()
    if not norm or norm == "auto":
        return "thumb" if extra.get("thumb") is True else "arm64"
    if norm in {"thumb", "thumb2"}:
        return "thumb"
    if norm in _ARCH_ALIASES:
        norm = _ARCH_ALIASES[norm]
    if norm == "arm32" and extra.get("thumb") is True:
        return "thumb"
    if norm not in _SNIPPET_ARCHES:
        raise ToolInputError("snippet 不支持的 arch，可选：arm64, arm32, thumb")
    return norm


def _normalize_snippet_base_address(raw: Any) -> str | None:
    if raw is None:
        return None
    addr = _parse_memory_address(raw)
    if addr == 0 or (addr & 0xFFF) != 0:
        raise ToolInputError("snippet base_address 必须为非零且 4KB 页对齐的地址")
    return f"0x{addr:x}"


def _validate_extra_keys(extra: Mapping[str, Any]) -> None:
    unknown = sorted(str(k) for k in extra if k not in _ALLOWED_EXTRA_KEYS)
    if unknown:
        allowed = ", ".join(sorted(_ALLOWED_EXTRA_KEYS))
        available = allowed
        value = ", ".join(unknown)
        raise ToolInputError(f"args 含未知键 {value}，可选：{available}")


def _normalize_memory_writes(raw: Any, where: str = "memory_writes") -> list[dict[str, Any]] | None:
    if raw is None:
        return None
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        raise ToolInputError("memory_writes 必须为列表，元素形如 {address, value_hex|value_b64|value}")
    if len(raw) > _MAX_MEMORY_WRITES:
        raise ToolInputError("memory_writes 条目数超过上限（256）")
    out: list[dict[str, Any]] = []
    for i, item in enumerate(raw):
        label = f"{where}[{i}]"
        if not isinstance(item, Mapping):
            raise ToolInputError("memory_writes / native_hooks 元素必须为 JSON 对象")
        unknown = sorted(str(k) for k in item if k not in {"address", "auto_map", *_BYTES_VALUE_KEYS})
        if unknown:
            value = ", ".join(unknown)
            raise ToolInputError(f"memory_writes 元素含未知键 {value}（仅允许 address、auto_map 与字节预填键）")
        if item.get("address") is None:
            raise ToolInputError("memory_writes / native_hooks 元素必须提供 address")
        addr = _parse_memory_address(item["address"])
        data = _decode_bytes_field(item, label)
        if data is None or not data:
            raise ToolInputError("memory_writes 元素必须提供非空 value_hex/hex/value_b64/base64/value")
        entry_mw: dict[str, Any] = {"address": f"0x{addr:x}", "value_hex": data.hex()}
        if item.get("auto_map") is not None:
            if not isinstance(item["auto_map"], bool):
                raise ToolInputError("memory_writes.auto_map 必须为布尔值")
            entry_mw["auto_map"] = item["auto_map"]
        out.append(entry_mw)
    return out


def _normalize_registers(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ToolInputError("pre_state.registers 必须为 {寄存器名: 整数/十六进制字符串} 对象")
    out: dict[str, Any] = {}
    for name, value in raw.items():
        if not isinstance(name, str) or not name.strip():
            raise ToolInputError("pre_state.registers 的寄存器名必须为非空字符串")
        out[name.strip().lower()] = f"0x{_parse_memory_address(value):x}"
    return out


def _normalize_pre_state(raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise ToolInputError("pre_state 必须为 JSON 对象（memory_writes / registers）")
    unknown = sorted(str(k) for k in raw if k not in _PRE_STATE_KEYS)
    if unknown:
        value = ", ".join(unknown)
        raise ToolInputError(f"pre_state 含未知键 {value}，可选：memory_writes, registers")
    out: dict[str, Any] = {}
    if raw.get("memory_writes") is not None:
        out["memory_writes"] = _normalize_memory_writes(raw["memory_writes"], "pre_state.memory_writes")
    if raw.get("registers") is not None:
        out["registers"] = _normalize_registers(raw["registers"])
    return out


def _normalize_native_hooks(raw: Any) -> list[dict[str, Any]] | None:
    if raw is None:
        return None
    flat: list[dict[str, Any]] = []
    if isinstance(raw, Mapping):
        unknown = sorted(str(k) for k in raw if k not in _NATIVE_HOOK_KINDS)
        if unknown:
            value = ", ".join(unknown)
            raise ToolInputError(f"native_hooks 含未知类别 {value}，可选：replace, tap, set, skip")
        for kind in _NATIVE_HOOK_KINDS:
            items = raw.get(kind)
            if items is None:
                continue
            if not isinstance(items, Sequence) or isinstance(items, (str, bytes)):
                raise ToolInputError("native_hooks 各类别（replace/tap/set/skip）必须为列表")
            for item in items:
                if not isinstance(item, Mapping):
                    if kind == "skip":
                        item = {"address": item}
                    else:
                        raise ToolInputError("native_hooks 元素必须为包含 address 的 JSON 对象")
                entry = dict(item)
                entry["action"] = kind
                flat.append(entry)
    elif isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        for item in raw:
            if not isinstance(item, Mapping):
                raise ToolInputError("native_hooks 列表元素必须为包含 address 与 action 的 JSON 对象")
            entry = dict(item)
            act = str(entry.get("action") or entry.get("kind") or "").strip().lower()
            if act not in _NATIVE_HOOK_KINDS:
                raise ToolInputError("native_hooks 元素 action 必须为 replace/tap/set/skip 之一")
            entry["action"] = act
            entry.pop("kind", None)
            flat.append(entry)
    else:
        raise ToolInputError("native_hooks 必须为列表或 {replace|tap|set|skip: [...]} 对象")

    if len(flat) > _MAX_NATIVE_HOOKS:
        raise ToolInputError("native_hooks 总数超过上限（64）")

    norm_out: list[dict[str, Any]] = []
    for entry in flat:
        if entry.get("address") is None:
            raise ToolInputError("memory_writes / native_hooks 元素必须提供 address")
        entry["address"] = f"0x{_parse_memory_address(entry['address']):x}"
        if "return_value" in entry and "ret_value" not in entry:
            entry["ret_value"] = entry.pop("return_value")
        if isinstance(entry.get("registers"), Mapping):
            entry["registers"] = _normalize_registers(entry["registers"])
        norm_out.append(entry)
    return norm_out


def _normalize_emulation_options(extra: Mapping[str, Any]) -> dict[str, Any]:
    """memory_writes / pre_state / native_hooks / thumb / deterministic_env / batch_isolation 单点校验。"""

    opts: dict[str, Any] = {}
    mw = _normalize_memory_writes(extra.get("memory_writes"))
    if mw is not None:
        opts["memory_writes"] = mw
    ps = _normalize_pre_state(extra.get("pre_state"))
    if ps is not None:
        opts["pre_state"] = ps
    nh = _normalize_native_hooks(extra.get("native_hooks"))
    if nh is not None:
        opts["native_hooks"] = nh
    if extra.get("thumb") is not None:
        if not isinstance(extra["thumb"], bool):
            raise ToolInputError("thumb 必须为布尔值")
        opts["thumb"] = extra["thumb"]
    env = extra.get("deterministic_env")
    if env is not None:
        if not isinstance(env, (bool, Mapping)):
            raise ToolInputError("deterministic_env 必须为布尔值或配置对象")
        opts["deterministic_env"] = dict(env) if isinstance(env, Mapping) else env
    drd = extra.get("dump_relocated_data")
    if drd is not None:
        if not isinstance(drd, bool):
            raise ToolInputError("dump_relocated_data 必须为布尔值")
        opts["dump_relocated_data"] = drd
    ft = extra.get("fold_trace")
    if ft is not None and not isinstance(ft, bool):
        raise ToolInputError("fold_trace 必须为布尔值")
    fml = extra.get("fold_max_lines")
    if fml is not None and (isinstance(fml, bool) or not isinstance(fml, int) or not 1 <= fml <= 500):
        raise ToolInputError("fold_max_lines 必须为 1..500 的整数")
    io = extra.get("inline_overlay")
    if io is not None and not isinstance(io, bool):
        raise ToolInputError("inline_overlay 必须为布尔值")
    bi = extra.get("batch_isolation")
    if bi is not None:
        if not isinstance(bi, str) or bi.strip().lower() not in {"snapshot", "none"}:
            raise ToolInputError("batch_isolation 必须为 'snapshot' 或 'none'")
        opts["batch_isolation"] = bi.strip().lower()
    return opts


def _normalize_dump_range(extra: Mapping[str, Any]) -> tuple[Any, Any]:
    """dump 的 address/size 与 dump_address/dump_size 别名归一（address/size 优先）。"""

    addr = extra.get("address") if extra.get("address") is not None else extra.get("dump_address")
    size = extra.get("size") if extra.get("size") is not None else extra.get("dump_size")
    if addr is not None:
        addr = f"0x{_parse_memory_address(addr):x}"
    if size is not None and (isinstance(size, bool) or not isinstance(size, int) or size <= 0):
        raise ToolInputError("dump size/dump_size 必须为正整数")
    return addr, size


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
    address_space: str | None = None,
    ghidra_image_base: int | None = None,
    options: Mapping[str, Any] | None = None,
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
    if address_space is not None:
        spec["address_space"] = address_space
    if ghidra_image_base is not None and ghidra_image_base > 0:
        spec["ghidra_image_base"] = f"0x{ghidra_image_base:x}"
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
    if options:
        spec.update(copy.deepcopy(dict(options)))
    if action == "dump":
        if "address" not in spec and dump_address is not None:
            spec["address"] = dump_address
        if "size" not in spec and dump_size is not None:
            spec["size"] = dump_size
    elif action == "call":
        if dump_address is not None:
            spec["dump_address"] = dump_address
        if dump_size is not None:
            spec["dump_size"] = dump_size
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

    if eff_op == "help":
        return {
            "ok": True,
            "action": "rules",
            "op": "help",
            "schema": _build_rules_schema_doc(),
        }

    if eff_op == "list":
        keys = plugin.list_rules()
        resp: dict[str, Any] = {
            "ok": True,
            "action": "rules",
            "op": "list",
            "keys": keys,
            "count": len(keys),
        }
        if len(keys) == 0:
            resp["schema_hint"] = _build_rules_schema_doc()
        return resp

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


def _normalize_oracle_return_type(raw_type: Any) -> str | None:
    if not isinstance(raw_type, str) or not raw_type.strip():
        return None
    norm = raw_type.strip()
    lower = norm.lower()
    if norm in {"[B", "byte[]"} or lower in {"bytes", "byte_array", "jbytearray"}:
        return "bytes"
    if norm in {"java/lang/String", "java.lang.String", "Ljava/lang/String;"} or lower in {"str", "string", "jstring"}:
        return "string"
    if lower in {"boolean", "bool"}:
        return "bool"
    if lower in {"int", "integer"}:
        return "int"
    if lower == "long":
        return "long"
    if lower in {"short", "byte", "char", "float", "double", "void"}:
        return lower
    return norm


def _infer_scalar_return_type(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, bool):
        return "bool"
    if isinstance(val, int):
        return "int"
    if isinstance(val, float):
        return "float"
    if isinstance(val, (bytes, bytearray)):
        return "bytes"
    if isinstance(val, str):
        return "string"
    return type(val).__name__


def _format_int_hex(val: int) -> str:
    if val >= 0:
        return hex(val)
    if -0x80000000 <= val < 0:
        return f"0x{val & 0xFFFFFFFF:x}"
    return f"0x{val & 0xFFFFFFFFFFFFFFFF:x}"


def _first_nonempty_str(mapping: Mapping[str, Any], keys: Sequence[str]) -> str | None:
    for k in keys:
        v = mapping.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None


def _decode_base64_hex(b64_text: Any) -> str | None:
    if not isinstance(b64_text, str) or not b64_text.strip():
        return None
    try:
        return base64.b64decode(b64_text.strip(), validate=False).hex()
    except Exception:
        return None


def _normalize_batch_oracle_item(item: Any, index: int) -> dict[str, Any]:
    """将单条 batch_oracle 结果确定性归一化为 {ok, index, return_type, result, value_hex, error}。"""

    hex_keys = ("value_hex", "bytes_hex", "data_hex", "result_hex", "hex", "hex_value")

    if not isinstance(item, Mapping):
        ret_type = _infer_scalar_return_type(item)
        if isinstance(item, (bytes, bytearray)):
            vhex: str | None = item.hex()
            primary: Any = vhex
        elif isinstance(item, int) and not isinstance(item, bool):
            vhex = _format_int_hex(item)
            primary = item
        else:
            vhex = None
            primary = item
        return {
            "ok": True,
            "index": index,
            "return_type": ret_type,
            "result": primary,
            "value_hex": vhex,
            "error": None,
        }

    item_error = str(item["error"]) if item.get("error") is not None else None
    item_ok = bool(item.get("ok", item_error is None))
    raw_idx = item.get("index")
    item_index = raw_idx if isinstance(raw_idx, int) and not isinstance(raw_idx, bool) else index

    if not item_ok:
        out_err: dict[str, Any] = {
            "ok": False,
            "index": item_index,
            "return_type": None,
            "result": None,
            "value_hex": None,
            "error": item_error,
        }
        if "out_buffers" in item and item["out_buffers"] is not None:
            out_err["out_buffers"] = item["out_buffers"]
        return out_err

    raw_res = item.get("result") if "result" in item else item.get("return_value")
    item_hex = _first_nonempty_str(item, hex_keys)

    if isinstance(raw_res, Mapping):
        res_hex = _first_nonempty_str(raw_res, hex_keys) or item_hex
        if res_hex is None:
            res_hex = _decode_base64_hex(raw_res.get("base64")) or _decode_base64_hex(item.get("base64"))

        ret_type = _normalize_oracle_return_type(item.get("return_type") or raw_res.get("type"))
        if ret_type is None:
            has_bytes_hint = any(
                raw_res.get(k) is not None or item.get(k) is not None
                for k in ("bytes_hex", "data_hex", "result_hex", "value_hex", "hex", "base64")
            )
            if has_bytes_hint and "int_value" not in raw_res and "hex_value" not in raw_res:
                ret_type = "bytes"
            elif raw_res.get("int_value") is not None:
                ret_type = "int"
            elif raw_res.get("cstr_preview") is not None:
                ret_type = "string"
            elif "value" in raw_res:
                ret_type = _infer_scalar_return_type(raw_res.get("value"))

        # Determine value_hex for bytes / int / long (None for string / bool / void / etc.)
        value_hex: str | None = None
        if ret_type == "bytes":
            if res_hex is not None:
                value_hex = res_hex.lower()
            elif isinstance(raw_res.get("value"), (bytes, bytearray)):
                value_hex = raw_res["value"].hex()
        elif ret_type in {"int", "long", "short", "byte"}:
            if res_hex is not None:
                value_hex = res_hex.lower()
            else:
                num_val = raw_res.get("int_value") if "int_value" in raw_res else raw_res.get("value")
                if isinstance(num_val, int) and not isinstance(num_val, bool):
                    value_hex = _format_int_hex(num_val)
        elif res_hex is not None and ret_type not in {"string", "bool", "float", "double", "void"}:
            value_hex = res_hex.lower()

        # Determine primary decoded result
        if ret_type == "bytes":
            if isinstance(raw_res.get("value"), str) and raw_res["value"].strip():
                primary_val: Any = raw_res["value"]
            else:
                primary_val = value_hex
        elif "value" in raw_res:
            primary_val = raw_res["value"]
        elif raw_res.get("cstr_preview") is not None:
            primary_val = raw_res["cstr_preview"]
        elif "int_value" in raw_res:
            primary_val = raw_res["int_value"]
        elif value_hex is not None:
            primary_val = value_hex
        else:
            primary_val = None

        out_row: dict[str, Any] = {
            "ok": True,
            "index": item_index,
            "return_type": ret_type,
            "result": primary_val,
            "value_hex": value_hex,
            "error": item_error,
        }
        for _extra_row_key in ("out_buffers", "diff_from_row0", "materialized_args"):
            if _extra_row_key in item and item[_extra_row_key] is not None:
                out_row[_extra_row_key] = item[_extra_row_key]
        return out_row

    # Non-mapping raw_res (scalar, None, or flat dict with bytes_hex/data_hex/result_hex/value)
    if item_hex is None:
        item_hex = _decode_base64_hex(item.get("base64"))
    raw_val = (
        raw_res
        if raw_res is not None
        else (item.get("value") if item.get("value") is not None else item.get("int_value"))
    )
    ret_type = _normalize_oracle_return_type(item.get("return_type") or item.get("type"))
    if ret_type is None:
        if raw_val is not None:
            ret_type = _infer_scalar_return_type(raw_val)
        elif item_hex is not None:
            ret_type = "bytes"

    value_hex = None
    if item_hex is not None and ret_type not in {"string", "bool", "float", "double", "void"}:
        value_hex = item_hex.lower()
    elif isinstance(raw_val, (bytes, bytearray)):
        value_hex = raw_val.hex()
    elif isinstance(raw_val, int) and not isinstance(raw_val, bool):
        value_hex = _format_int_hex(raw_val)

    if isinstance(raw_val, (bytes, bytearray)):
        primary_val = value_hex
    elif raw_val is not None:
        primary_val = raw_val
    elif value_hex is not None:
        primary_val = value_hex
    else:
        primary_val = None

    out_flat: dict[str, Any] = {
        "ok": True,
        "index": item_index,
        "return_type": ret_type,
        "result": primary_val,
        "value_hex": value_hex,
        "error": item_error,
    }
    for _extra_row_key in ("out_buffers", "diff_from_row0", "materialized_args"):
        if _extra_row_key in item and item[_extra_row_key] is not None:
            out_flat[_extra_row_key] = item[_extra_row_key]
    return out_flat


def _normalize_batch_oracle_result(
    resp: Mapping[str, Any],
    *,
    row_tags: Sequence[str | None] | None = None,
) -> dict[str, Any]:
    """将 batch_oracle sidecar 响应确定性归一化，确保顶层 results 具备统一 schema。"""

    out = dict(resp)
    raw_rows: Sequence[Any] | None = None
    for key in ("results", "batch_results", "outputs"):
        candidate = out.get(key)
        if isinstance(candidate, Sequence) and not isinstance(candidate, (str, bytes)):
            raw_rows = candidate
            break
    if raw_rows is not None:
        normalized_rows: list[dict[str, Any]] = []
        for pos, item in enumerate(raw_rows):
            row = _normalize_batch_oracle_item(item, pos)
            if row_tags:
                row_idx = row.get("index")
                tag_idx = row_idx if isinstance(row_idx, int) and 0 <= row_idx < len(row_tags) else pos
                if 0 <= tag_idx < len(row_tags) and row_tags[tag_idx] is not None:
                    row["tag"] = row_tags[tag_idx]
            normalized_rows.append(row)
        out["results"] = normalized_rows
    elif "results" not in out:
        out["results"] = []
    return out


_OVERLAY_HANDLE_NOTE = (
    "Full overlay stored in evidence_store; pass evidence_run_id to inspect(kind='memory') "
    "or inline_overlay=True to return all slots."
)


def _record_evidence_and_compact_overlay(
    result: dict[str, Any],
    *,
    evidence_key: str,
    inline_overlay: bool = False,
) -> None:
    """将仿真产出的 overlay / indirect_edges / dirty_regions 写入 evidence_store，并默认折叠 overlay 为 <2KB 句柄。"""

    raw_overlay = result.get("relocation_overlay")
    has_overlay = False
    overlay_for_store: Any = None
    slots_list: list[Any] = []
    overlay_count = 0
    overlay_truncated = False

    if isinstance(raw_overlay, Mapping) and isinstance(raw_overlay.get("slots"), Sequence) and not isinstance(
        raw_overlay.get("slots"), (str, bytes)
    ):
        slots_list = list(raw_overlay["slots"])
        raw_count = raw_overlay.get("count")
        overlay_count = raw_count if isinstance(raw_count, int) and not isinstance(raw_count, bool) else len(slots_list)
        overlay_truncated = bool(raw_overlay.get("truncated", False) or len(slots_list) > 5)
        ptr_size = raw_overlay.get("pointer_size")
        if isinstance(ptr_size, int) and ptr_size > 0:
            overlay_for_store = [
                {**s, "size": s.get("size", ptr_size)} if isinstance(s, Mapping) else s
                for s in slots_list
            ]
        else:
            overlay_for_store = slots_list
        has_overlay = bool(slots_list) or overlay_count > 0
    elif isinstance(raw_overlay, Mapping) and raw_overlay and any(
        isinstance(v, Mapping) for v in raw_overlay.values()
    ):
        slots_list = [
            {"va": k, **v}
            for k, v in raw_overlay.items()
            if isinstance(v, Mapping)
        ]
        overlay_count = len(slots_list)
        overlay_truncated = len(slots_list) > 5
        overlay_for_store = raw_overlay
        has_overlay = bool(slots_list)
    elif isinstance(raw_overlay, Sequence) and not isinstance(raw_overlay, (str, bytes)) and raw_overlay:
        slots_list = list(raw_overlay)
        overlay_count = len(slots_list)
        overlay_truncated = len(slots_list) > 5
        overlay_for_store = slots_list
        has_overlay = True

    edges_for_store: list[dict[str, Any]] = []
    for edge_key in ("indirect_edges", "observed_edges", "resolved_targets", "targets"):
        raw_edges = result.get(edge_key)
        if isinstance(raw_edges, Sequence) and not isinstance(raw_edges, (str, bytes)) and raw_edges:
            for item in raw_edges:
                if isinstance(item, Mapping):
                    edges_for_store.append(dict(item))
                elif item is not None:
                    edges_for_store.append({"target": item})
            break

    dirty_for_store: list[dict[str, Any]] = []
    raw_dirty = result.get("dirty_regions")
    if isinstance(raw_dirty, Sequence) and not isinstance(raw_dirty, (str, bytes)) and raw_dirty:
        dirty_for_store = [dict(r) for r in raw_dirty if isinstance(r, Mapping)]

    if not (has_overlay or edges_for_store or dirty_for_store):
        return

    run = record_evidence_run(
        evidence_key,
        source="unidbg",
        evidence_level="observed_partial",
        relocation_overlay=overlay_for_store if has_overlay else None,
        indirect_edges=edges_for_store or None,
        dirty_regions=dirty_for_store or None,
    )
    result["evidence_run_id"] = run.run_id
    if has_overlay and not inline_overlay:
        result["relocation_overlay"] = {
            "evidence_run_id": run.run_id,
            "count": overlay_count,
            "truncated": overlay_truncated,
            "sample_slots": slots_list[:5],
            "note": _OVERLAY_HANDLE_NOTE,
        }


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
    br_regs: dict[str, Any] | list[str] | None = None,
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
    address_space: str | None = None,
    args: dict[str, Any] | None = None,
) -> dict[str, Any]:
    act = str(action or "").strip().lower()
    if act not in _UNIDBG_ACTIONS:
        value = action
        available = ", ".join(sorted(_UNIDBG_ACTIONS))
        raise ToolInputError(f"未知 unidbg_emulate action '{value}'，可选：{available}")

    extra: dict[str, Any] = dict(args) if isinstance(args, Mapping) else {}
    for _sec_key, _sec_val in (
        ("br_offsets", br_offsets),
        ("br_regs", br_regs),
        ("max_hits_per_site", max_hits_per_site),
        ("setup_calls", setup_calls),
        ("stop_on_setup_error", stop_on_setup_error),
        ("dump_address", dump_address),
        ("dump_size", dump_size),
        ("read_memory", read_memory),
        ("capture_dirty", capture_dirty),
        ("trace_mode", trace_mode),
        ("trace_include_init", trace_include_init),
        ("max_trace_entries", max_trace_entries),
        ("address_space", address_space),
    ):
        if _sec_val is not None and _sec_key not in extra:
            extra[_sec_key] = _sec_val

    request_warnings: list[str] = []
    if extra.get("fold_trace") is True and act != "trace":
        request_warnings.append(_FOLD_TRACE_NON_TRACE_WARNING)

    if act == "help":
        raw_topic = extra.get("topic")
        return _append_warnings(
            _build_help_payload(plugin, topic=str(raw_topic) if raw_topic is not None else None),
            request_warnings,
        )

    if act == "status":
        return _append_warnings(dict(await plugin.health_check()), request_warnings)

    if act == "unquarantine":
        clear_all = bool(extra.get("all", False))
        eff_sha = sha256 or (str(extra["sha256"]) if extra.get("sha256") else None)
        if eff_sha and str(eff_sha).strip():
            return _append_warnings(dict(plugin.unquarantine(str(eff_sha))), request_warnings)
        if clear_all:
            return _append_warnings(dict(plugin.unquarantine(None)), request_warnings)
        raise ToolInputError("unquarantine 操作需要提供 sha256 或 args={'all': True}")

    if act == "rules":
        key = extra.get("key") or sha256 or package_name
        rule_body = rules if rules is not None else extra.get("rules") or extra.get("rule")
        merge_flag = bool(extra.get("merge", True))
        return _append_warnings(
            _handle_rules_action(
                plugin,
                op=extra.get("op"),
                key=str(key) if key is not None else None,
                rules=rule_body if isinstance(rule_body, Mapping) else None,
                merge=merge_flag,
            ),
            request_warnings,
        )

    _validate_extra_keys(extra)
    eff_entry = entry or (str(extra["entry"]) if extra.get("entry") else None)
    eff_call_args = _normalize_call_args(
        call_args if call_args is not None else extra.get("call_args"),
        warnings=request_warnings,
    )
    eff_batch_args, batch_row_tags = _normalize_batch_args(
        batch_args if batch_args is not None else extra.get("batch_args"),
        warnings=request_warnings,
    )
    eff_open = bool(open or extra.get("open", False))
    eff_br_offsets_raw = extra.get("br_offsets")
    eff_br_regs_raw = extra.get("br_regs")
    eff_max_hits_raw = extra.get("max_hits_per_site")
    eff_trace_mode_raw = extra.get("trace_mode")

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
        eff_setup_calls_raw = extra.get("setup_calls")
        eff_stop_on_setup_error_raw = extra.get("stop_on_setup_error")
        if eff_setup_calls_raw is not None:
            norm_setup_calls = _normalize_setup_calls(eff_setup_calls_raw, warnings=request_warnings)
        if eff_stop_on_setup_error_raw is not None or norm_setup_calls:
            norm_stop_on_setup_error = _normalize_stop_on_setup_error(eff_stop_on_setup_error_raw)

    if act == "resolve_indirect":
        norm_br_offsets = _normalize_br_offsets(eff_br_offsets_raw, required=True)
        norm_br_regs = _normalize_br_regs(eff_br_regs_raw, br_offsets=norm_br_offsets)
        inline_regs = _extract_br_regs_from_offsets(eff_br_offsets_raw)
        if inline_regs:
            merged_regs = dict(inline_regs)
            if norm_br_regs:
                merged_regs.update(norm_br_regs)
            norm_br_regs = merged_regs
        norm_max_hits = _normalize_max_hits_per_site(eff_max_hits_raw)
    elif act == "trace":
        if eff_trace_mode_raw is not None:
            if not isinstance(eff_trace_mode_raw, str) or not eff_trace_mode_raw.strip():
                raise ToolInputError("trace_mode 必须为非空字符串")
            norm_trace_mode = eff_trace_mode_raw.strip()
        if eff_br_offsets_raw is not None:
            norm_br_offsets = _normalize_br_offsets(eff_br_offsets_raw, required=False)
            inline_regs = _extract_br_regs_from_offsets(eff_br_offsets_raw)
        else:
            inline_regs = {}
        if eff_br_regs_raw is not None:
            norm_br_regs = _normalize_br_regs(eff_br_regs_raw, br_offsets=norm_br_offsets)
        if inline_regs:
            merged_regs = dict(inline_regs)
            if norm_br_regs:
                merged_regs.update(norm_br_regs)
            norm_br_regs = merged_regs
        if eff_max_hits_raw is not None:
            norm_max_hits = _normalize_max_hits_per_site(eff_max_hits_raw)

    norm_address_space = _normalize_address_space(extra.get("address_space"))
    eff_ghidra_image_base: int | None = None
    if extra.get("ghidra_image_base") is not None:
        eff_ghidra_image_base = _parse_memory_address(extra.get("ghidra_image_base"))
    elif program_id:
        looked_up_base = _lookup_program_image_base(workspace, program_id)
        if looked_up_base > 0:
            eff_ghidra_image_base = looked_up_base

    eff_capture_dirty_raw = extra.get("capture_dirty")
    norm_capture_dirty: bool | None = None
    if eff_capture_dirty_raw is not None:
        if not isinstance(eff_capture_dirty_raw, bool):
            raise ToolInputError("capture_dirty 必须为布尔值")
        norm_capture_dirty = eff_capture_dirty_raw

    eff_read_memory_raw = extra.get("read_memory")
    norm_read_memory = _normalize_read_memory(eff_read_memory_raw)

    eff_trace_include_init_raw = extra.get("trace_include_init")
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
        extra.get("max_trace_entries")
        if extra.get("max_trace_entries") is not None
        else base_limits.get("max_trace_entries")
    )
    norm_max_trace_entries = _normalize_max_trace_entries(eff_max_trace_entries_raw)
    if norm_max_trace_entries is not None:
        base_limits["max_trace_entries"] = norm_max_trace_entries
    eff_limits: dict[str, Any] | None = base_limits if base_limits else None

    emulation_options = _normalize_emulation_options(extra)
    eff_dump_address, eff_dump_size = _normalize_dump_range(extra)
    if eff_dump_address is not None:
        extra["address"] = eff_dump_address
    if eff_dump_size is not None:
        extra["size"] = eff_dump_size

    if act == "snippet":
        code_hex = _normalize_snippet_code_hex(extra.get("code_hex"))
        snippet_arch = _normalize_snippet_arch(arch, extra)
        snippet_base = _normalize_snippet_base_address(extra.get("base_address"))
        snippet_spec: dict[str, Any] = {
            "action": "snippet",
            "code_hex": code_hex,
            "arch": snippet_arch,
        }
        if snippet_base is not None:
            snippet_spec["base_address"] = snippet_base
        if eff_call_args is not None:
            snippet_spec["call_args"] = list(eff_call_args)
            snippet_spec["args"] = list(eff_call_args)
        if norm_read_memory:
            snippet_spec["read_memory"] = [dict(item) for item in norm_read_memory]
        if eff_limits:
            snippet_spec["limits"] = dict(eff_limits)
        if emulation_options:
            snippet_spec.update(copy.deepcopy(dict(emulation_options)))
        result = await plugin.execute_job(
            snippet_spec,
            sha256=None,
            package_name=None,
            timeout_seconds=timeout_seconds,
        )
        for _resp_key in ("materialized_args", "hook_events"):
            if _resp_key in result and not isinstance(result[_resp_key], list):
                result[_resp_key] = [result[_resp_key]]
        return _append_warnings(result, request_warnings)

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
        address_space=norm_address_space,
        ghidra_image_base=eff_ghidra_image_base,
        options=emulation_options,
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

    ingest_on_error = bool(extra.get("ingest_on_error", False))

    def _should_ingest(res: Mapping[str, Any]) -> bool:
        status = str(res.get("status") or "").strip().lower()
        succeeded = bool(res.get("ok")) and status not in _FAILED_JOB_STATUSES
        return not res.get("quarantined") and (succeeded or ingest_on_error)

    async def _ingest_before_share(res: dict[str, Any]) -> dict[str, Any]:
        # unpack 结果会被 TTL 缓存 / singleflight 共享：必须在共享前入库，否则后来者拿到已 unlink 的 outbox 路径
        if not _should_ingest(res) or res.get("ingested_files"):
            return res
        stored = await asyncio.to_thread(_ingest_outbox_files, plugin, file_store, res)
        if stored:
            res["ingested_files"] = stored
            res["file_id"] = stored[0]["file_id"]
        return res

    # 严格锁外：此处绝不持有任何 ProgramLocks！
    result = await plugin.execute_job(
        spec,
        sha256=resolved.sha256,
        package_name=eff_package_name,
        timeout_seconds=timeout_seconds,
        result_transform=_ingest_before_share if act == "unpack" else None,
    )
    annotate_backend_fallback_degraded(spec, result)
    for _resp_key in ("materialized_args", "hook_events"):
        if _resp_key in result and not isinstance(result[_resp_key], list):
            result[_resp_key] = [result[_resp_key]]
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

    if act == "batch_oracle":
        result = _normalize_batch_oracle_result(result, row_tags=batch_row_tags)

    if act == "trace" and extra.get("fold_trace") is True:
        raw_trace = result.get("trace")
        if isinstance(raw_trace, list) and raw_trace:
            try:
                result["folded_trace"] = fold_trace_to_pseudocode(
                    raw_trace,
                    hook_events=result.get("hook_events"),
                    arch=norm_arch,
                    max_lines=int(extra.get("fold_max_lines") or 200),
                )
            except Exception as exc:  # noqa: BLE001 - 折叠失败不应破坏原始追踪结果
                result["folded_trace"] = {"error": type(exc).__name__, "lines": [], "truncated": False}

    if act == "resolve_indirect":
        observed = result.get("observed_edges")
        if not isinstance(observed, list):
            observed = []
            result["observed_edges"] = observed
        if "sites_hit" not in result:
            hit_sites = {
                str(edge.get("br_offset"))
                for edge in observed
                if isinstance(edge, Mapping) and edge.get("br_offset") is not None
            }
            result["sites_hit"] = len(hit_sites)
        if result.get("sites_hooked") == 0:
            result.setdefault(
                "next_step_hint",
                "未成功挂载任何间接跳转钩子（sites_hooked=0）；请检查 site_resolutions 中的 rejected_reason 并确认 address_space（offset / ghidra_va / runtime_va）",
            )
        else:
            result.setdefault(
                "next_step_hint",
                "可将 observed_edges 传入 edit(action='apply_deobfuscation') 写回 Ghidra 间接跳转引用（RefType.COMPUTED_JUMP）",
            )

    if act in {"dump", "unpack", "call"} and _should_ingest(result):
        ingested = result.get("ingested_files") or await asyncio.to_thread(
            _ingest_outbox_files, plugin, file_store, result
        )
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

    evidence_key = (
        str(program_id).strip()
        if isinstance(program_id, str) and program_id.strip()
        else (
            str(result.get("program_id")).strip()
            if isinstance(result.get("program_id"), str) and str(result.get("program_id")).strip()
            else (
                str(file_id or extra.get("file_id") or "").strip()
                or (str(result.get("file_id")).strip() if isinstance(result.get("file_id"), str) else "")
                or (resolved.sha256 or resolved.target)
            )
        )
    )
    _record_evidence_and_compact_overlay(
        result,
        evidence_key=evidence_key,
        inline_overlay=bool(extra.get("inline_overlay", False)),
    )

    return _append_warnings(result, request_warnings)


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

    def snippet(**kwargs: Any) -> dict[str, Any]:
        return _call("snippet", **kwargs)

    def rules(**kwargs: Any) -> dict[str, Any]:
        return _call("rules", **kwargs)

    def status() -> dict[str, Any]:
        return _call("status")

    def help_info(topic: str | None = None, **kwargs: Any) -> dict[str, Any]:
        if topic is not None:
            merged_args = dict(kwargs.get("args")) if isinstance(kwargs.get("args"), Mapping) else {}
            merged_args.setdefault("topic", topic)
            kwargs["args"] = merged_args
        return _call("help", **kwargs)

    return {
        "unpack": unpack,
        "call": call,
        "batch_oracle": batch_oracle,
        "dump": dump,
        "trace": trace,
        "resolve_indirect": resolve_indirect,
        "snippet": snippet,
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
        br_regs: dict[str, Any] | list[str] | None = None,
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
        address_space: str | None = None,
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
            setup_calls=setup_calls,
            stop_on_setup_error=stop_on_setup_error,
            capture_dirty=capture_dirty,
            read_memory=read_memory,
            trace_include_init=trace_include_init,
            max_trace_entries=max_trace_entries,
            dump_address=dump_address,
            dump_size=dump_size,
            address_space=address_space,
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
                "snippet（零镜像加载微执行原始 ARM64/ARM32/Thumb 机器码片段）、"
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
