"""自动分析的档位表、分析器选择，以及按需运行单个 Ghidra 分析器。

档位是数据而不是分支：每个档位只声明要关闭的分析器。
- “Objective-C Message Analyzer”在 21.8 MB Swift/ObjC 应用实测独占约 71% 耗时，推迟到反编译函数时按需解析。
- “Decompiler Switch Analysis”、“Call-Fixup Installer”、“Basic Constant Reference Analyzer”、
  “Create Address Tables”与“Stack”在 200–380 MB 大型 Mach-O 上分别导致数小时耗时、单函数卡死或
  AddressSet 膨胀触发 64 GB 堆 OOM，因此 fast 档位一并关闭它们；需要时可通过 analyzer_run 按需补跑或改用 full 档位。
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from difflib import get_close_matches
import json
import os
import re
from time import monotonic
from typing import Any, Literal

from . import swift_demangler
from .transaction import program_transaction

OBJC_MESSAGE_ANALYZER = "Objective-C Message Analyzer"
DECOMPILER_SWITCH_ANALYZER = "Decompiler Switch Analysis"
DECOMPILER_SWITCH_ONE_TIME_ANALYZER = "Decompiler Switch Analysis - One Time"
CALL_FIXUP_ANALYZER = "Call-Fixup Installer"
BASIC_CONSTANT_REFERENCE_ANALYZER = "Basic Constant Reference Analyzer"
CREATE_ADDRESS_TABLES_ANALYZER = "Create Address Tables"
STACK_ANALYZER = "Stack"
SHARED_RETURN_CALLS_ANALYZER = "Shared Return Calls"
NON_RETURNING_FUNCTIONS_DISCOVERED_ANALYZER = "Non-Returning Functions - Discovered"
NON_RETURNING_FUNCTIONS_KNOWN_ANALYZER = "Non-Returning Functions - Known"
EMBEDDED_MEDIA_ANALYZER = "Embedded Media"
APPLY_DATA_ARCHIVES_ANALYZER = "Apply Data Archives"
CONDENSE_FILLER_BYTES_ANALYZER = "Condense Filler Bytes"
REFERENCE_ANALYZER = "Reference"
SWIFT_DEMANGLER = "Demangler Swift"
# 与 Ghidra SwiftDemangler.isSwiftMangledSymbol 的前缀一致。
_SWIFT_PREFIXES = ("$S", "$s", "_$S", "_$s", "_T")
DEFAULT_PROFILE = "fast"
LARGE_BINARY_THRESHOLD_BYTES = 50 * 1024 * 1024
_PE_FORMAT_RE = re.compile(r"\bpe\b")
_ELF_FORMAT_RE = re.compile(r"\belf\b")
_FAST_DISABLED: frozenset[str] = frozenset(
    {
        OBJC_MESSAGE_ANALYZER,
        DECOMPILER_SWITCH_ANALYZER,
        CALL_FIXUP_ANALYZER,
        BASIC_CONSTANT_REFERENCE_ANALYZER,
        CREATE_ADDRESS_TABLES_ANALYZER,
        STACK_ANALYZER,
        SHARED_RETURN_CALLS_ANALYZER,
        NON_RETURNING_FUNCTIONS_DISCOVERED_ANALYZER,
    }
)
# 档位 -> 该档位关闭的分析器；其余分析器保持 Ghidra 默认。
PROFILES: Mapping[str, frozenset[str]] = {
    "turbo": _FAST_DISABLED | frozenset({REFERENCE_ANALYZER}),
    "fast": _FAST_DISABLED,
    "full": frozenset(),
}
_PROFILE_RANK: Mapping[str, int] = {"turbo": 0, "fast": 1, "full": 2}
_FAST_PE_DISABLED: frozenset[str] = frozenset(
    {
        OBJC_MESSAGE_ANALYZER,
        CREATE_ADDRESS_TABLES_ANALYZER,
        SHARED_RETURN_CALLS_ANALYZER,
    }
)
_FAST_ELF_DISABLED: frozenset[str] = frozenset(
    {
        OBJC_MESSAGE_ANALYZER,
        CALL_FIXUP_ANALYZER,
        CREATE_ADDRESS_TABLES_ANALYZER,
        SHARED_RETURN_CALLS_ANALYZER,
    }
)
# 超大型二进制（>= 50 MiB 代码节）在 fast 档位额外关闭的冗余扫描分析器（仅当程序选项中存在对应名称时生效）。
_GIANT_FAST_EXTRA_DISABLED: frozenset[str] = frozenset(
    {
        EMBEDDED_MEDIA_ANALYZER,
        APPLY_DATA_ARCHIVES_ANALYZER,
        CONDENSE_FILLER_BYTES_ANALYZER,
    }
)
_FAST_SUB_OPTIONS: Mapping[str, object] = {
    f"{NON_RETURNING_FUNCTIONS_KNOWN_ANALYZER}.Repair Flow Damage": False,
    f"{NON_RETURNING_FUNCTIONS_KNOWN_ANALYZER}.Create Analysis Bookmarks": False,
}
# 档位 -> 该档位覆盖的分析器子选项（Analyzers 选项表里的 "<Analyzer>.<Option>" 键）。
PROFILE_SUB_OPTIONS: Mapping[str, Mapping[str, object]] = {
    "turbo": _FAST_SUB_OPTIONS,
    "fast": _FAST_SUB_OPTIONS,
    "full": {
        # Ghidra 默认单函数反编译超时为 60s；大型 Swift/ObjC/C++ 二进制中的超大跳转表或混淆函数
        # 容易在 Decompiler Switch Analysis 中长时间卡死，将上限收紧为 5s 以避免单点阻塞整条分析流水线。
        f"{DECOMPILER_SWITCH_ANALYZER}.Analysis Decompiler Timeout (sec)": 5,
    },
}

_STATE_OPTIONS = "ghidra-mcp"
_ANALYZER_OPTIONS = "Analyzers"
_RESOLVED_MAP = "ghidra-mcp.objc_messages_resolved"
OBJC_PENDING = "pending"
OBJC_RESOLVED = "resolved"


class AnalyzerSelectionError(ValueError):
    """档位或分析器名不合法；消息可直接展示给调用方。"""


@dataclass(frozen=True, slots=True)
class AnalysisPlan:
    """一次分析要做什么：全程序自动分析（带分析器开关），或只运行一个分析器。"""

    label: str
    profile: str | None
    analyzers: tuple[tuple[str, bool], ...] = ()
    only: str | None = None
    sub_options: tuple[tuple[str, object], ...] = ()

    @property
    def defers_objc_messages(self) -> bool:
        return dict(self.analyzers).get(OBJC_MESSAGE_ANALYZER, True) is False

    @property
    def runs_swift_demangler(self) -> bool:
        if self.only is not None:
            return self.only == SWIFT_DEMANGLER
        return dict(self.analyzers).get(SWIFT_DEMANGLER, True)


def _suggest(name: str, known: Iterable[str]) -> str:
    matches = get_close_matches(name, sorted(known), n=5, cutoff=0.4)
    return "；相近名称：" + "、".join(matches) if matches else "；用 analyzers_list 查看可用名称"


def require_analyzer(name: str, known: Iterable[str]) -> str:
    known = tuple(known)
    if name not in known:
        raise AnalyzerSelectionError(f"未知分析器 {name!r}{_suggest(name, known)}")
    return name


@dataclass(frozen=True, slots=True)
class ProgramTraits:
    """程序的格式、可执行代码体量与语言特征，用于自适应选择 fast 档位分析器。"""

    format_kind: Literal["pe", "elf", "macho", "other"]
    code_bytes: int | None = None
    language_id: str | None = None


def _large_binary_threshold_bytes() -> int:
    raw = os.environ.get("GHIDRA_MCP_LARGE_BINARY_MB", "").strip()
    if not raw:
        return LARGE_BINARY_THRESHOLD_BYTES
    try:
        mb = float(raw)
    except ValueError:
        return LARGE_BINARY_THRESHOLD_BYTES
    if mb <= 0:
        return LARGE_BINARY_THRESHOLD_BYTES
    return int(mb * 1024 * 1024)


def executable_code_bytes(program: Any) -> int | None:
    """汇总程序中所有已初始化且可执行内存块的字节数；不可用时返回 None。"""

    if program is None:
        return None
    get_memory = getattr(program, "getMemory", None)
    if not callable(get_memory):
        return None
    try:
        memory = get_memory()
        if memory is None:
            return None
        get_blocks = getattr(memory, "getBlocks", None)
        if not callable(get_blocks):
            return None
        total = 0
        for block in get_blocks():
            if block.isInitialized() and block.isExecute():
                total += int(block.getSize())
        return total
    except Exception:
        return None


def detect_program_traits(program: Any) -> ProgramTraits:
    """从 Ghidra Program 提取格式类别、可执行代码字节数与语言标识。"""

    fmt_text = ""
    get_fmt = getattr(program, "getExecutableFormat", None)
    if callable(get_fmt):
        try:
            raw_fmt = get_fmt()
            if raw_fmt is not None:
                fmt_text = str(raw_fmt)
        except Exception:
            fmt_text = ""
    fmt_lower = fmt_text.lower()
    if "mach-o" in fmt_lower or "macho" in fmt_lower:
        format_kind: Literal["pe", "elf", "macho", "other"] = "macho"
    elif _ELF_FORMAT_RE.search(fmt_lower) is not None:
        format_kind = "elf"
    elif "portable executable" in fmt_lower or _PE_FORMAT_RE.search(fmt_lower) is not None:
        format_kind = "pe"
    else:
        format_kind = "other"

    code_bytes = executable_code_bytes(program)

    language_id: str | None = None
    get_lang = getattr(program, "getLanguageID", None)
    if callable(get_lang):
        try:
            raw_lang = get_lang()
            if raw_lang is not None:
                language_id = str(raw_lang)
        except Exception:
            language_id = None

    return ProgramTraits(format_kind=format_kind, code_bytes=code_bytes, language_id=language_id)


def fast_disabled_analyzers(traits: ProgramTraits | None) -> frozenset[str]:
    """根据程序特征决定 fast 档位要关闭的分析器集合。"""

    threshold = _large_binary_threshold_bytes()
    if (
        traits is None
        or traits.format_kind == "macho"
        or (traits.code_bytes is not None and traits.code_bytes >= threshold)
    ):
        return PROFILES["fast"]
    if traits.format_kind == "pe":
        return _FAST_PE_DISABLED
    if traits.format_kind == "elf":
        return _FAST_ELF_DISABLED
    return PROFILES["fast"]


def _is_aarch64_le_language(language_id: str | None) -> bool:
    if not language_id:
        return False
    parts = language_id.upper().split(":")
    return len(parts) >= 2 and parts[0] == "AARCH64" and parts[1] == "LE"


_TURBO_FORMATS: frozenset[str] = frozenset({"macho", "elf", "pe"})


def turbo_supported(traits: ProgramTraits | None) -> bool:
    """turbo 档位适用于已验证的小端 ARM64 Mach-O/ELF/PE 且并行 CSR 与尾调用引擎齐备（Mach-O 另需 ObjC 并行解析器）。"""

    if traits is None or traits.format_kind not in _TURBO_FORMATS:
        return False
    if not _is_aarch64_le_language(traits.language_id):
        return False
    if _parallel_const_ref_engine() is None or _fast_flow_helper() is None:
        return False
    if traits.format_kind == "macho":
        return _parallel_objc_resolver() is not None
    return True


def plan_for_profile(
    profile: str,
    overrides: Mapping[str, bool] | None,
    known_analyzers: Iterable[str] | None = None,
    *,
    traits: ProgramTraits | None = None,
) -> AnalysisPlan:
    if profile not in PROFILES:
        raise AnalyzerSelectionError(f"profile 必须是 {' 或 '.join(sorted(PROFILES))}")
    known = () if known_analyzers is None else tuple(known_analyzers)
    known_set = set(known)
    effective_profile = profile
    if profile == "turbo":
        if turbo_supported(traits):
            disabled = PROFILES["turbo"]
            if (
                traits is not None
                and traits.code_bytes is not None
                and traits.code_bytes >= _large_binary_threshold_bytes()
            ):
                giant_extra = (
                    _GIANT_FAST_EXTRA_DISABLED
                    if known_analyzers is None
                    else (_GIANT_FAST_EXTRA_DISABLED & known_set)
                )
                if giant_extra:
                    disabled = disabled | giant_extra
        else:
            effective_profile = "fast"
    if effective_profile == "fast" and traits is not None:
        disabled = fast_disabled_analyzers(traits)
        if traits.code_bytes is not None and traits.code_bytes >= _large_binary_threshold_bytes():
            giant_extra = (
                _GIANT_FAST_EXTRA_DISABLED
                if known_analyzers is None
                else (_GIANT_FAST_EXTRA_DISABLED & known_set)
            )
            if giant_extra:
                disabled = disabled | giant_extra
    elif (
        effective_profile == "full"
        and traits is not None
        and traits.code_bytes is not None
        and traits.code_bytes >= _large_binary_threshold_bytes()
    ):
        # 超大型二进制（>=50 MiB 代码节）在 32 线程 ParallelDecompiler 下极易在 Decompiler Switch Analysis
        # 触发 Java ConcurrentQ 死锁；full 档位默认跳过主分析器与 One Time 变体，仍允许 overrides 显式开启。
        disabled = frozenset({DECOMPILER_SWITCH_ANALYZER, DECOMPILER_SWITCH_ONE_TIME_ANALYZER})
    elif effective_profile != "turbo":
        disabled = PROFILES[effective_profile]
    effective = {name: False for name in sorted(disabled)}
    for name, enabled in (overrides or {}).items():
        effective[require_analyzer(name, known)] = bool(enabled)
    label = effective_profile if not overrides else f"{effective_profile}+overrides"
    sub_opts = dict(PROFILE_SUB_OPTIONS.get(effective_profile, {}))
    if (
        effective_profile == "fast"
        and traits is not None
        and DECOMPILER_SWITCH_ANALYZER not in disabled
    ):
        sub_opts[f"{DECOMPILER_SWITCH_ANALYZER}.Analysis Decompiler Timeout (sec)"] = 5
    sub_options = tuple(sorted(sub_opts.items()))
    return AnalysisPlan(
        label, effective_profile, tuple(sorted(effective.items())), sub_options=sub_options
    )


def plan_for_analyzer(name: str, known_analyzers: Iterable[str]) -> AnalysisPlan:
    return AnalysisPlan(f"analyzer:{name}", None, only=require_analyzer(name, known_analyzers))


def covers(recorded: str | None, requested: str) -> bool:
    """已记录的分析档位是否已满足请求：完全相同，或无覆盖的更高档位（full > fast > turbo）；部分提交不覆盖完整档位。"""

    if recorded is None:
        return False
    parts = recorded.split("+")
    if "partial" in parts[1:]:
        return False
    base = parts[0]
    if base == requested:
        return True
    if "overrides" in parts[1:]:
        return False
    recorded_rank = _PROFILE_RANK.get(base)
    requested_rank = _PROFILE_RANK.get(requested)
    if recorded_rank is None or requested_rank is None:
        return False
    return recorded_rank >= requested_rank


def _manager(program: Any) -> Any:
    from ghidra.app.plugin.core.analysis import AutoAnalysisManager

    return AutoAnalysisManager.getAnalysisManager(program)


def analyzer_names(program: Any) -> list[str]:
    """Ghidra 把每个分析器注册为 Analyzers 选项里的一个布尔项；子选项带点号，没有对应分析器。"""

    manager = _manager(program)
    options = program.getOptions(_ANALYZER_OPTIONS)
    return sorted(
        str(name) for name in options.getOptionNames() if manager.getAnalyzer(str(name)) is not None
    )


def list_analyzers(program: Any) -> list[dict[str, object]]:
    manager = _manager(program)
    options = program.getOptions(_ANALYZER_OPTIONS)
    rows: list[dict[str, object]] = []
    for name in analyzer_names(program):
        analyzer = manager.getAnalyzer(name)
        rows.append(
            {
                "name": name,
                "enabled": bool(options.getBoolean(name, analyzer.getDefaultEnablement(program))),
                "description": str(analyzer.getDescription()),
            }
        )
    return rows


def _objc_analyzer_applicable(program: Any) -> bool:
    try:
        analyzer = _manager(program).getAnalyzer(OBJC_MESSAGE_ANALYZER)
    except ImportError:
        return False
    return analyzer is not None and bool(analyzer.canAnalyze(program))


def apply_plan(program: Any, plan: AnalysisPlan) -> None:
    """把档位的分析器开关与子选项写进程序的 Analyzers 选项，随后 Ghidra 的 initializeOptions 会读取它们。"""

    explicit = dict(plan.analyzers)
    all_profile_analyzers: set[str] = set().union(*PROFILES.values(), _GIANT_FAST_EXTRA_DISABLED)
    target_names = sorted(all_profile_analyzers | set(explicit))
    restore_names = [name for name in target_names if name not in explicit]
    all_profile_sub_options: set[str] = set().union(
        *(opts.keys() for opts in PROFILE_SUB_OPTIONS.values())
    )
    plan_sub_options = dict(plan.sub_options)
    restore_sub_options = (
        sorted(all_profile_sub_options - set(plan_sub_options))
        if plan.profile is not None
        else []
    )
    if not target_names and not plan.sub_options and not restore_sub_options:
        return

    manager = _manager(program) if restore_names else None
    options = program.getOptions(_ANALYZER_OPTIONS)
    get_option_names = getattr(options, "getOptionNames", None)
    existing_option_names = (
        {str(name) for name in get_option_names()} if callable(get_option_names) else set()
    )
    restore_default = getattr(options, "restoreDefaultValue", None)

    with program_transaction(program, "Apply analysis profile"):
        for name in target_names:
            if name in explicit:
                options.setBoolean(name, explicit[name])
            elif manager is not None:
                analyzer = manager.getAnalyzer(name)
                if analyzer is not None:
                    options.setBoolean(name, bool(analyzer.getDefaultEnablement(program)))
        for opt_name, value in plan.sub_options:
            if opt_name not in existing_option_names:
                continue
            if isinstance(value, bool):
                options.setBoolean(opt_name, value)
            elif isinstance(value, int):
                options.setInt(opt_name, value)
            elif isinstance(value, str):
                options.setString(opt_name, value)
        if callable(restore_default):
            for opt_name in restore_sub_options:
                if opt_name in existing_option_names:
                    restore_default(opt_name)


def record_plan(program: Any, plan: AnalysisPlan, *, partial: bool = False) -> None:
    """持久化“按哪个档位分析过”，以及 Objective-C 消息是否仍待按需解析。"""

    if plan.profile is None:
        return
    state = program.getOptions(_STATE_OPTIONS)
    overrides = {
        name: enabled
        for name, enabled in plan.analyzers
        if name not in PROFILES[plan.profile]
        and not (
            plan.profile in ("fast", "turbo")
            and name in _GIANT_FAST_EXTRA_DISABLED
            and enabled is False
        )
    }
    label = (
        f"{plan.label}+partial" if partial and not plan.label.endswith("+partial") else plan.label
    )
    objc_state = (
        OBJC_PENDING
        if plan.defers_objc_messages and _objc_analyzer_applicable(program)
        else OBJC_RESOLVED
    )
    with program_transaction(program, "Record analysis profile"):
        state.setString("analysis_profile", label)
        state.setString("analysis_overrides", json.dumps(overrides, sort_keys=True))
        state.setString("objc_messages", objc_state)


def read_state(program: Any) -> dict[str, str | None]:
    state = program.getOptions(_STATE_OPTIONS)
    return {
        "analysis_profile": _string(state, "analysis_profile"),
        "objc_messages": _string(state, "objc_messages"),
    }


def _string(options: Any, key: str) -> str | None:
    value = options.getString(key, None)
    return None if value is None else str(value)


def _resolved_map(program: Any, *, create: bool) -> Any:
    properties = program.getUsrPropertyManager()
    existing = properties.getVoidPropertyMap(_RESOLVED_MAP)
    if existing is None and create:
        return properties.createVoidPropertyMap(_RESOLVED_MAP)
    return existing


def run_analyzer(
    program: Any,
    name: str,
    body: Any | None,
    monitor: Any,
    *,
    persist: Callable[[], None] | None = None,
    after: Callable[[Any], None] | None = None,
) -> str:
    """在 ``body`` 上直接调用分析器的 added()；body 为 None 表示整个已加载的内存。返回其日志。

    不走 AutoAnalysisManager 的调度，因此不会顺带触发其他待处理分析。分析器实例带有按次缓存的
    类元数据，结束后调用 analysisEnded 释放。
    """

    from ghidra.app.util.importer import MessageLog

    manager = _manager(program)
    analyzer = manager.getAnalyzer(name)
    if analyzer is None:
        raise AnalyzerSelectionError(f"未知分析器 {name!r}")
    if not analyzer.canAnalyze(program):
        raise AnalyzerSelectionError(f"分析器 {name!r} 不适用于该程序")
    targets = body if body is not None else program.getMemory().getLoadedAndInitializedAddressSet()
    log = MessageLog()
    manager.initializeOptions()
    with program_transaction(program, f"Run analyzer: {name}", persist=persist):
        try:
            analyzer.added(program, targets, monitor, log)
        finally:
            analyzer.analysisEnded(program)
        if after is not None:
            after(program)
    return str(log)


def remember_objc_resolved(program: Any, entry: Any) -> None:
    """记录某个函数的 Objective-C 消息已解析（需在事务内调用）。"""

    _resolved_map(program, create=True).add(entry)


def mark_objc_messages_resolved(program: Any) -> None:
    """整个程序跑过 Objective-C 消息分析器后，不再需要按函数按需解析。"""

    state = program.getOptions(_STATE_OPTIONS)
    state.setString("objc_messages", OBJC_RESOLVED)


def objc_messages_resolved_for(program: Any, function: Any) -> bool:
    state = read_state(program)["objc_messages"]
    if state == OBJC_RESOLVED:
        return True
    if state != OBJC_PENDING:
        return False
    resolved = _resolved_map(program, create=False)
    return resolved is not None and bool(resolved.hasProperty(function.getEntryPoint()))


def objc_resolution_available(program: Any) -> bool:
    """程序以 fast 档位分析过且确实含 Objective-C：反编译前值得按需解析。"""

    if read_state(program)["objc_messages"] != OBJC_PENDING:
        return False
    analyzer = _manager(program).getAnalyzer(OBJC_MESSAGE_ANALYZER)
    return analyzer is not None and bool(analyzer.canAnalyze(program))


def resolve_objc_messages(
    program: Any,
    function: Any,
    monitor: Any,
    *,
    persist: Callable[[], None] | None = None,
) -> bool:
    """对一个函数体运行 Objective-C 消息分析器，每个函数只做一次；返回消息是否已解析。"""

    if objc_messages_resolved_for(program, function):
        return True
    if not objc_resolution_available(program):
        return False
    entry = function.getEntryPoint()

    def remember(target: Any) -> None:
        remember_objc_resolved(target, entry)

    run_analyzer(
        program,
        OBJC_MESSAGE_ANALYZER,
        function.getBody(),
        monitor,
        persist=persist,
        after=remember,
    )
    return True


def _fast_flow_helper() -> Any | None:
    try:
        from ghidra.mcp import FastFlowHelper
    except ImportError:
        return None
    return FastFlowHelper


def run_fast_premark_noreturn(program: Any, monitor: Any) -> int | None:
    """调用 ghidra.mcp.FastFlowHelper.premarkNoReturn 预标已知 noreturn 函数及 stub；不可用时返回 None。"""

    helper = _fast_flow_helper()
    if helper is None:
        return None
    return int(helper.premarkNoReturn(program, monitor))


def run_fast_tail_calls(program: Any, monitor: Any, *, threads: int = 1) -> dict[str, int]:
    """调用 ghidra.mcp.FastFlowHelper.applyFastTailCalls 标记无条件尾调用跳转；不可用时返回空字典。"""

    helper = _fast_flow_helper()
    if helper is None:
        return {}
    effective_threads = max(1, int(threads))
    if effective_threads > 1:
        try:
            counts = helper.applyFastTailCalls(program, effective_threads, monitor)
        except TypeError:
            counts = helper.applyFastTailCalls(program, monitor)
    else:
        counts = helper.applyFastTailCalls(program, monitor)
    return {"marked": int(counts[0]), "scanned": int(counts[1])}


def _parallel_const_ref_engine() -> Any | None:
    try:
        from ghidra.mcp import Arm64ParallelConstRefEngine
    except ImportError:
        return None
    return Arm64ParallelConstRefEngine


def run_parallel_const_refs(
    program: Any,
    mirror_bin_path: Any,
    mirror_meta_path: Any,
    output_xrefs_path: Any,
    threads: int,
    monitor: Any,
) -> dict[str, int] | None:
    """调用 ghidra.mcp.Arm64ParallelConstRefEngine.buildXrefCache 构建 ARM64 常量引用 CSR 缓存；不可用时返回 None。"""

    engine = _parallel_const_ref_engine()
    if engine is None:
        return None
    counts = engine.buildXrefCache(
        program,
        str(mirror_bin_path),
        str(mirror_meta_path),
        str(output_xrefs_path),
        max(1, int(threads)),
        monitor,
    )
    return {"unique_targets": int(counts[0]), "total_edges": int(counts[1])}


def _parallel_objc_resolver() -> Any | None:
    try:
        from ghidra.mcp import Arm64ObjcParallelResolver
    except ImportError:
        return None
    return Arm64ObjcParallelResolver


def _extract_objc_resolver_stats(raw: Any) -> dict[str, int | bool] | None:
    if raw is None:
        return None
    get_fn = getattr(raw, "get", None)
    if callable(get_fn):
        resolved_val = get_fn("resolved_calls")
        scanned_val = get_fn("scanned_functions")
        applicable_val = get_fn("applicable")
        skipped_val = get_fn("skipped_large_functions")
        stats: dict[str, int | bool] = {
            "resolved_calls": 0 if resolved_val is None else int(resolved_val),
            "scanned_functions": 0 if scanned_val is None else int(scanned_val),
        }
        if applicable_val is not None:
            stats["applicable"] = bool(applicable_val)
        if skipped_val is not None:
            stats["skipped_large_functions"] = int(skipped_val)
        return stats
    return {"resolved_calls": int(raw[0]), "scanned_functions": int(raw[1])}


def run_parallel_objc_resolver(
    program: Any,
    threads: int,
    monitor: Any,
) -> dict[str, int | bool] | None:
    """调用 ghidra.mcp.Arm64ObjcParallelResolver 并行解析 ARM64 ObjC 消息调用；不可用时返回 None。"""

    resolver = _parallel_objc_resolver()
    if resolver is None:
        return None
    effective_threads = max(1, int(threads))
    resolve_with_stats = getattr(resolver, "resolveWithStats", None)
    if callable(resolve_with_stats):
        return _extract_objc_resolver_stats(resolve_with_stats(program, effective_threads, monitor))
    counts = resolver.resolve(program, effective_threads, monitor)
    return _extract_objc_resolver_stats(counts)


def swift_symbol_names(program: Any) -> list[str]:
    """按 AbstractDemanglerAnalyzer 的方式（getCleanSymbolName）列出程序里的 Swift 重整名。"""

    from ghidra.program.model.symbol import SymbolUtilities

    names = []
    for symbol in program.getSymbolTable().getAllSymbols(True):
        name = str(symbol.getName())
        if name.startswith(_SWIFT_PREFIXES):
            names.append(str(SymbolUtilities.getCleanSymbolName(name, symbol.getAddress())))
    return names


@contextmanager
def swift_symbols_preloaded(program: Any) -> Iterator[list[str]]:
    """分析前用一个 swift-demangle 进程还原全部 Swift 符号，交给打过补丁的 SwiftNativeDemangler。

    上游 Ghidra 每个符号启动一个进程；补丁（docker/ghidra-patch）先查预载结果，查不到才照旧启动进程，
    所以任何一步不可用时都只是退回上游行为。yield 的列表在退出时追加一行说明，写进分析日志。
    """

    notes: list[str] = []
    try:
        from ghidra.app.util.demangler.swift import SwiftDemangler, SwiftNativeDemangler
    except ImportError:  # 没有 Swift 模块的 Ghidra 安装：照常分析
        yield notes
        return
    if (
        not hasattr(SwiftNativeDemangler, "preload")
        or not swift_demangler.demangler_available()
        or not SwiftDemangler().canDemangle(program)
    ):
        yield notes
        return
    from java.util import HashMap

    started = monotonic()
    try:
        outputs = swift_demangler.expand_many(swift_symbol_names(program))
    except swift_demangler.SwiftDemanglerError as error:
        outputs = {}
        notes.append(f"Swift 批量还原未生效，改为逐个调用：{error}")
    elapsed = monotonic() - started
    preloaded = HashMap()
    for name, output in outputs.items():
        preloaded.put(name, output)
    before = SwiftNativeDemangler.stats()
    SwiftNativeDemangler.preload(preloaded)
    try:
        yield notes
    finally:
        SwiftNativeDemangler.forget(preloaded.keySet())
        after = SwiftNativeDemangler.stats()
        notes.append(
            f"Swift 批量还原：{len(outputs)} 个名字用 {elapsed:.1f} 秒一次还原；分析期间命中 "
            f"{after[0] - before[0]} 次，另启动 {after[1] - before[1]} 个 swift-demangle 进程"
        )
