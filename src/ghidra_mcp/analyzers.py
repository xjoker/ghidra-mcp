"""自动分析的档位表、分析器选择，以及按需运行单个 Ghidra 分析器。"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from difflib import get_close_matches
import json
import os
from pathlib import Path
import re
from time import monotonic
from typing import Any, Literal

from . import memory_cache, swift_demangler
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
PROFILES: Mapping[str, frozenset[str]] = {
    "turbo": _FAST_DISABLED | frozenset({REFERENCE_ANALYZER}),
    "fast": _FAST_DISABLED,
    "full": frozenset(),
}
_PROFILE_RANK: Mapping[str, int] = {"turbo": 0, "fast": 1, "full": 2}
_FAST_PE_DISABLED: frozenset[str] = frozenset(
    {OBJC_MESSAGE_ANALYZER, CREATE_ADDRESS_TABLES_ANALYZER, SHARED_RETURN_CALLS_ANALYZER}
)
_FAST_ELF_DISABLED: frozenset[str] = frozenset(
    {
        OBJC_MESSAGE_ANALYZER,
        CALL_FIXUP_ANALYZER,
        CREATE_ADDRESS_TABLES_ANALYZER,
        SHARED_RETURN_CALLS_ANALYZER,
    }
)
_GIANT_FAST_EXTRA_DISABLED: frozenset[str] = frozenset(
    {EMBEDDED_MEDIA_ANALYZER, APPLY_DATA_ARCHIVES_ANALYZER, CONDENSE_FILLER_BYTES_ANALYZER}
)
_FAST_SUB_OPTIONS: Mapping[str, object] = {
    f"{NON_RETURNING_FUNCTIONS_KNOWN_ANALYZER}.Repair Flow Damage": False,
    f"{NON_RETURNING_FUNCTIONS_KNOWN_ANALYZER}.Create Analysis Bookmarks": False,
}
PROFILE_SUB_OPTIONS: Mapping[str, Mapping[str, object]] = {
    "turbo": _FAST_SUB_OPTIONS,
    "fast": _FAST_SUB_OPTIONS,
    "full": {f"{DECOMPILER_SWITCH_ANALYZER}.Analysis Decompiler Timeout (sec)": 5},
}
_TURBO_FORMATS: frozenset[str] = frozenset({"macho", "elf", "pe"})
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
    if raw:
        try:
            mb = float(raw)
            if mb > 0:
                return int(mb * 1024 * 1024)
        except ValueError:
            pass
    return LARGE_BINARY_THRESHOLD_BYTES


def executable_code_bytes(program: Any) -> int | None:
    """汇总程序中所有已初始化且可执行内存块的字节数；不可用时返回 None。"""

    get_memory = getattr(program, "getMemory", None) if program is not None else None
    if not callable(get_memory):
        return None
    try:
        memory = get_memory()
        get_blocks = getattr(memory, "getBlocks", None) if memory is not None else None
        if not callable(get_blocks):
            return None
        return sum(
            int(block.getSize())
            for block in get_blocks()
            if block.isInitialized() and block.isExecute()
        )
    except Exception:
        return None


def _safe_str_attr(obj: Any, method_name: str) -> str | None:
    fn = getattr(obj, method_name, None)
    if not callable(fn):
        return None
    try:
        raw = fn()
        return None if raw is None else str(raw)
    except Exception:
        return None


def detect_program_traits(program: Any) -> ProgramTraits:
    """从 Ghidra Program 提取格式类别、可执行代码字节数与语言标识。"""

    fmt_lower = (_safe_str_attr(program, "getExecutableFormat") or "").lower()
    if "mach-o" in fmt_lower or "macho" in fmt_lower:
        format_kind: Literal["pe", "elf", "macho", "other"] = "macho"
    elif _ELF_FORMAT_RE.search(fmt_lower) is not None:
        format_kind = "elf"
    elif "portable executable" in fmt_lower or _PE_FORMAT_RE.search(fmt_lower) is not None:
        format_kind = "pe"
    else:
        format_kind = "other"
    return ProgramTraits(
        format_kind=format_kind,
        code_bytes=executable_code_bytes(program),
        language_id=_safe_str_attr(program, "getLanguageID"),
    )


def fast_disabled_analyzers(traits: ProgramTraits | None) -> frozenset[str]:
    """根据程序特征决定 fast 档位要关闭的分析器集合。"""

    if (
        traits is None
        or traits.format_kind == "macho"
        or (traits.code_bytes is not None and traits.code_bytes >= _large_binary_threshold_bytes())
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


def is_arm64_program(program: Any) -> bool:
    """程序是否为小端 ARM64（AARCH64:LE）。"""

    return _is_aarch64_le_language(_safe_str_attr(program, "getLanguageID"))


def is_arm64_parallel_const_ref_supported(program: Any) -> bool:
    """小端 ARM64 程序且 Arm64ParallelConstRefEngine 可用时，可走并行常量引用缓存快路径。"""

    return _parallel_const_ref_engine() is not None and is_arm64_program(program)


def turbo_supported(traits: ProgramTraits | None) -> bool:
    """turbo 档位适用于已验证的小端 ARM64 Mach-O/ELF/PE 且并行 CSR 与尾调用引擎齐备（Mach-O 另需 ObjC 并行解析器）。"""

    if (
        traits is None
        or traits.format_kind not in _TURBO_FORMATS
        or not _is_aarch64_le_language(traits.language_id)
        or _parallel_const_ref_engine() is None
        or _fast_flow_helper() is None
    ):
        return False
    return _parallel_objc_resolver() is not None if traits.format_kind == "macho" else True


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
    effective_profile = "fast" if (profile == "turbo" and not turbo_supported(traits)) else profile
    is_giant = (
        traits is not None
        and traits.code_bytes is not None
        and traits.code_bytes >= _large_binary_threshold_bytes()
    )

    if effective_profile == "turbo":
        disabled = PROFILES["turbo"]
    elif effective_profile == "fast" and traits is not None:
        disabled = fast_disabled_analyzers(traits)
    elif effective_profile == "full" and is_giant:
        disabled = frozenset({DECOMPILER_SWITCH_ANALYZER, DECOMPILER_SWITCH_ONE_TIME_ANALYZER})
    else:
        disabled = PROFILES[effective_profile]

    if effective_profile in ("turbo", "fast") and is_giant:
        giant_extra = (
            _GIANT_FAST_EXTRA_DISABLED
            if known_analyzers is None
            else (_GIANT_FAST_EXTRA_DISABLED & set(known))
        )
        if giant_extra:
            disabled = disabled | giant_extra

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
    return AnalysisPlan(
        label, effective_profile, tuple(sorted(effective.items())), sub_options=tuple(sorted(sub_opts.items()))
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
    rec_rank, req_rank = _PROFILE_RANK.get(base), _PROFILE_RANK.get(requested)
    return rec_rank is not None and req_rank is not None and rec_rank >= req_rank


def _manager(program: Any) -> Any:
    from ghidra.app.plugin.core.analysis import AutoAnalysisManager

    return AutoAnalysisManager.getAnalysisManager(program)


def analyzer_names(program: Any) -> list[str]:
    manager = _manager(program)
    options = program.getOptions(_ANALYZER_OPTIONS)
    return sorted(
        str(name) for name in options.getOptionNames() if manager.getAnalyzer(str(name)) is not None
    )


def list_analyzers(program: Any) -> list[dict[str, object]]:
    manager = _manager(program)
    options = program.getOptions(_ANALYZER_OPTIONS)
    return [
        {
            "name": name,
            "enabled": bool(options.getBoolean(name, analyzer.getDefaultEnablement(program))),
            "description": str(analyzer.getDescription()),
        }
        for name in analyzer_names(program)
        if (analyzer := manager.getAnalyzer(name)) is not None
    ]


def _objc_analyzer_applicable(program: Any) -> bool:
    try:
        analyzer = _manager(program).getAnalyzer(OBJC_MESSAGE_ANALYZER)
    except ImportError:
        return False
    return analyzer is not None and bool(analyzer.canAnalyze(program))


def apply_plan(program: Any, plan: AnalysisPlan) -> None:
    """把档位的分析器开关与子选项写进程序的 Analyzers 选项。"""

    explicit = dict(plan.analyzers)
    target_names = sorted(set().union(*PROFILES.values(), _GIANT_FAST_EXTRA_DISABLED) | set(explicit))
    restore_names = [name for name in target_names if name not in explicit]
    plan_sub_options = dict(plan.sub_options)
    restore_sub_options = (
        sorted(set().union(*(opts.keys() for opts in PROFILE_SUB_OPTIONS.values())) - set(plan_sub_options))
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
            elif manager is not None and (analyzer := manager.getAnalyzer(name)) is not None:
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
    label = f"{plan.label}+partial" if partial and not plan.label.endswith("+partial") else plan.label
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
    return properties.createVoidPropertyMap(_RESOLVED_MAP) if (existing is None and create) else existing


def run_analyzer(
    program: Any,
    name: str,
    body: Any | None,
    monitor: Any,
    *,
    persist: Callable[[], None] | None = None,
    after: Callable[[Any], None] | None = None,
    mirror_bin_path: Any | None = None,
    xref_cache_path: Any | None = None,
    threads: int | None = None,
) -> str:
    """在 ``body`` 上直接调用分析器的 added()；body 为 None 表示整个已加载的内存。返回其日志。

    对小端 ARM64 程序全量运行 ``Basic Constant Reference Analyzer``（``body is None``）时，
    若 ``Arm64ParallelConstRefEngine`` 与只读内存镜像路径齐备，则直接构建 ``.mcp_xrefs.bin``，
    避免落入 Ghidra 缓慢的单线程/无上限符号传播分析器。
    """

    if (
        name == BASIC_CONSTANT_REFERENCE_ANALYZER
        and body is None
        and mirror_bin_path is not None
        and xref_cache_path is not None
        and is_arm64_parallel_const_ref_supported(program)
    ):
        mirror_path = Path(mirror_bin_path)
        meta_path = memory_cache._meta_path_for(mirror_path)
        if mirror_path.is_file() and meta_path.is_file():
            effective_threads = (
                max(1, int(threads))
                if threads is not None
                else max(1, min(os.cpu_count() or 1, 8))
            )
            counts = run_parallel_const_refs(
                program,
                mirror_path,
                meta_path,
                Path(xref_cache_path),
                effective_threads,
                monitor,
            )
            if counts is not None:
                if after is not None:
                    after(program)
                if persist is not None:
                    persist()
                return (
                    f"Arm64ParallelConstRefEngine: built {Path(xref_cache_path).name} "
                    f"(unique_targets={counts['unique_targets']}, "
                    f"total_edges={counts['total_edges']}); "
                    f"skipped slow Ghidra {name}"
                )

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
    _resolved_map(program, create=True).add(entry)


def mark_objc_messages_resolved(program: Any) -> None:
    program.getOptions(_STATE_OPTIONS).setString("objc_messages", OBJC_RESOLVED)


def objc_messages_resolved_for(program: Any, function: Any) -> bool:
    state = read_state(program)["objc_messages"]
    if state == OBJC_RESOLVED:
        return True
    if state != OBJC_PENDING:
        return False
    resolved = _resolved_map(program, create=False)
    return resolved is not None and bool(resolved.hasProperty(function.getEntryPoint()))


def objc_resolution_available(program: Any) -> bool:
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
    run_analyzer(
        program,
        OBJC_MESSAGE_ANALYZER,
        function.getBody(),
        monitor,
        persist=persist,
        after=lambda target: remember_objc_resolved(target, entry),
    )
    return True


def _fast_flow_helper() -> Any | None:
    try:
        from ghidra.mcp import FastFlowHelper
        return FastFlowHelper
    except ImportError:
        return None


def run_fast_premark_noreturn(program: Any, monitor: Any) -> int | None:
    helper = _fast_flow_helper()
    return None if helper is None else int(helper.premarkNoReturn(program, monitor))


def run_fast_tail_calls(program: Any, monitor: Any, *, threads: int = 1) -> dict[str, int]:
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
        return Arm64ParallelConstRefEngine
    except ImportError:
        return None


def run_parallel_const_refs(
    program: Any,
    mirror_bin_path: Any,
    mirror_meta_path: Any,
    output_xrefs_path: Any,
    threads: int,
    monitor: Any,
) -> dict[str, int] | None:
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
        return Arm64ObjcParallelResolver
    except ImportError:
        return None


def _extract_objc_resolver_stats(raw: Any) -> dict[str, int | bool] | None:
    if raw is None:
        return None
    get_fn = getattr(raw, "get", None)
    if callable(get_fn):
        stats: dict[str, int | bool] = {
            "resolved_calls": 0 if (v := get_fn("resolved_calls")) is None else int(v),
            "scanned_functions": 0 if (v := get_fn("scanned_functions")) is None else int(v),
        }
        if (applicable := get_fn("applicable")) is not None:
            stats["applicable"] = bool(applicable)
        if (skipped := get_fn("skipped_large_functions")) is not None:
            stats["skipped_large_functions"] = int(skipped)
        return stats
    return {"resolved_calls": int(raw[0]), "scanned_functions": int(raw[1])}


def run_parallel_objc_resolver(
    program: Any, threads: int, monitor: Any
) -> dict[str, int | bool] | None:
    resolver = _parallel_objc_resolver()
    if resolver is None:
        return None
    effective_threads = max(1, int(threads))
    resolve_with_stats = getattr(resolver, "resolveWithStats", None)
    raw = (
        resolve_with_stats(program, effective_threads, monitor)
        if callable(resolve_with_stats)
        else resolver.resolve(program, effective_threads, monitor)
    )
    return _extract_objc_resolver_stats(raw)


def swift_symbol_names(program: Any) -> list[str]:
    from ghidra.program.model.symbol import SymbolUtilities

    return [
        str(SymbolUtilities.getCleanSymbolName(name, symbol.getAddress()))
        for symbol in program.getSymbolTable().getAllSymbols(True)
        if (name := str(symbol.getName())).startswith(_SWIFT_PREFIXES)
    ]


@contextmanager
def swift_symbols_preloaded(program: Any) -> Iterator[list[str]]:
    """分析前用一个 swift-demangle 进程还原全部 Swift 符号，交给打过补丁的 SwiftNativeDemangler。"""

    notes: list[str] = []
    try:
        from ghidra.app.util.demangler.swift import SwiftDemangler, SwiftNativeDemangler
    except ImportError:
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
