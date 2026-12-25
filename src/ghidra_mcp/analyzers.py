"""自动分析的档位表、分析器选择，以及按需运行单个 Ghidra 分析器。"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from difflib import get_close_matches
import importlib
import json
import os
from pathlib import Path
import re
from time import monotonic
from typing import Any, Literal

from . import memory_cache, swift_demangler
from .transaction import program_transaction

OBJC_MESSAGE_ANALYZER, DECOMPILER_SWITCH_ANALYZER = "Objective-C Message Analyzer", "Decompiler Switch Analysis"
DECOMPILER_SWITCH_ONE_TIME_ANALYZER = "Decompiler Switch Analysis - One Time"
CALL_FIXUP_ANALYZER, BASIC_CONSTANT_REFERENCE_ANALYZER = "Call-Fixup Installer", "Basic Constant Reference Analyzer"
CREATE_ADDRESS_TABLES_ANALYZER, STACK_ANALYZER, SHARED_RETURN_CALLS_ANALYZER = "Create Address Tables", "Stack", "Shared Return Calls"
NON_RETURNING_FUNCTIONS_DISCOVERED_ANALYZER, NON_RETURNING_FUNCTIONS_KNOWN_ANALYZER = "Non-Returning Functions - Discovered", "Non-Returning Functions - Known"
EMBEDDED_MEDIA_ANALYZER, APPLY_DATA_ARCHIVES_ANALYZER = "Embedded Media", "Apply Data Archives"
CONDENSE_FILLER_BYTES_ANALYZER, REFERENCE_ANALYZER, SWIFT_DEMANGLER = "Condense Filler Bytes", "Reference", "Demangler Swift"

_SWIFT_PREFIXES, DEFAULT_PROFILE, LARGE_BINARY_THRESHOLD_BYTES = ("$S", "$s", "_$S", "_$s", "_T"), "fast", 50 * 1024 * 1024
_PE_FORMAT_RE, _ELF_FORMAT_RE = re.compile(r"\bpe\b"), re.compile(r"\belf\b")
_FAST_DISABLED = frozenset({
    OBJC_MESSAGE_ANALYZER, DECOMPILER_SWITCH_ANALYZER, CALL_FIXUP_ANALYZER, BASIC_CONSTANT_REFERENCE_ANALYZER,
    CREATE_ADDRESS_TABLES_ANALYZER, STACK_ANALYZER, SHARED_RETURN_CALLS_ANALYZER, NON_RETURNING_FUNCTIONS_DISCOVERED_ANALYZER,
})
PROFILES: Mapping[str, frozenset[str]] = {"turbo": _FAST_DISABLED | {REFERENCE_ANALYZER}, "fast": _FAST_DISABLED, "full": frozenset()}
_PROFILE_RANK: Mapping[str, int] = {"turbo": 0, "fast": 1, "full": 2}
_FAST_PE_DISABLED = frozenset({
    OBJC_MESSAGE_ANALYZER, CREATE_ADDRESS_TABLES_ANALYZER, SHARED_RETURN_CALLS_ANALYZER,
    BASIC_CONSTANT_REFERENCE_ANALYZER, DECOMPILER_SWITCH_ANALYZER,
})
_FAST_ELF_DISABLED = _FAST_PE_DISABLED | {CALL_FIXUP_ANALYZER}
_GIANT_FAST_EXTRA_DISABLED = frozenset({EMBEDDED_MEDIA_ANALYZER, APPLY_DATA_ARCHIVES_ANALYZER, CONDENSE_FILLER_BYTES_ANALYZER})
_FAST_SUB_OPTIONS: Mapping[str, object] = {f"{NON_RETURNING_FUNCTIONS_KNOWN_ANALYZER}.Repair Flow Damage": False, f"{NON_RETURNING_FUNCTIONS_KNOWN_ANALYZER}.Create Analysis Bookmarks": False}
PROFILE_SUB_OPTIONS: Mapping[str, Mapping[str, object]] = {"turbo": _FAST_SUB_OPTIONS, "fast": _FAST_SUB_OPTIONS, "full": {f"{DECOMPILER_SWITCH_ANALYZER}.Analysis Decompiler Timeout (sec)": 5}}
_TURBO_FORMATS = frozenset({"macho", "elf", "pe"})
_STATE_OPTIONS, _ANALYZER_OPTIONS, _RESOLVED_MAP, OBJC_PENDING, OBJC_RESOLVED = "ghidra-mcp", "Analyzers", "ghidra-mcp.objc_messages_resolved", "pending", "resolved"

class AnalyzerSelectionError(ValueError): ...

@dataclass(frozen=True, slots=True)
class AnalysisPlan:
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
        return self.only == SWIFT_DEMANGLER if self.only is not None else dict(self.analyzers).get(SWIFT_DEMANGLER, True)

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
    format_kind: Literal["pe", "elf", "macho", "other"]
    code_bytes: int | None = None
    language_id: str | None = None

def _large_binary_threshold_bytes() -> int:
    if raw := os.environ.get("GHIDRA_MCP_LARGE_BINARY_MB", "").strip():
        with suppress(ValueError):
            if (mb := float(raw)) > 0:
                return int(mb * 1024 * 1024)
    return LARGE_BINARY_THRESHOLD_BYTES

def executable_code_bytes(program: Any) -> int | None:
    if not callable(get_mem := getattr(program, "getMemory", None) if program is not None else None):
        return None
    try:
        mem = get_mem()
        return sum(int(b.getSize()) for b in get_blks() if b.isInitialized() and b.isExecute()) if callable(get_blks := getattr(mem, "getBlocks", None) if mem is not None else None) else None
    except Exception:
        return None

def _safe_str_attr(obj: Any, method_name: str) -> str | None:
    if not callable(fn := getattr(obj, method_name, None)):
        return None
    try:
        return None if (raw := fn()) is None else str(raw)
    except Exception:
        return None

def detect_program_traits(program: Any) -> ProgramTraits:
    fl = (_safe_str_attr(program, "getExecutableFormat") or "").lower()
    fmt: Literal["pe", "elf", "macho", "other"] = "macho" if ("mach-o" in fl or "macho" in fl) else ("elf" if _ELF_FORMAT_RE.search(fl) else ("pe" if ("portable executable" in fl or _PE_FORMAT_RE.search(fl)) else "other"))
    return ProgramTraits(fmt, executable_code_bytes(program), _safe_str_attr(program, "getLanguageID"))

def fast_disabled_analyzers(traits: ProgramTraits | None) -> frozenset[str]:
    if traits is None or traits.format_kind == "macho" or (traits.code_bytes is not None and traits.code_bytes >= _large_binary_threshold_bytes()):
        return PROFILES["fast"]
    return _FAST_PE_DISABLED if traits.format_kind == "pe" else (_FAST_ELF_DISABLED if traits.format_kind == "elf" else PROFILES["fast"])

def _is_aarch64_le(language_id: str | None) -> bool:
    return bool(language_id) and len(parts := language_id.upper().split(":")) >= 2 and parts[0] == "AARCH64" and parts[1] == "LE"
def is_arm64_program(program: Any) -> bool:
    return _is_aarch64_le(_safe_str_attr(program, "getLanguageID"))
def is_arm64_parallel_const_ref_supported(program: Any) -> bool:
    return _parallel_const_ref_engine() is not None and is_arm64_program(program)

def turbo_supported(traits: ProgramTraits | None) -> bool:
    if traits is None or traits.format_kind not in _TURBO_FORMATS or not _is_aarch64_le(traits.language_id) or _parallel_const_ref_engine() is None or _fast_flow_helper() is None:
        return False
    return _parallel_objc_resolver() is not None if traits.format_kind == "macho" else True

def plan_for_profile(profile: str, overrides: Mapping[str, bool] | None, known_analyzers: Iterable[str] | None = None, *, traits: ProgramTraits | None = None) -> AnalysisPlan:
    if profile not in PROFILES:
        raise AnalyzerSelectionError(f"profile 必须是 {' 或 '.join(sorted(PROFILES))}")
    known = () if known_analyzers is None else tuple(known_analyzers)
    eff = "fast" if (profile == "turbo" and not turbo_supported(traits)) else profile
    is_giant = traits is not None and traits.code_bytes is not None and traits.code_bytes >= _large_binary_threshold_bytes()
    disabled = PROFILES["turbo"] if eff == "turbo" else (fast_disabled_analyzers(traits) if (eff == "fast" and traits is not None) else (frozenset({DECOMPILER_SWITCH_ANALYZER, DECOMPILER_SWITCH_ONE_TIME_ANALYZER}) if (eff == "full" and is_giant) else PROFILES[eff]))
    if eff in ("turbo", "fast") and is_giant:
        disabled = disabled | (_GIANT_FAST_EXTRA_DISABLED if known_analyzers is None else (_GIANT_FAST_EXTRA_DISABLED & set(known)))
    effective = {name: False for name in sorted(disabled)}
    for name, enabled in (overrides or {}).items():
        effective[require_analyzer(name, known)] = bool(enabled)
    sub_opts = dict(PROFILE_SUB_OPTIONS.get(eff, {}))
    if eff == "fast" and traits is not None and effective.get(DECOMPILER_SWITCH_ANALYZER, True):
        sub_opts[f"{DECOMPILER_SWITCH_ANALYZER}.Analysis Decompiler Timeout (sec)"] = 5
    return AnalysisPlan(eff if not overrides else f"{eff}+overrides", eff, tuple(sorted(effective.items())), sub_options=tuple(sorted(sub_opts.items())))

def plan_for_analyzer(name: str, known_analyzers: Iterable[str]) -> AnalysisPlan:
    return AnalysisPlan(f"analyzer:{name}", None, only=require_analyzer(name, known_analyzers))

def covers(recorded: str | None, requested: str) -> bool:
    if recorded is None:
        return False
    base, *tags = recorded.split("+")
    if "partial" in tags:
        return False
    if base == requested:
        return True
    if "overrides" in tags:
        return False
    return (r1 := _PROFILE_RANK.get(base)) is not None and (r2 := _PROFILE_RANK.get(requested)) is not None and r1 >= r2

def _manager(program: Any) -> Any:
    from ghidra.app.plugin.core.analysis import AutoAnalysisManager
    return AutoAnalysisManager.getAnalysisManager(program)

def analyzer_names(program: Any) -> list[str]:
    mgr, opts = _manager(program), program.getOptions(_ANALYZER_OPTIONS)
    return sorted(str(n) for n in opts.getOptionNames() if mgr.getAnalyzer(str(n)) is not None)

def list_analyzers(program: Any) -> list[dict[str, object]]:
    mgr, opts = _manager(program), program.getOptions(_ANALYZER_OPTIONS)
    return [{"name": n, "enabled": bool(opts.getBoolean(n, a.getDefaultEnablement(program))), "description": str(a.getDescription())} for n in analyzer_names(program) if (a := mgr.getAnalyzer(n)) is not None]

def apply_plan(program: Any, plan: AnalysisPlan) -> None:
    explicit = dict(plan.analyzers)
    targets = sorted(set().union(*PROFILES.values(), _GIANT_FAST_EXTRA_DISABLED) | set(explicit))
    restore = [n for n in targets if n not in explicit]
    restore_sub = sorted(set().union(*(o.keys() for o in PROFILE_SUB_OPTIONS.values())) - set(dict(plan.sub_options))) if plan.profile is not None else []
    if not targets and not plan.sub_options and not restore_sub:
        return
    mgr, opts = (_manager(program) if restore else None), program.getOptions(_ANALYZER_OPTIONS)
    existing = {str(n) for n in get_names()} if callable(get_names := getattr(opts, "getOptionNames", None)) else set()
    restore_default = getattr(opts, "restoreDefaultValue", None)
    with program_transaction(program, "Apply analysis profile"):
        for name in targets:
            if name in explicit:
                opts.setBoolean(name, explicit[name])
            elif mgr is not None and (a := mgr.getAnalyzer(name)) is not None:
                opts.setBoolean(name, bool(a.getDefaultEnablement(program)))
        for opt_name, val in plan.sub_options:
            if opt_name in existing:
                if isinstance(val, bool):
                    opts.setBoolean(opt_name, val)
                elif isinstance(val, int):
                    opts.setInt(opt_name, val)
                elif isinstance(val, str):
                    opts.setString(opt_name, val)
        if callable(restore_default):
            for opt_name in restore_sub:
                if opt_name in existing:
                    restore_default(opt_name)

def record_plan(program: Any, plan: AnalysisPlan, *, partial: bool = False) -> None:
    if plan.profile is None:
        return
    state = program.getOptions(_STATE_OPTIONS)
    overrides = {n: en for n, en in plan.analyzers if n not in PROFILES[plan.profile] and not (plan.profile in ("fast", "turbo") and n in _GIANT_FAST_EXTRA_DISABLED and en is False)}
    label = f"{plan.label}+partial" if partial and not plan.label.endswith("+partial") else plan.label
    objc_ok = False
    if plan.defers_objc_messages:
        with suppress(ImportError):
            objc_ok = (a := _manager(program).getAnalyzer(OBJC_MESSAGE_ANALYZER)) is not None and bool(a.canAnalyze(program))
    with program_transaction(program, "Record analysis profile"):
        state.setString("analysis_profile", label)
        state.setString("analysis_overrides", json.dumps(overrides, sort_keys=True))
        state.setString("objc_messages", OBJC_PENDING if objc_ok else OBJC_RESOLVED)

def read_state(program: Any) -> dict[str, str | None]:
    state = program.getOptions(_STATE_OPTIONS)
    return {k: (None if (v := state.getString(k, None)) is None else str(v)) for k in ("analysis_profile", "objc_messages")}

def _resolved_map(program: Any, *, create: bool) -> Any:
    props = program.getUsrPropertyManager()
    ex = props.getVoidPropertyMap(_RESOLVED_MAP)
    return props.createVoidPropertyMap(_RESOLVED_MAP) if (ex is None and create) else ex

def run_analyzer(
    program: Any, name: str, body: Any | None, monitor: Any, *,
    persist: Callable[[], None] | None = None, after: Callable[[Any], None] | None = None,
    mirror_bin_path: Any | None = None, xref_cache_path: Any | None = None, threads: int | None = None,
) -> str:
    if name == BASIC_CONSTANT_REFERENCE_ANALYZER and body is None and mirror_bin_path is not None and xref_cache_path is not None and is_arm64_parallel_const_ref_supported(program):
        mp, meta_p = Path(mirror_bin_path), memory_cache._meta_path_for(Path(mirror_bin_path))
        if mp.is_file() and meta_p.is_file():
            eff_t = max(1, int(threads)) if threads is not None else max(1, min(os.cpu_count() or 1, 8))
            if (counts := run_parallel_const_refs(program, mp, meta_p, Path(xref_cache_path), eff_t, monitor)) is not None:
                if after is not None:
                    after(program)
                if persist is not None:
                    persist()
                return f"Arm64ParallelConstRefEngine: built {Path(xref_cache_path).name} (unique_targets={counts['unique_targets']}, total_edges={counts['total_edges']}); skipped slow Ghidra {name}"
    from ghidra.app.util.importer import MessageLog
    mgr = _manager(program)
    if (analyzer := mgr.getAnalyzer(name)) is None:
        raise AnalyzerSelectionError(f"未知分析器 {name!r}")
    if not analyzer.canAnalyze(program):
        raise AnalyzerSelectionError(f"分析器 {name!r} 不适用于该程序")
    targets, log = (body if body is not None else program.getMemory().getLoadedAndInitializedAddressSet()), MessageLog()
    mgr.initializeOptions()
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
    if (state := read_state(program)["objc_messages"]) == OBJC_RESOLVED:
        return True
    return state == OBJC_PENDING and (resolved := _resolved_map(program, create=False)) is not None and bool(resolved.hasProperty(function.getEntryPoint()))

def objc_resolution_available(program: Any) -> bool:
    return read_state(program)["objc_messages"] == OBJC_PENDING and (a := _manager(program).getAnalyzer(OBJC_MESSAGE_ANALYZER)) is not None and bool(a.canAnalyze(program))

def resolve_objc_messages(program: Any, function: Any, monitor: Any, *, persist: Callable[[], None] | None = None) -> bool:
    if objc_messages_resolved_for(program, function):
        return True
    if not objc_resolution_available(program):
        return False
    entry = function.getEntryPoint()
    run_analyzer(program, OBJC_MESSAGE_ANALYZER, function.getBody(), monitor, persist=persist, after=lambda t: remember_objc_resolved(t, entry))
    return True

def _load_mcp_java_class(class_name: str) -> Any | None:
    try:
        return getattr(importlib.import_module("ghidra.mcp"), class_name)
    except (ImportError, AttributeError):
        return None
def _fast_flow_helper() -> Any | None:
    return _load_mcp_java_class("FastFlowHelper")
def _parallel_const_ref_engine() -> Any | None:
    return _load_mcp_java_class("Arm64ParallelConstRefEngine")
def _parallel_objc_resolver() -> Any | None:
    return _load_mcp_java_class("Arm64ObjcParallelResolver")
def run_fast_premark_noreturn(program: Any, monitor: Any) -> int | None:
    return None if (h := _fast_flow_helper()) is None else int(h.premarkNoReturn(program, monitor))

def run_fast_tail_calls(program: Any, monitor: Any, *, threads: int = 1) -> dict[str, int]:
    if (helper := _fast_flow_helper()) is None:
        return {}
    if (eff := max(1, int(threads))) > 1:
        try:
            counts = helper.applyFastTailCalls(program, eff, monitor)
        except TypeError:
            counts = helper.applyFastTailCalls(program, monitor)
    else:
        counts = helper.applyFastTailCalls(program, monitor)
    return {"marked": int(counts[0]), "scanned": int(counts[1])}

def run_parallel_const_refs(program: Any, mirror_bin_path: Any, mirror_meta_path: Any, output_xrefs_path: Any, threads: int, monitor: Any) -> dict[str, int] | None:
    if (engine := _parallel_const_ref_engine()) is None:
        return None
    counts = engine.buildXrefCache(program, str(mirror_bin_path), str(mirror_meta_path), str(output_xrefs_path), max(1, int(threads)), monitor)
    return {"unique_targets": int(counts[0]), "total_edges": int(counts[1])}

def run_parallel_objc_resolver(program: Any, threads: int, monitor: Any) -> dict[str, int | bool] | None:
    if (resolver := _parallel_objc_resolver()) is None:
        return None
    eff, fn = max(1, int(threads)), getattr(resolver, "resolveWithStats", None)
    if (raw := (fn(program, eff, monitor) if callable(fn) else resolver.resolve(program, eff, monitor))) is None:
        return None
    if callable(get_fn := getattr(raw, "get", None)):
        stats: dict[str, int | bool] = {"resolved_calls": 0 if (v := get_fn("resolved_calls")) is None else int(v), "scanned_functions": 0 if (v := get_fn("scanned_functions")) is None else int(v)}
        if (applicable := get_fn("applicable")) is not None:
            stats["applicable"] = bool(applicable)
        if (skipped := get_fn("skipped_large_functions")) is not None:
            stats["skipped_large_functions"] = int(skipped)
        return stats
    return {"resolved_calls": int(raw[0]), "scanned_functions": int(raw[1])}

def swift_symbol_names(program: Any) -> list[str]:
    from ghidra.program.model.symbol import SymbolUtilities
    return [str(SymbolUtilities.getCleanSymbolName(n, sym.getAddress())) for sym in program.getSymbolTable().getAllSymbols(True) if (n := str(sym.getName())).startswith(_SWIFT_PREFIXES)]

@contextmanager
def swift_symbols_preloaded(program: Any) -> Iterator[list[str]]:
    notes: list[str] = []
    try:
        from ghidra.app.util.demangler.swift import SwiftDemangler, SwiftNativeDemangler
    except ImportError:
        yield notes
        return
    if not hasattr(SwiftNativeDemangler, "preload") or not swift_demangler.demangler_available() or not SwiftDemangler().canDemangle(program):
        yield notes
        return
    from java.util import HashMap
    started = monotonic()
    try:
        outputs = swift_demangler.expand_many(swift_symbol_names(program))
    except swift_demangler.SwiftDemanglerError as error:
        outputs = {}
        notes.append(f"Swift 批量还原未生效，改为逐个调用：{error}")
    elapsed, preloaded = monotonic() - started, HashMap()
    for name, output in outputs.items():
        preloaded.put(name, output)
    before = SwiftNativeDemangler.stats()
    SwiftNativeDemangler.preload(preloaded)
    try:
        yield notes
    finally:
        SwiftNativeDemangler.forget(preloaded.keySet())
        after = SwiftNativeDemangler.stats()
        notes.append(f"Swift 批量还原：{len(outputs)} 个名字用 {elapsed:.1f} 秒一次还原；分析期间命中 {after[0] - before[0]} 次，另启动 {after[1] - before[1]} 个 swift-demangle 进程")
