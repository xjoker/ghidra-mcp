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
from time import monotonic
from typing import Any

from . import swift_demangler
from .transaction import program_transaction

OBJC_MESSAGE_ANALYZER = "Objective-C Message Analyzer"
DECOMPILER_SWITCH_ANALYZER = "Decompiler Switch Analysis"
CALL_FIXUP_ANALYZER = "Call-Fixup Installer"
BASIC_CONSTANT_REFERENCE_ANALYZER = "Basic Constant Reference Analyzer"
CREATE_ADDRESS_TABLES_ANALYZER = "Create Address Tables"
STACK_ANALYZER = "Stack"
SWIFT_DEMANGLER = "Demangler Swift"
# 与 Ghidra SwiftDemangler.isSwiftMangledSymbol 的前缀一致。
_SWIFT_PREFIXES = ("$S", "$s", "_$S", "_$s", "_T")
DEFAULT_PROFILE = "fast"
# 档位 -> 该档位关闭的分析器；其余分析器保持 Ghidra 默认。
PROFILES: Mapping[str, frozenset[str]] = {
    "fast": frozenset(
        {
            OBJC_MESSAGE_ANALYZER,
            DECOMPILER_SWITCH_ANALYZER,
            CALL_FIXUP_ANALYZER,
            BASIC_CONSTANT_REFERENCE_ANALYZER,
            CREATE_ADDRESS_TABLES_ANALYZER,
            STACK_ANALYZER,
        }
    ),
    "full": frozenset(),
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


def plan_for_profile(
    profile: str,
    overrides: Mapping[str, bool] | None,
    known_analyzers: Iterable[str],
) -> AnalysisPlan:
    if profile not in PROFILES:
        raise AnalyzerSelectionError(f"profile 必须是 {' 或 '.join(sorted(PROFILES))}")
    known = tuple(known_analyzers)
    effective = {name: False for name in sorted(PROFILES[profile])}
    for name, enabled in (overrides or {}).items():
        effective[require_analyzer(name, known)] = bool(enabled)
    label = profile if not overrides else f"{profile}+overrides"
    return AnalysisPlan(label, profile, tuple(sorted(effective.items())))


def plan_for_analyzer(name: str, known_analyzers: Iterable[str]) -> AnalysisPlan:
    return AnalysisPlan(f"analyzer:{name}", None, only=require_analyzer(name, known_analyzers))


def covers(recorded: str | None, requested: str) -> bool:
    """已记录的分析档位是否已满足请求：完全相同，或已做过更全的 full。"""

    if recorded is None:
        return False
    base = recorded.split("+", 1)[0]
    return base == requested or base == "full"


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


def apply_plan(program: Any, plan: AnalysisPlan) -> None:
    """把档位的分析器开关写进程序的 Analyzers 选项，随后 Ghidra 的 initializeOptions 会读取它们。"""

    if not plan.analyzers:
        return
    options = program.getOptions(_ANALYZER_OPTIONS)
    with program_transaction(program, "Apply analysis profile"):
        for name, enabled in plan.analyzers:
            options.setBoolean(name, enabled)


def record_plan(program: Any, plan: AnalysisPlan) -> None:
    """持久化“按哪个档位分析过”，以及 Objective-C 消息是否仍待按需解析。"""

    if plan.profile is None:
        return
    state = program.getOptions(_STATE_OPTIONS)
    overrides = {
        name: enabled for name, enabled in plan.analyzers if name not in PROFILES[plan.profile]
    }
    with program_transaction(program, "Record analysis profile"):
        state.setString("analysis_profile", plan.label)
        state.setString("analysis_overrides", json.dumps(overrides, sort_keys=True))
        state.setString(
            "objc_messages", OBJC_PENDING if plan.defers_objc_messages else OBJC_RESOLVED
        )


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
