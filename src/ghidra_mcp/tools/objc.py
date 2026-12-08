"""Objective-C 调用关系：谁发送了某个选择子，以及谁实现了它。"""

from typing import Any

from mcp.types import ToolAnnotations

from .. import analyzers
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from ..search_index import (
    has_objc_selector_impls,
    query_objc_selector_impls,
    save_objc_selector_impls,
)
from .binary import _load_objc_metadata, _require_macho
from .navigation import ToolInputError

_READ_ONLY = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)
_STUB_SIZE = 32  # __objc_stubs 中每个 objc_msgSend$<selector> 桩的字节数
_MAX_SELECTOR_CHARS = 256
_MAX_MATCHES = 64


# ---- Java 访问：保持在薄函数里，便于在没有 JVM 的测试中替换 ------------------------------------


def _blocks_named(program: Any, suffix: str) -> list[Any]:
    return [block for block in program.getMemory().getBlocks() if str(block.getName()) == suffix]


def _find_bytes(workspace: ProgramWorkspace, program: Any, block: Any, pattern: bytes) -> list[Any]:
    """返回 block 内每一处 pattern 的起始地址。"""
    from ghidra.util.task import TaskMonitor
    from jpype import JArray, JByte

    memory = program.getMemory()
    needle = JArray(JByte)([value - 256 if value > 127 else value for value in pattern])
    found = []
    cursor, end = block.getStart(), block.getEnd()
    while cursor is not None and cursor.compareTo(end) <= 0:
        match = memory.findBytes(cursor, end, needle, None, True, TaskMonitor.DUMMY)
        if match is None:
            break
        found.append(match)
        cursor = match.add(1)
    return found


def _selector_strings(workspace: ProgramWorkspace, program: Any, selector: str) -> list[Any]:
    needle = selector.encode() + b"\x00"
    memory = program.getMemory()
    matches = []
    for block in _blocks_named(program, "__objc_methname"):
        for address in _find_bytes(workspace, program, block, needle):
            at_start = address.equals(block.getStart())
            if at_start or int(memory.getByte(address.subtract(1))) == 0:
                matches.append(address)
    return matches


def _selref_slots(workspace: ProgramWorkspace, program: Any, strings: list[Any]) -> list[Any]:
    pointer_size = int(program.getDefaultPointerSize())
    slots = []
    for string_address in strings:
        pointer = int(string_address.getOffset()).to_bytes(pointer_size, "little")
        for block in _blocks_named(program, "__objc_selrefs"):
            slots.extend(
                match
                for match in _find_bytes(workspace, program, block, pointer)
                if int(match.getOffset()) % pointer_size == 0
            )
    return slots


# ---- 引用到调用点 -----------------------------------------------------------------------------


def _function_info(program: Any, address: Any) -> dict[str, object]:
    function = program.getFunctionManager().getFunctionContaining(address)
    return {
        "function": None if function is None else str(function.getName()),
        "function_entry": None if function is None else str(function.getEntryPoint()),
    }


def _stub_entry(program: Any, address: Any) -> Any | None:
    """address 若落在 __objc_stubs 内，返回所在桩的入口地址。"""
    block = program.getMemory().getBlock(address)
    if block is None or str(block.getName()) != "__objc_stubs":
        return None
    function = program.getFunctionManager().getFunctionContaining(address)
    if function is not None:
        return function.getEntryPoint()
    start = block.getStart()
    index = int(address.subtract(start)) // _STUB_SIZE
    return start.add(index * _STUB_SIZE)


def _is_executable_address(program: Any, address: Any) -> bool:
    """判断引用来源是否位于可执行代码段；若缺少内存块与指令信息则默认视为可执行。"""
    get_memory = getattr(program, "getMemory", None)
    memory = get_memory() if callable(get_memory) else None
    get_block = getattr(memory, "getBlock", None)
    if callable(get_block):
        block = get_block(address)
        if block is not None:
            is_execute = getattr(block, "isExecute", None)
            if callable(is_execute):
                return bool(is_execute())
    get_listing = getattr(program, "getListing", None)
    listing = get_listing() if callable(get_listing) else None
    get_instruction = getattr(listing, "getInstructionContaining", None)
    if callable(get_instruction):
        return get_instruction(address) is not None
    return True


def _sort_refs(refs: dict[str, dict[str, object]]) -> list[dict[str, object]]:
    return sorted(refs.values(), key=lambda site: int(str(site["address"]).split("::")[-1], 16))


def _call_sites(
    program: Any, slots: list[Any]
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    references = program.getReferenceManager()
    sites: dict[str, dict[str, object]] = {}
    data_refs: dict[str, dict[str, object]] = {}
    for slot in slots:
        for reference in references.getReferencesTo(slot):
            origin = reference.getFromAddress()
            stub = _stub_entry(program, origin)
            if stub is None:
                target = sites if _is_executable_address(program, origin) else data_refs
                target.setdefault(
                    str(origin),
                    {"address": str(origin), "via": "selref"} | _function_info(program, origin),
                )
                continue
            for call in references.getReferencesTo(stub):
                caller = call.getFromAddress()
                target = sites if _is_executable_address(program, caller) else data_refs
                target.setdefault(
                    str(caller),
                    {"address": str(caller), "via": "objc_msgSend$ stub", "stub": str(stub)}
                    | _function_info(program, caller),
                )
    return _sort_refs(sites), _sort_refs(data_refs)


def _build_implementation_index(metadata: Any) -> dict[str, tuple[dict[str, object], ...]]:
    """一次性构建 selector -> 实现列表的纯 Python 倒排索引，避免每次 objc_xrefs 跨 JNI 扫全表。"""

    grouped: dict[str, list[dict[str, object]]] = {}

    def collect(owner: str, kind: str, method_list: Any, category: str | None = None) -> None:
        for method in [] if method_list is None else method_list.getMethods():
            sel = str(method.getName())
            entry: dict[str, object] = {
                "class": owner,
                "kind": kind,
                "address": hex(int(method.getImplementation())),
            }
            if category is not None:
                entry["category"] = category
            grouped.setdefault(sel, []).append(entry)

    for cls in metadata.getClasses():
        data = cls.getData()
        if data is None:
            continue
        owner = str(data.getName())
        collect(owner, "instance", data.getBaseMethods())
        meta = cls.getISA()
        meta_data = None if meta is None else meta.getData()
        collect(owner, "class", None if meta_data is None else meta_data.getBaseMethods())
    for category in metadata.getCategories():
        target = category.getCls()
        target_data = None if target is None else target.getData()
        owner = "" if target_data is None else str(target_data.getName())
        name = str(category.getName())
        collect(owner, "instance", category.getInstanceMethods(), name)
        collect(owner, "class", category.getClassMethods(), name)
    return {sel: tuple(items) for sel, items in grouped.items()}


def _implementations(metadata: Any, selector: str) -> list[dict[str, object]]:
    return list(_build_implementation_index(metadata).get(selector, ()))


def register_objc_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def objc_xrefs(program_id: str, selector: str, limit: int = 100) -> dict[str, object]:
        if not selector or len(selector) > _MAX_SELECTOR_CHARS or "\x00" in selector:
            raise ToolInputError(f"selector 必须是 1 到 {_MAX_SELECTOR_CHARS} 个字符的选择子")
        if not 1 <= limit <= 1000:
            raise ToolInputError("limit 必须在 1 到 1000 之间")
        program = workspace.get(program_id).getCurrentProgram()
        _require_macho(program, "objc_xrefs")
        strings = _selector_strings(workspace, program, selector)
        slots = _selref_slots(workspace, program, strings)
        sites, data_refs = _call_sites(program, slots)
        path_fn = getattr(workspace, "search_index_path", None)
        lock_fn = getattr(workspace, "search_index_lock", None)
        db_path = path_fn(program_id) if callable(path_fn) else None
        implementations_truncated = False

        if db_path is not None and has_objc_selector_impls(db_path):
            disk_budget = getattr(workspace, "disk_cache_budget", None)
            if disk_budget is not None:
                disk_budget.touch(db_path)
            implementations, implementations_truncated = query_objc_selector_impls(
                db_path, selector, limit=limit
            )
        else:
            cached_artifact = getattr(workspace, "cached_artifact", None)
            if callable(cached_artifact):

                def _load_impl_index() -> dict[str, tuple[dict[str, object], ...]]:
                    metadata = _load_objc_metadata(workspace, program)
                    try:
                        grouped = _build_implementation_index(metadata)
                    finally:
                        metadata.close()
                    if db_path is not None and callable(lock_fn):
                        try:
                            with lock_fn(program_id):
                                if not has_objc_selector_impls(db_path):
                                    save_objc_selector_impls(db_path, grouped)
                        except Exception:
                            pass
                    return grouped

                all_impls = cached_artifact(program_id, "objc_selector_impls", _load_impl_index).get(
                    selector, ()
                )
                implementations = list(all_impls[:limit])
                implementations_truncated = len(all_impls) > limit
            else:
                metadata = _load_objc_metadata(workspace, program)
                try:
                    all_impls = _implementations(metadata, selector)
                finally:
                    metadata.close()
                implementations = all_impls[:limit]
                implementations_truncated = len(all_impls) > limit
        result: dict[str, object] = {
            "selector": selector,
            "selector_known": bool(strings),
            "selrefs": [str(slot) for slot in slots[:_MAX_MATCHES]],
            "selrefs_truncated": len(slots) > _MAX_MATCHES,
            "call_sites": sites[:limit],
            "call_sites_truncated": len(sites) > limit,
            "data_refs": data_refs[:limit],
            "data_refs_truncated": len(data_refs) > limit,
            "implementations": implementations,
            "implementations_truncated": implementations_truncated,
        }
        if not strings:
            result["hint"] = (
                "二进制里没有这个选择子字符串；检查拼写（含冒号），或它只在被调用的系统框架中出现"
            )
        elif not slots:
            result["hint"] = "选择子字符串存在但没有 selref 引用它，可能只作为数据出现"
        elif not sites:
            objc_state = (
                workspace.analysis_state(program_id).get("objc_messages")
                if hasattr(workspace, "analysis_state")
                else None
            )
            if objc_state == analyzers.OBJC_PENDING:
                result["hint"] = (
                    "找到 selref 但没有指向它的代码引用；当前程序使用 fast 分析档位，推迟了 "
                    'Objective-C 消息解析，可用 analysis_start(profile="full") 或 '
                    'analyzer_run(analyzer="Objective-C Message Analyzer") 补全后再试'
                )
            else:
                result["hint"] = (
                    "找到 selref 但没有指向它的代码引用；对程序运行分析后再试，"
                    "或先用 analysis_start 重新分析"
                )
        return result

    registry.register(
        ToolDefinition(
            "objc_xrefs",
            """列出发送某个 Objective-C 选择子的调用点以及该选择子的实现。

输入输出与副作用：输入程序会话标识、选择子（含冒号，如 fileExistsAtPath:）与 limit（1 到 1000，默认 100）；在 __objc_methname 里定位选择子字符串，找出 __objc_selrefs 中指向它的槽位，再收集引用这些槽位的代码，并对 arm64 新式 objc_msgSend$<selector> 桩（__objc_stubs）改为返回调用该桩的位置；非可执行数据段中指向 selref 或桩的引用单独归入 data_refs；每个调用点给出地址、所在函数名与入口地址、来源方式（selref 或桩）；同时从类与分类的方法列表给出实现该选择子的类、实例/类方法与实现地址；只读，不修改程序；选择子不存在或没有引用时返回空列表并附 hint，程序不是 Mach-O 时报错。

何时使用：已知一个敏感的 Objective-C 方法或系统 API 选择子，想找出应用里谁在调用它时使用；只想浏览类与方法时改用 objc_classes，想按地址找普通引用时改用 references_list。
""",
            objc_xrefs,
            annotations=_READ_ONLY,
        )
    )
