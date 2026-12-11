"""Objective-C 调用关系：谁发送了某个选择子，以及谁实现了它。"""

import inspect
import struct
from typing import Any

from mcp.types import ToolAnnotations

from .. import analyzers, memory_cache, objc_chained
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from ..search_index import (
    has_objc_selector_impls,
    query_objc_selector_impls,
    save_objc_selector_impls,
)
from .binary import (
    _build_chained_fixup_context,
    _extract_class_methods,
    _extract_method_tuples,
    _load_objc_metadata,
    _require_macho,
)
from .listing import _open_xref_cache, _try_get_memory_mirror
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


def _address_offset(address: Any) -> int:
    get_offset = getattr(address, "getOffset", None)
    if callable(get_offset):
        return int(get_offset())
    if hasattr(address, "offset"):
        return int(address.offset)
    return int(str(address).split("::")[-1].rpartition(":")[2], 16)


def _address_from_offset(program: Any, template_addr: Any, offset: int) -> Any:
    new_addr = getattr(template_addr, "getNewAddress", None)
    if callable(new_addr):
        try:
            return new_addr(offset)
        except Exception:
            pass
    get_factory = getattr(program, "getAddressFactory", None)
    if callable(get_factory):
        try:
            return get_factory().getDefaultAddressSpace().getAddress(offset)
        except Exception:
            pass
    add_fn = getattr(template_addr, "add", None)
    if callable(add_fn):
        return add_fn(offset - _address_offset(template_addr))
    return template_addr


def _find_block_in_mirror(mirror: Any, block: Any) -> tuple[Any, int, int] | None:
    mm = getattr(mirror, "mapping", None)
    if mm is None:
        return None
    blocks = getattr(mirror, "blocks", None)
    if not blocks:
        return None
    get_start = getattr(block, "getStart", None)
    get_size = getattr(block, "getSize", None)
    if not callable(get_start) or not callable(get_size):
        return None
    block_start = _address_offset(get_start())
    block_size = int(get_size())
    if block_size <= 0:
        return None
    for meta in blocks:
        meta_start = memory_cache._parse_hex_address(meta.start_text)
        if meta_start is None:
            continue
        if meta_start <= block_start and block_start + block_size <= meta_start + meta.size:
            file_start = meta.file_offset + (block_start - meta_start)
            return mm, file_start, file_start + block_size
    return None


def _find_bytes(
    workspace: ProgramWorkspace,
    program: Any,
    block: Any,
    pattern: bytes,
    *,
    mirror: Any | None = None,
) -> list[Any]:
    """返回 block 内每一处 pattern 的起始地址。"""
    if mirror is not None:
        region = _find_block_in_mirror(mirror, block)
        if region is not None:
            mm, file_start, file_end = region
            block_start = block.getStart()
            found = []
            cursor = file_start
            while (pos := mm.find(pattern, cursor, file_end)) >= 0:
                found.append(block_start.add(pos - file_start))
                cursor = pos + 1
            return found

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


def _selector_strings(
    workspace: ProgramWorkspace,
    program: Any,
    selector: str,
    *,
    mirror: Any | None = None,
) -> list[Any]:
    needle = selector.encode() + b"\x00"
    prefixed = b"\x00" + needle
    memory = program.getMemory()
    matches = []
    for block in _blocks_named(program, "__objc_methname"):
        region = None if mirror is None else _find_block_in_mirror(mirror, block)
        if region is not None:
            mm, file_start, file_end = region
            block_start = block.getStart()
            if (
                file_end - file_start >= len(needle)
                and mm[file_start : file_start + len(needle)] == needle
            ):
                matches.append(block_start)
            cursor = file_start
            while (pos := mm.find(prefixed, cursor, file_end)) >= 0:
                matches.append(block_start.add(pos - file_start + 1))
                cursor = pos + 1
            continue
        for address in _find_bytes(workspace, program, block, needle):
            at_start = address.equals(block.getStart())
            if at_start or int(memory.getByte(address.subtract(1))) == 0:
                matches.append(address)
    return matches


def _selref_slots(
    workspace: ProgramWorkspace,
    program: Any,
    strings: list[Any],
    *,
    mirror: Any | None = None,
) -> list[Any]:
    pointer_size = int(program.getDefaultPointerSize())
    slots = []
    for string_address in strings:
        pointer = _address_offset(string_address).to_bytes(pointer_size, "little")
        for block in _blocks_named(program, "__objc_selrefs"):
            slots.extend(
                match
                for match in _find_bytes(workspace, program, block, pointer, mirror=mirror)
                if _address_offset(match) % pointer_size == 0
            )
    return slots


def _chained_selref_slots(
    program: Any,
    strings: list[Any],
    chained_ctx: objc_chained.ChainedFixupContext | None,
) -> list[Any]:
    """当 __objc_selrefs 槽位携带未修复 chained-fixup 标签时，按指针解码回退匹配选择子槽位。"""

    if not strings or chained_ctx is None:
        return []
    get_ptr_size = getattr(program, "getDefaultPointerSize", None)
    if callable(get_ptr_size):
        try:
            if int(get_ptr_size()) != 8:
                return []
        except Exception:
            return []
    try:
        blocks = _blocks_named(program, "__objc_selrefs")
    except Exception:
        return []
    if not blocks:
        return []

    target_vas = {_address_offset(string_addr) for string_addr in strings}
    fmt = ">Q" if chained_ctx.big_endian else "<Q"
    slots: list[Any] = []
    for block in blocks:
        get_start = getattr(block, "getStart", None)
        get_size = getattr(block, "getSize", None)
        if not callable(get_start) or not callable(get_size):
            continue
        start_addr = get_start()
        start_va = _address_offset(start_addr)
        size = int(get_size())
        if size < 8:
            continue
        raw = chained_ctx.read_bytes(start_va, size)
        if not raw or len(raw) < 8:
            continue
        for off in range(0, len(raw) - 7, 8):
            (raw_ptr,) = struct.unpack_from(fmt, raw, off)
            if raw_ptr == 0:
                continue
            slot_va = start_va + off
            candidates = objc_chained.decode_chained_pointer_candidates(
                raw_ptr,
                image_base=chained_ctx.image_base,
                slide=chained_ctx.slide,
                mapped_ranges=chained_ctx.mapped_ranges,
                pointer_format=chained_ctx.pointer_format_for(slot_va),
            )
            if any(va in target_vas for va in candidates):
                slots.append(_address_from_offset(program, start_addr, slot_va))
    return slots


def _call_with_mirror(fn: Any, *args: Any, mirror: Any | None = None) -> Any:
    if "mirror" in inspect.signature(fn).parameters:
        return fn(*args, mirror=mirror)
    return fn(*args)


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
    program: Any,
    slots: list[Any],
    *,
    xref_cache_handle: Any | None = None,
    cache_limit: int = 1000,
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    references = program.getReferenceManager()
    sites: dict[str, dict[str, object]] = {}
    data_refs: dict[str, dict[str, object]] = {}

    def _collect_origins(target_addr: Any) -> list[Any]:
        origins = [reference.getFromAddress() for reference in references.getReferencesTo(target_addr)]
        if xref_cache_handle is not None:
            try:
                for edge in xref_cache_handle.query_to(
                    _address_offset(target_addr), limit=cache_limit
                ):
                    from_addr = int(edge.from_addr) if hasattr(edge, "from_addr") else int(edge[0])
                    origins.append(_address_from_offset(program, target_addr, from_addr))
            except Exception:
                pass
        return origins

    for slot in slots:
        for origin in _collect_origins(slot):
            stub = _stub_entry(program, origin)
            if stub is None:
                target = sites if _is_executable_address(program, origin) else data_refs
                target.setdefault(
                    str(origin),
                    {"address": str(origin), "via": "selref"} | _function_info(program, origin),
                )
                continue
            for caller in _collect_origins(stub):
                target = sites if _is_executable_address(program, caller) else data_refs
                target.setdefault(
                    str(caller),
                    {"address": str(caller), "via": "objc_msgSend$ stub", "stub": str(stub)}
                    | _function_info(program, caller),
                )
    return _sort_refs(sites), _sort_refs(data_refs)


def _build_implementation_index(
    metadata: Any,
    *,
    chained_ctx: objc_chained.ChainedFixupContext | None = None,
) -> dict[str, tuple[dict[str, object], ...]]:
    """一次性构建 selector -> 实现列表的纯 Python 倒排索引，避免每次 objc_xrefs 跨 JNI 扫全表。"""

    grouped: dict[str, list[dict[str, object]]] = {}

    def collect_tuples(
        owner: str,
        kind: str,
        methods: tuple[tuple[str, str, str], ...],
        category: str | None = None,
    ) -> None:
        for sel, impl_hex, _types in methods:
            entry: dict[str, object] = {
                "class": owner,
                "kind": kind,
                "address": impl_hex,
            }
            if category is not None:
                entry["category"] = category
            grouped.setdefault(sel, []).append(entry)

    for cls in metadata.getClasses():
        data = cls.getData()
        if data is None:
            continue
        owner = str(data.getName())
        inst_methods, _inst_status = _extract_class_methods(data, chained_ctx)
        collect_tuples(owner, "instance", inst_methods)
        meta = cls.getISA()
        meta_data = None if meta is None else meta.getData()
        cls_methods, _cls_status = _extract_class_methods(meta_data, chained_ctx)
        collect_tuples(owner, "class", cls_methods)
    for category in metadata.getCategories():
        target = category.getCls()
        target_data = None if target is None else target.getData()
        owner = "" if target_data is None else str(target_data.getName())
        name = str(category.getName())
        collect_tuples(owner, "instance", _extract_method_tuples(category.getInstanceMethods()), name)
        collect_tuples(owner, "class", _extract_method_tuples(category.getClassMethods()), name)
    return {sel: tuple(items) for sel, items in grouped.items()}


def register_objc_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def objc_xrefs(program_id: str, selector: str, limit: int = 100) -> dict[str, object]:
        if not selector or len(selector) > _MAX_SELECTOR_CHARS or "\x00" in selector:
            raise ToolInputError(f"selector 必须是 1 到 {_MAX_SELECTOR_CHARS} 个字符的选择子")
        if not 1 <= limit <= 1000:
            raise ToolInputError("limit 必须在 1 到 1000 之间")
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        _require_macho(program, "objc_xrefs")
        mirror = _try_get_memory_mirror(workspace, program_id, api, program)
        chained_ctx_loaded = False
        chained_ctx: objc_chained.ChainedFixupContext | None = None

        def _get_chained_ctx() -> objc_chained.ChainedFixupContext | None:
            nonlocal chained_ctx_loaded, chained_ctx
            if not chained_ctx_loaded:
                chained_ctx = _build_chained_fixup_context(
                    workspace, program_id, api, program, mirror=mirror
                )
                chained_ctx_loaded = True
            return chained_ctx

        strings = _call_with_mirror(_selector_strings, workspace, program, selector, mirror=mirror)
        slots = _call_with_mirror(_selref_slots, workspace, program, strings, mirror=mirror)
        if strings and not slots:
            slots = _chained_selref_slots(program, strings, _get_chained_ctx())
        xref_cache_handle = _open_xref_cache(workspace, program_id)
        try:
            sites, data_refs = _call_sites(
                program,
                slots,
                xref_cache_handle=xref_cache_handle,
                cache_limit=max(limit, 1000),
            )
        finally:
            close_fn = getattr(xref_cache_handle, "close", None)
            if callable(close_fn):
                close_fn()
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

            def _load_impl_index() -> dict[str, tuple[dict[str, object], ...]]:
                metadata = _load_objc_metadata(workspace, program)
                try:
                    grouped = _build_implementation_index(metadata, chained_ctx=_get_chained_ctx())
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

            cached_artifact = getattr(workspace, "cached_artifact", None)
            impl_index = (
                cached_artifact(program_id, "objc_selector_impls", _load_impl_index)
                if callable(cached_artifact)
                else _load_impl_index()
            )
            all_impls = impl_index.get(selector, ())
            implementations = list(all_impls[:limit])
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
