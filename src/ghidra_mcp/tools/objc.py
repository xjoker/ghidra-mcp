"""Objective-C 调用关系：谁发送了某个选择子，以及谁实现了它。"""
import inspect
import struct
from typing import Any

from mcp.types import ToolAnnotations

from .. import analyzers, memory_cache, objc_chained
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from ..search_index import has_objc_selector_impls, query_objc_selector_impls, save_objc_selector_impls
from .binary import _build_chained_fixup_context, _extract_class_methods, _extract_method_tuples, _load_objc_metadata, _require_macho
from .listing import _open_xref_cache, _try_get_memory_mirror
from .navigation import ToolInputError

_READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
_STUB_SIZE, _MAX_SELECTOR_CHARS, _MAX_MATCHES = 32, 256, 64

def _blocks_named(program: Any, suffix: str) -> list[Any]:
    return [b for b in program.getMemory().getBlocks() if str(b.getName()) == suffix]

def _address_offset(address: Any) -> int:
    if callable(fn := getattr(address, "getOffset", None)):
        return int(fn())
    return int(address.offset) if hasattr(address, "offset") else int(str(address).split("::")[-1].rpartition(":")[2], 16)

def _address_from_offset(program: Any, template_addr: Any, offset: int) -> Any:
    for fn, args in ((getattr(template_addr, "getNewAddress", None), (offset,)), (getattr(program, "getAddressFactory", None), None)):
        if callable(fn):
            try:
                return fn(*args) if args is not None else fn().getDefaultAddressSpace().getAddress(offset)
            except Exception:
                pass
    return add_fn(offset - _address_offset(template_addr)) if callable(add_fn := getattr(template_addr, "add", None)) else template_addr

def _find_block_in_mirror(mirror: Any, block: Any) -> tuple[Any, int, int] | None:
    mm, blocks = getattr(mirror, "mapping", None), getattr(mirror, "blocks", None)
    gs, gz = getattr(block, "getStart", None), getattr(block, "getSize", None)
    if mm is None or not blocks or not callable(gs) or not callable(gz) or (bsz := int(gz())) <= 0:
        return None
    bstart = _address_offset(gs())
    for meta in blocks:
        ms = memory_cache._parse_hex_address(meta.start_text)
        if ms is not None and ms <= bstart and bstart + bsz <= ms + meta.size:
            fs = meta.file_offset + (bstart - ms)
            return mm, fs, fs + bsz
    return None

def _find_bytes(workspace: ProgramWorkspace, program: Any, block: Any, pattern: bytes, *, mirror: Any | None = None) -> list[Any]:
    if mirror is not None and (region := _find_block_in_mirror(mirror, block)) is not None:
        mm, fs, fe = region
        bstart, found, cur = block.getStart(), [], fs
        while (pos := mm.find(pattern, cur, fe)) >= 0:
            found.append(bstart.add(pos - fs))
            cur = pos + 1
        return found
    from ghidra.util.task import TaskMonitor
    from jpype import JArray, JByte
    memory = program.getMemory()
    needle = JArray(JByte)([v - 256 if v > 127 else v for v in pattern])
    found, cur, end = [], block.getStart(), block.getEnd()
    while cur is not None and cur.compareTo(end) <= 0 and (m := memory.findBytes(cur, end, needle, None, True, TaskMonitor.DUMMY)) is not None:
        found.append(m)
        cur = m.add(1)
    return found

def _selector_strings(workspace: ProgramWorkspace, program: Any, selector: str, *, mirror: Any | None = None) -> list[Any]:
    needle, memory, matches = selector.encode() + b"\x00", program.getMemory(), []
    prefixed = b"\x00" + needle
    for block in _blocks_named(program, "__objc_methname"):
        if mirror is not None and (region := _find_block_in_mirror(mirror, block)) is not None:
            mm, fs, fe = region
            bstart = block.getStart()
            if fe - fs >= len(needle) and mm[fs : fs + len(needle)] == needle:
                matches.append(bstart)
            cur = fs
            while (pos := mm.find(prefixed, cur, fe)) >= 0:
                matches.append(bstart.add(pos - fs + 1))
                cur = pos + 1
        else:
            matches.extend(
                a for a in _find_bytes(workspace, program, block, needle)
                if a.equals(block.getStart()) or int(memory.getByte(a.subtract(1))) == 0
            )
    return matches

def _selref_slots(workspace: ProgramWorkspace, program: Any, strings: list[Any], *, mirror: Any | None = None) -> list[Any]:
    ps, blocks = int(program.getDefaultPointerSize()), _blocks_named(program, "__objc_selrefs")
    return [
        m for s in strings for ptr in (_address_offset(s).to_bytes(ps, "little"),)
        for b in blocks for m in _find_bytes(workspace, program, b, ptr, mirror=mirror)
        if _address_offset(m) % ps == 0
    ]

def _chained_selref_slots(program: Any, strings: list[Any], chained_ctx: objc_chained.ChainedFixupContext | None) -> list[Any]:
    if not strings or chained_ctx is None:
        return []
    try:
        if callable(gps := getattr(program, "getDefaultPointerSize", None)) and int(gps()) != 8:
            return []
        blocks = _blocks_named(program, "__objc_selrefs")
    except Exception:
        return []
    target_vas, fmt, slots = {_address_offset(a) for a in strings}, ">Q" if chained_ctx.big_endian else "<Q", []
    for block in blocks:
        gs, gz = getattr(block, "getStart", None), getattr(block, "getSize", None)
        if not callable(gs) or not callable(gz) or (sz := int(gz())) < 8:
            continue
        start_addr = gs()
        start_va = _address_offset(start_addr)
        raw = chained_ctx.read_bytes(start_va, sz)
        if not raw or len(raw) < 8:
            continue
        for off in range(0, len(raw) - 7, 8):
            (raw_ptr,) = struct.unpack_from(fmt, raw, off)
            if raw_ptr == 0:
                continue
            slot_va = start_va + off
            cands = objc_chained.decode_chained_pointer_candidates(
                raw_ptr, image_base=chained_ctx.image_base, slide=chained_ctx.slide,
                mapped_ranges=chained_ctx.mapped_ranges, pointer_format=chained_ctx.pointer_format_for(slot_va),
            )
            if any(va in target_vas for va in cands):
                slots.append(_address_from_offset(program, start_addr, slot_va))
    return slots

def _call_with_mirror(fn: Any, *args: Any, mirror: Any | None = None) -> Any:
    return fn(*args, mirror=mirror) if "mirror" in inspect.signature(fn).parameters else fn(*args)

def _function_info(program: Any, address: Any) -> dict[str, object]:
    fn = program.getFunctionManager().getFunctionContaining(address)
    return {"function": None if fn is None else str(fn.getName()), "function_entry": None if fn is None else str(fn.getEntryPoint())}

def _stub_entry(program: Any, address: Any) -> Any | None:
    block = program.getMemory().getBlock(address)
    if block is None or str(block.getName()) != "__objc_stubs":
        return None
    if (fn := program.getFunctionManager().getFunctionContaining(address)) is not None:
        return fn.getEntryPoint()
    start = block.getStart()
    return start.add((int(address.subtract(start)) // _STUB_SIZE) * _STUB_SIZE)

def _is_executable_address(program: Any, address: Any) -> bool:
    mem = fn() if callable(fn := getattr(program, "getMemory", None)) else None
    if callable(gb := getattr(mem, "getBlock", None)) and (blk := gb(address)) is not None and callable(ie := getattr(blk, "isExecute", None)):
        return bool(ie())
    listing = fn() if callable(fn := getattr(program, "getListing", None)) else None
    return gi(address) is not None if callable(gi := getattr(listing, "getInstructionContaining", None)) else True

def _sort_refs(refs: dict[str, dict[str, object]]) -> list[dict[str, object]]:
    return sorted(refs.values(), key=lambda s: int(str(s["address"]).split("::")[-1], 16))

def _call_sites(program: Any, slots: list[Any], *, xref_cache_handle: Any | None = None, cache_limit: int = 1000) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    refs, sites, data_refs = program.getReferenceManager(), {}, {}
    def _origins(target: Any) -> list[Any]:
        out = [r.getFromAddress() for r in refs.getReferencesTo(target)]
        if xref_cache_handle is not None:
            try:
                for edge in xref_cache_handle.query_to(_address_offset(target), limit=cache_limit):
                    out.append(_address_from_offset(program, target, int(edge.from_addr if hasattr(edge, "from_addr") else edge[0])))
            except Exception:
                pass
        return out

    def _record(addr: Any, meta: dict[str, object]) -> None:
        (sites if _is_executable_address(program, addr) else data_refs).setdefault(str(addr), {"address": str(addr), **meta} | _function_info(program, addr))

    for slot in slots:
        for origin in _origins(slot):
            if (stub := _stub_entry(program, origin)) is None:
                _record(origin, {"via": "selref"})
            else:
                for caller in _origins(stub):
                    _record(caller, {"via": "objc_msgSend$ stub", "stub": str(stub)})
    return _sort_refs(sites), _sort_refs(data_refs)

def _build_implementation_index(metadata: Any, *, chained_ctx: objc_chained.ChainedFixupContext | None = None) -> dict[str, tuple[dict[str, object], ...]]:
    grouped: dict[str, list[dict[str, object]]] = {}
    def collect(owner: str, kind: str, methods: tuple[tuple[str, str, str], ...], cat: str | None = None) -> None:
        for sel, impl_hex, _ in methods:
            grouped.setdefault(sel, []).append({"class": owner, "kind": kind, "address": impl_hex, **({"category": cat} if cat is not None else {})})

    for cls in metadata.getClasses():
        if (data := cls.getData()) is not None:
            owner, meta = str(data.getName()), cls.getISA()
            collect(owner, "instance", _extract_class_methods(data, chained_ctx)[0])
            collect(owner, "class", _extract_class_methods(None if meta is None else meta.getData(), chained_ctx)[0])
    for cat in metadata.getCategories():
        td = None if (target := cat.getCls()) is None else target.getData()
        owner, cname = "" if td is None else str(td.getName()), str(cat.getName())
        collect(owner, "instance", _extract_method_tuples(cat.getInstanceMethods()), cname)
        collect(owner, "class", _extract_method_tuples(cat.getClassMethods()), cname)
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
        chained_loaded, chained_ctx = False, None

        def _get_chained_ctx() -> objc_chained.ChainedFixupContext | None:
            nonlocal chained_loaded, chained_ctx
            if not chained_loaded:
                chained_ctx = _build_chained_fixup_context(workspace, program_id, api, program, mirror=mirror)
                chained_loaded = True
            return chained_ctx

        strings = _call_with_mirror(_selector_strings, workspace, program, selector, mirror=mirror)
        slots = _call_with_mirror(_selref_slots, workspace, program, strings, mirror=mirror)
        if strings and not slots:
            slots = _chained_selref_slots(program, strings, _get_chained_ctx())
        xref_handle = _open_xref_cache(workspace, program_id)
        try:
            sites, data_refs = _call_sites(program, slots, xref_cache_handle=xref_handle, cache_limit=max(limit, 1000))
        finally:
            if callable(close_fn := getattr(xref_handle, "close", None)):
                close_fn()

        path_fn, lock_fn = getattr(workspace, "search_index_path", None), getattr(workspace, "search_index_lock", None)
        db_path = path_fn(program_id) if callable(path_fn) else None
        if db_path is not None and has_objc_selector_impls(db_path):
            if (budget := getattr(workspace, "disk_cache_budget", None)) is not None:
                budget.touch(db_path)
            impls, impls_trunc = query_objc_selector_impls(db_path, selector, limit=limit)
        else:
            def _load_impl_index() -> dict[str, tuple[dict[str, object], ...]]:
                meta = _load_objc_metadata(workspace, program)
                try:
                    grouped = _build_implementation_index(meta, chained_ctx=_get_chained_ctx())
                finally:
                    meta.close()
                if db_path is not None and callable(lock_fn):
                    try:
                        with lock_fn(program_id):
                            if not has_objc_selector_impls(db_path):
                                save_objc_selector_impls(db_path, grouped)
                    except Exception:
                        pass
                return grouped
            cached_art = getattr(workspace, "cached_artifact", None)
            all_impls = (cached_art(program_id, "objc_selector_impls", _load_impl_index) if callable(cached_art) else _load_impl_index()).get(selector, ())
            impls, impls_trunc = list(all_impls[:limit]), len(all_impls) > limit

        res: dict[str, object] = {
            "selector": selector, "selector_known": bool(strings),
            "selrefs": [str(s) for s in slots[:_MAX_MATCHES]], "selrefs_truncated": len(slots) > _MAX_MATCHES,
            "call_sites": sites[:limit], "call_sites_truncated": len(sites) > limit,
            "data_refs": data_refs[:limit], "data_refs_truncated": len(data_refs) > limit,
            "implementations": impls, "implementations_truncated": impls_trunc,
        }
        if not strings:
            res["hint"] = "二进制里没有这个选择子字符串；检查拼写（含冒号），或它只在被调用的系统框架中出现"
        elif not slots:
            res["hint"] = "选择子字符串存在但没有 selref 引用它，可能只作为数据出现"
        elif not sites:
            objc_state = workspace.analysis_state(program_id).get("objc_messages") if hasattr(workspace, "analysis_state") else None
            res["hint"] = (
                '找到 selref 但没有指向它的代码引用；当前程序使用 fast 分析档位，推迟了 Objective-C 消息解析，可用 analysis_start(profile="full") 或 analyzer_run(analyzer="Objective-C Message Analyzer") 补全后再试'
                if objc_state == analyzers.OBJC_PENDING
                else "找到 selref 但没有指向它的代码引用；对程序运行分析后再试，或先用 analysis_start 重新分析"
            )
        return res

    registry.register(ToolDefinition(
        "objc_xrefs",
        "列出发送某个 Objective-C 选择子的调用点以及该选择子的实现。\n\n"
        "输入输出与副作用：输入程序会话标识、selector（含冒号）与 limit（1..1000，默认 100）；定位 __objc_methname、__objc_selrefs、代码调用点（含 objc_msgSend$ 桩）、data_refs 及类/分类实现；只读；非 Mach-O 报错。\n\n"
        "何时使用：查找谁调用某个敏感 ObjC 选择子及由哪些类实现；浏览类列表改用 objc_classes，按地址查引用改用 references_list。\n",
        objc_xrefs, annotations=_READ_ONLY,
    ))
