"""Objective-C 调用关系：谁发送了某个选择子，以及谁实现了它。"""
from contextlib import AbstractContextManager, nullcontext
import inspect
import re
import struct
from time import monotonic
from typing import Any

from mcp.types import ToolAnnotations

from .. import analyzers, arm64_imm, memory_cache, objc_chained
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from ..search_index import has_objc_selector_impls, query_objc_selector_impls, save_objc_selector_impls
from .binary import (
    _ObjcMetadataCancelled,
    _build_chained_fixup_context,
    _extract_category_methods,
    _extract_class_methods,
    _load_objc_metadata,
    _require_macho,
    _sandbox_budget_state,
    _try_load_mmap_objc_index,
)
from .listing import _open_xref_cache, _try_get_memory_mirror
from .navigation import ToolInputError

_READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
_STUB_SIZE, _MAX_SELECTOR_CHARS, _MAX_MATCHES = 32, 256, 64
_OBJC_STUB_MAX_THUNK_BYTES = 64
_MIRROR_SCAN_BUDGET_SECONDS = 3.0
_OBJC_METHOD_SYM_RE = re.compile(r"^[+-]\[[^\]]+\s+([^\s\]]+)\]$")
_HEX_IMP_PREFIXED_RE = re.compile(r"^0[xX][0-9a-fA-F]{4,16}$")
_HEX_IMP_BARE_RE = re.compile(r"^[0-9a-fA-F]{6,16}$")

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

def _lease_mirror(mirror: Any) -> AbstractContextManager[Any]:
    if mirror is None:
        return nullcontext(None)
    if callable(lease := getattr(mirror, "lease", None)):
        return lease()
    return nullcontext(getattr(mirror, "mapping", None))

def _find_block_in_mirror(mirror: Any, block: Any, *, mm: Any | None = None) -> tuple[Any, int, int] | None:
    blocks = getattr(mirror, "blocks", None)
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
    if mirror is not None:
        with _lease_mirror(mirror) as mm:
            if (region := _find_block_in_mirror(mirror, block, mm=mm)) is not None:
                _, fs, fe = region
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
    with _lease_mirror(mirror) as mm:
        for block in _blocks_named(program, "__objc_methname"):
            if mm is not None and (region := _find_block_in_mirror(mirror, block, mm=mm)) is not None:
                _, fs, fe = region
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
    fm = fn() if callable(fn := getattr(program, "getFunctionManager", None)) else None
    func = gc(address) if fm is not None and callable(gc := getattr(fm, "getFunctionContaining", None)) else None
    return {"function": None if func is None else str(func.getName()), "function_entry": None if func is None else str(func.getEntryPoint())}

def _parse_imp_address(text: str) -> int | None:
    cleaned = text.strip()
    if _HEX_IMP_PREFIXED_RE.fullmatch(cleaned):
        val = int(cleaned, 16)
        return val if val > 0 else None
    if _HEX_IMP_BARE_RE.fullmatch(cleaned) and any(ch.isdigit() for ch in cleaned):
        val = int(cleaned, 16)
        return val if val > 0 else None
    return None

def _extract_selector_from_symbol(name: str | None) -> str | None:
    if not name:
        return None
    m = _OBJC_METHOD_SYM_RE.match(name.strip())
    return m.group(1) if m else None

def _is_arm64_program(program: Any) -> bool:
    for getter in (
        lambda: getattr(program, "getLanguageID", None),
        lambda: getattr(lang_fn(), "getLanguageID", None) if callable(lang_fn := getattr(program, "getLanguage", None)) else None,
    ):
        try:
            fn = getter()
            if callable(fn) and (lid := str(fn() or "").lower()):
                return "aarch64" in lid or "arm64" in lid
        except Exception:
            pass
    try:
        if callable(gps := getattr(program, "getDefaultPointerSize", None)):
            return int(gps()) == 8
    except Exception:
        pass
    return False

def _extract_exec_ranges(program: Any) -> set[tuple[int, int]] | None:
    mem = fn() if callable(fn := getattr(program, "getMemory", None)) else None
    if mem is None or not callable(gb := getattr(mem, "getBlocks", None)):
        return None
    saw_exec = False
    ranges: set[tuple[int, int]] = set()
    for blk in gb() or ():
        if callable(ii := getattr(blk, "isInitialized", None)) and not bool(ii()):
            continue
        if callable(io := getattr(blk, "isOverlay", None)) and bool(io()):
            continue
        if callable(ie := getattr(blk, "isExecute", None)):
            saw_exec = True
            if not bool(ie()):
                continue
            if callable(gs := getattr(blk, "getStart", None)) and callable(gz := getattr(blk, "getSize", None)):
                if (sz := int(gz())) > 0:
                    ranges.add((_address_offset(gs()), sz))
    return ranges if saw_exec else None

def _function_byte_size(fn: Any) -> int | None:
    if not callable(gb := getattr(fn, "getBody", None)):
        return None
    body = gb()
    if body is None:
        return None
    if callable(gn := getattr(body, "getNumAddresses", None)):
        try:
            return int(gn())
        except Exception:
            pass
    if callable(gmin := getattr(body, "getMinAddress", None)) and callable(gmax := getattr(body, "getMaxAddress", None)):
        try:
            return _address_offset(gmax()) - _address_offset(gmin()) + 1
        except Exception:
            pass
    return None

def _stub_entry(program: Any, address: Any) -> Any | None:
    mem = fn() if callable(fn := getattr(program, "getMemory", None)) else None
    block = gb(address) if mem is not None and callable(gb := getattr(mem, "getBlock", None)) else None
    fm = fn() if callable(fn := getattr(program, "getFunctionManager", None)) else None
    containing = gc(address) if fm is not None and callable(gc := getattr(fm, "getFunctionContaining", None)) else None

    if block is not None and str(block.getName()).rsplit("::", 1)[-1] == "__objc_stubs":
        if containing is not None:
            return containing.getEntryPoint()
        start = block.getStart()
        delta = ((_address_offset(address) - _address_offset(start)) // _STUB_SIZE) * _STUB_SIZE
        return start.add(delta) if callable(getattr(start, "add", None)) else _address_from_offset(program, start, _address_offset(start) + delta)

    if containing is not None and "objc_msgSend$" in str(containing.getName() or ""):
        fsize = _function_byte_size(containing)
        if fsize is None or fsize <= _OBJC_STUB_MAX_THUNK_BYTES:
            return containing.getEntryPoint()

    sym_table = fn() if callable(fn := getattr(program, "getSymbolTable", None)) else None
    if sym_table is not None and callable(gps := getattr(sym_table, "getPrimarySymbol", None)):
        try:
            if (sym := gps(address)) is not None and "objc_msgSend$" in str(sym.getName() or ""):
                return address
        except Exception:
            pass
    return None

def _is_executable_address(program: Any, address: Any) -> bool:
    mem = fn() if callable(fn := getattr(program, "getMemory", None)) else None
    if callable(gb := getattr(mem, "getBlock", None)) and (blk := gb(address)) is not None and callable(ie := getattr(blk, "isExecute", None)):
        return bool(ie())
    listing = fn() if callable(fn := getattr(program, "getListing", None)) else None
    return gi(address) is not None if callable(gi := getattr(listing, "getInstructionContaining", None)) else True

def _sort_refs(refs: dict[str, dict[str, object]]) -> list[dict[str, object]]:
    return sorted(refs.values(), key=lambda s: int(str(s["address"]).split("::")[-1], 16))

def _call_sites(
    program: Any,
    slots: list[Any],
    *,
    xref_cache_handle: Any | None = None,
    mirror: Any | None = None,
    cache_limit: int = 1000,
    scan_budget_seconds: float = _MIRROR_SCAN_BUDGET_SECONDS,
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    refs, sites, data_refs = program.getReferenceManager(), {}, {}
    exec_ranges = _extract_exec_ranges(program) if mirror is not None else None
    can_mirror_scan = mirror is not None and _is_arm64_program(program) and (exec_ranges is None or len(exec_ranges) > 0)
    scan_deadline = monotonic() + max(0.05, float(scan_budget_seconds))

    def _scan_mirror_to(target: Any) -> list[Any]:
        if not can_mirror_scan:
            return []
        rem = scan_deadline - monotonic()
        if rem <= 0:
            return []
        try:
            scanned = arm64_imm.scan_mirror_arm64_exec_refs_bounded(
                mirror, _address_offset(target), exec_ranges=exec_ranges, limit=cache_limit, budget_seconds=rem,
            )
        except Exception:
            return []
        if not scanned:
            return []
        found_addrs: list[Any] = []
        for item in scanned[0]:
            raw_from = str(item.get("from", "")).rsplit(":", 1)[-1].strip()
            try:
                from_off = int(raw_from, 16)
            except ValueError:
                continue
            found_addrs.append(_address_from_offset(program, target, from_off))
        return found_addrs

    def _origins(target: Any, *, include_mirror: bool = False) -> list[Any]:
        out: list[Any] = []
        seen_off: set[int] = set()

        def _add(addr: Any) -> None:
            off = _address_offset(addr)
            if off not in seen_off:
                seen_off.add(off)
                out.append(addr)

        for r in refs.getReferencesTo(target):
            _add(r.getFromAddress())
        if xref_cache_handle is not None:
            try:
                for edge in xref_cache_handle.query_to(_address_offset(target), limit=cache_limit):
                    _add(_address_from_offset(program, target, int(edge.from_addr if hasattr(edge, "from_addr") else edge[0])))
            except Exception:
                pass
        if include_mirror:
            for m_addr in _scan_mirror_to(target):
                _add(m_addr)
        return out

    def _record(addr: Any, meta: dict[str, object]) -> None:
        (sites if _is_executable_address(program, addr) else data_refs).setdefault(str(addr), {"address": str(addr), **meta} | _function_info(program, addr))

    seen_stubs: set[int] = set()
    for slot in slots:
        slot_origins = _origins(slot, include_mirror=False)
        exec_origins = [o for o in slot_origins if _is_executable_address(program, o)]
        only_stubs = bool(exec_origins) and all(_stub_entry(program, o) is not None for o in exec_origins)
        if can_mirror_scan and (not slot_origins or only_stubs):
            seen_slot_offs = {_address_offset(o) for o in slot_origins}
            for m_addr in _scan_mirror_to(slot):
                if (m_off := _address_offset(m_addr)) not in seen_slot_offs:
                    seen_slot_offs.add(m_off)
                    slot_origins.append(m_addr)
        for origin in slot_origins:
            if (stub := _stub_entry(program, origin)) is None:
                _record(origin, {"via": "selref"})
            else:
                stub_off = _address_offset(stub)
                if stub_off in seen_stubs:
                    continue
                seen_stubs.add(stub_off)
                for caller in _origins(stub, include_mirror=can_mirror_scan):
                    if _address_offset(caller) == stub_off:
                        continue
                    _record(
                        caller,
                        {
                            "via": "objc_msgSend$ stub",
                            "stub": str(stub),
                            "dispatch": "objc_stub",
                            "stub_address": str(stub),
                        },
                    )
    return _sort_refs(sites), _sort_refs(data_refs)

def _build_implementation_index(
    metadata: Any,
    *,
    chained_ctx: objc_chained.ChainedFixupContext | None = None,
    deadline: float | None = None,
    is_cancelled: Any | None = None,
) -> dict[str, tuple[dict[str, object], ...]]:
    grouped: dict[str, list[dict[str, object]]] = {}

    def _check_budget() -> None:
        if (callable(is_cancelled) and is_cancelled()) or (deadline is not None and monotonic() >= deadline):
            raise _ObjcMetadataCancelled(in_progress=False)

    def collect(owner: str, kind: str, methods: tuple[tuple[str, str, str], ...], cat: str | None = None) -> None:
        for sel, impl_hex, _ in methods:
            grouped.setdefault(sel, []).append({"class": owner, "kind": kind, "address": impl_hex, **({"category": cat} if cat is not None else {})})

    for cls in metadata.getClasses():
        _check_budget()
        if (data := cls.getData()) is not None:
            owner, meta = str(data.getName()), cls.getISA()
            collect(owner, "instance", _extract_class_methods(data, chained_ctx)[0])
            collect(owner, "class", _extract_class_methods(None if meta is None else meta.getData(), chained_ctx)[0])
    for cat in metadata.getCategories():
        _check_budget()
        td = None if (target := cat.getCls()) is None else target.getData()
        owner, cname = "" if td is None else str(td.getName()), str(cat.getName())
        inst_m = _extract_category_methods(
            cat, "getInstanceMethods",
            slot_offset=objc_chained.CATEGORY_INSTANCE_METHODS_OFFSET_64,
            ptr_attrs=("getInstanceMethodsPointer", "getInstanceMethodsAddress"),
            chained_ctx=chained_ctx,
        )[0]
        cls_m = _extract_category_methods(
            cat, "getClassMethods",
            slot_offset=objc_chained.CATEGORY_CLASS_METHODS_OFFSET_64,
            ptr_attrs=("getClassMethodsPointer", "getClassMethodsAddress"),
            chained_ctx=chained_ctx,
        )[0]
        collect(owner, "instance", inst_m, cname)
        collect(owner, "class", cls_m, cname)
    return {sel: tuple(items) for sel, items in grouped.items()}

def _to_program_address(api: Any, program: Any, offset: int) -> Any | None:
    if api is not None and callable(ta := getattr(api, "toAddr", None)):
        try:
            return ta(f"0x{offset:x}")
        except Exception:
            try:
                return ta(offset)
            except Exception:
                pass
    af = fn() if callable(fn := getattr(program, "getAddressFactory", None)) else None
    space = fn() if af is not None and callable(fn := getattr(af, "getDefaultAddressSpace", None)) else None
    if space is not None and callable(ga := getattr(space, "getAddress", None)):
        try:
            return ga(offset)
        except Exception:
            pass
    return None

def _resolve_selectors_from_imp(
    api: Any,
    program: Any,
    imp_addr: int,
    *,
    mmap_index: objc_chained.ParsedObjcIndex | None,
    load_impl_index: Any,
) -> list[str]:
    resolved: list[str] = []

    def _add(sel: str | None) -> None:
        if sel and sel not in resolved:
            resolved.append(sel)

    target_imps: set[int] = {imp_addr}
    addr_obj = _to_program_address(api, program, imp_addr)
    if addr_obj is not None:
        fm = fn() if callable(fn := getattr(program, "getFunctionManager", None)) else None
        func = gc(addr_obj) if fm is not None and callable(gc := getattr(fm, "getFunctionContaining", None)) else None
        if func is not None:
            entry = func.getEntryPoint()
            target_imps.add(_address_offset(entry))
            _add(_extract_selector_from_symbol(str(func.getName() or "")))
        sym_table = fn() if callable(fn := getattr(program, "getSymbolTable", None)) else None
        if sym_table is not None and callable(gps := getattr(sym_table, "getPrimarySymbol", None)):
            for probe in (addr_obj, func.getEntryPoint() if func is not None else None):
                if probe is None:
                    continue
                try:
                    if (sym := gps(probe)) is not None:
                        _add(_extract_selector_from_symbol(str(sym.getName() or "")))
                except Exception:
                    pass

    if mmap_index is not None:
        for cand in sorted(target_imps):
            for item in mmap_index.selectors_by_imp.get(cand, ()):
                _add(str(item.get("selector", "")))

    if not resolved:
        all_impls = load_impl_index()
        for sel_name, items in all_impls.items():
            for item in items:
                try:
                    item_addr = int(str(item.get("address", "0")), 16)
                except ValueError:
                    continue
                if item_addr in target_imps:
                    _add(sel_name)
                    break

    return resolved

def register_objc_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def objc_xrefs(
        program_id: str,
        selector: str,
        limit: int = 100,
        timeout_seconds: float = 20.0,
    ) -> dict[str, object]:
        if not selector or len(selector) > _MAX_SELECTOR_CHARS or "\x00" in selector:
            raise ToolInputError("selector 必须是 1 到 256 个字符的选择子")
        if not 1 <= limit <= 1000:
            raise ToolInputError("limit 必须在 1 到 1000 之间")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or not (0.0 < float(timeout_seconds) <= 300.0):
            raise ToolInputError("timeout_seconds 必须是 (0, 300] 之间的数值")
        t0 = monotonic()
        sb_dl, _ = _sandbox_budget_state()
        deadline = t0 + float(timeout_seconds)
        if sb_dl is not None and sb_dl < deadline:
            deadline = sb_dl

        def _remaining_budget() -> float:
            return max(0.001, deadline - monotonic())

        def _is_expired() -> bool:
            return _sandbox_budget_state()[1] or monotonic() >= deadline

        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        _require_macho(program, "objc_xrefs")
        mirror = _try_get_memory_mirror(workspace, program_id, api, program)
        chained_loaded, chained_ctx = False, None
        mmap_loaded = False
        mmap_index: objc_chained.ParsedObjcIndex | None = None
        impl_timed_out = False

        def _get_chained_ctx() -> objc_chained.ChainedFixupContext | None:
            nonlocal chained_loaded, chained_ctx
            if not chained_loaded:
                chained_ctx = _build_chained_fixup_context(workspace, program_id, api, program, mirror=mirror)
                chained_loaded = True
            return chained_ctx

        def _get_mmap_index() -> objc_chained.ParsedObjcIndex | None:
            nonlocal mmap_loaded, mmap_index, impl_timed_out
            if not mmap_loaded:
                if _is_expired():
                    impl_timed_out = True
                    return None
                mmap_index = _try_load_mmap_objc_index(
                    workspace,
                    program_id,
                    api,
                    program,
                    mirror=mirror,
                    budget_seconds=_remaining_budget(),
                )
                mmap_loaded = True
                if mmap_index is not None and mmap_index.timed_out:
                    impl_timed_out = True
            return mmap_index

        path_fn, lock_fn = getattr(workspace, "search_index_path", None), getattr(workspace, "search_index_lock", None)
        db_path = path_fn(program_id) if callable(path_fn) else None

        impl_index_loaded = False
        impl_index_cache: dict[str, tuple[dict[str, object], ...]] = {}

        def _load_meta_budgeted() -> Any:
            rem = _remaining_budget()
            try:
                return _load_objc_metadata(workspace, program, timeout_seconds=rem, program_id=program_id)
            except TypeError:
                try:
                    return _load_objc_metadata(workspace, program, timeout_seconds=rem)
                except TypeError:
                    return _load_objc_metadata(workspace, program)

        def _get_impl_index() -> dict[str, tuple[dict[str, object], ...]]:
            nonlocal impl_index_loaded, impl_index_cache, impl_timed_out
            if impl_index_loaded:
                return impl_index_cache
            mm_idx = _get_mmap_index()
            if mm_idx is not None:
                impl_index_cache = mm_idx.impl_by_selector
                impl_index_loaded = True
                return impl_index_cache
            if _is_expired():
                impl_timed_out = True
                impl_index_loaded = True
                return impl_index_cache

            def _load_impl_index() -> dict[str, tuple[dict[str, object], ...]]:
                if _is_expired():
                    raise _ObjcMetadataCancelled(in_progress=False)
                meta = _load_meta_budgeted()
                try:
                    grouped = _build_implementation_index(
                        meta,
                        chained_ctx=_get_chained_ctx(),
                        deadline=deadline,
                        is_cancelled=lambda: _sandbox_budget_state()[1],
                    )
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
            try:
                impl_index_cache = (
                    cached_art(program_id, "objc_selector_impls", _load_impl_index)
                    if callable(cached_art)
                    else _load_impl_index()
                )
            except _ObjcMetadataCancelled:
                impl_timed_out = True
                impl_index_cache = {}
            impl_index_loaded = True
            return impl_index_cache

        eff_selector = selector
        resolved_from_imp: str | None = None
        resolved_selectors: list[str] = []
        parsed_imp = _parse_imp_address(selector)
        if parsed_imp is not None:
            resolved_selectors = _resolve_selectors_from_imp(
                api, program, parsed_imp, mmap_index=_get_mmap_index(), load_impl_index=_get_impl_index,
            )
            if resolved_selectors:
                eff_selector = resolved_selectors[0]
                resolved_from_imp = f"0x{parsed_imp:x}"

        strings = _call_with_mirror(_selector_strings, workspace, program, eff_selector, mirror=mirror)
        slots = _call_with_mirror(_selref_slots, workspace, program, strings, mirror=mirror)
        if strings and not slots:
            slots = _chained_selref_slots(program, strings, _get_chained_ctx())
        xref_handle = _open_xref_cache(workspace, program_id)
        try:
            sites, data_refs = _call_sites(
                program,
                slots,
                xref_cache_handle=xref_handle,
                mirror=mirror,
                cache_limit=max(limit, 1000),
                scan_budget_seconds=min(_MIRROR_SCAN_BUDGET_SECONDS, _remaining_budget()),
            )
        finally:
            if callable(close_fn := getattr(xref_handle, "close", None)):
                close_fn()

        if mmap_loaded and mmap_index is not None:
            all_impls = mmap_index.impl_by_selector.get(eff_selector, ())
            impls, impls_trunc = list(all_impls[:limit]), len(all_impls) > limit
        elif db_path is not None and has_objc_selector_impls(db_path):
            if (budget := getattr(workspace, "disk_cache_budget", None)) is not None:
                budget.touch(db_path)
            impls, impls_trunc = query_objc_selector_impls(db_path, eff_selector, limit=limit)
        else:
            all_impls = _get_impl_index().get(eff_selector, ())
            impls, impls_trunc = list(all_impls[:limit]), len(all_impls) > limit

        res: dict[str, object] = {
            "selector": eff_selector, "selector_known": bool(strings),
            "selrefs": [str(s) for s in slots[:_MAX_MATCHES]], "selrefs_truncated": len(slots) > _MAX_MATCHES,
            "call_sites": sites[:limit], "call_sites_truncated": len(sites) > limit,
            "data_refs": data_refs[:limit], "data_refs_truncated": len(data_refs) > limit,
            "implementations": impls, "implementations_truncated": impls_trunc,
        }
        if impl_timed_out:
            res["implementations_timed_out"] = True
        if resolved_from_imp is not None:
            res["resolved_from_imp"] = resolved_from_imp
            if len(resolved_selectors) > 1:
                res["resolved_selectors"] = resolved_selectors
        if not strings:
            if parsed_imp is not None and resolved_from_imp is None:
                res["hint"] = "输入看起来像代码地址，但未在 ObjC 方法表或 -[Class sel] 符号中找到对应选择子；请确认该地址为 ObjC 方法实现（IMP），或直接传入选择子名称（含冒号）"
            else:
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
        "输入输出与副作用：输入程序会话标识、selector（含冒号，或 ObjC 方法 IMP 地址）与 limit（1..1000，默认 100）；定位 __objc_methname、__objc_selrefs、代码调用点（含 ARM64 mmap ADRP+LDR 与 __objc_stubs 二跳解析）、data_refs 及类/分类实现；只读；非 Mach-O 报错。\n\n"
        "何时使用：查找谁调用某个敏感 ObjC 选择子或 IMP 实现；浏览类列表改用 objc_classes，按地址查引用改用 references_list。\n",
        objc_xrefs, annotations=_READ_ONLY,
    ))
