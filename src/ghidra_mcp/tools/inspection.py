"""数据、注释、变量、中间表示与标记的只读检查工具。"""

from itertools import islice
from pathlib import Path
import re
import threading
import time
from typing import Any, Iterable

from .. import arm64_imm, const_prop, falsify, magic_tables, memory_cache, objc_chained, ollvm_radar, ollvm_strip, search_index, xref_cache
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from ._address import parse_address as _address
from .navigation import ToolInputError, _chained_fixup_context

_CACHE_LOCK = threading.Lock()
_BSS_GUARD_CACHE: dict[tuple[int, str, int], frozenset[int]] = {}
_OLLVM_RADAR_CACHE: dict[tuple[int, str, int], dict[str, Any]] = {}
_MAX_CACHE_ENTRIES, _MAX_SCAN_BYTES, _MAX_SCAN_INSNS = 32, 256 * 1024, 8000
_MAX_CONSEC_FAILS, _MAX_TIMELINE_SLOTS, _MAX_EVENTS_PER_SLOT = 16, 16, 64

_UNCOND_BRANCH_MNEMS = frozenset({"b", "b.al", "jmp", "br", "braa", "brab", "braaz", "brabz", "bx"})
_RET_MNEMS = frozenset({"ret", "retaa", "retab", "bx lr", "eret", "retq"})
_COND_BRANCH_PREFIXES = ("b.", "cbz", "cbnz", "tbz", "tbnz", "j")
_CALL_MNEMS = frozenset({"bl", "blr", "blx", "bl.w", "blx.w", "call", "callq", "blraa", "blrab", "blraaz", "blrabz"})
_LOAD_MNEMS = frozenset({"ldr", "ldrb", "ldrh", "ldrsw", "ldrsh", "ldrsb", "ldur", "ldp"})
_STORE_MNEMS = frozenset({"str", "strb", "strh", "stur", "stp"})
_ABI_ARG_REGS = {"arm64": tuple(f"x{i}" for i in range(8)), "arm32": tuple(f"r{i}" for i in range(4)), "x86_64": ("rdi", "rsi", "rdx", "rcx", "r8", "r9")}
_RET_REG_RES = {
    "arm64": re.compile(r"\b[xw]0\b", re.IGNORECASE),
    "arm32": re.compile(r"\br0\b", re.IGNORECASE),
    "x86_64": re.compile(r"\b(?:rax|eax|ax|al)\b", re.IGNORECASE),
}
_HEX_TARGET_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{3,16})\b")
_IMM_RE = re.compile(r"^#?(-?0x[0-9a-fA-F]+|-?\d+)$")
_LSL_RE = re.compile(r"lsl\s+#?(0x[0-9a-fA-F]+|\d+)", re.IGNORECASE)
_MEM_BRACKET_RE = re.compile(r"\[\s*([a-zA-Z0-9_]+)(?:\s*,\s*#?(-?0x[0-9a-fA-F]+|-?\d+))?\s*\]")
_STACK_SLOT_EXPR_RE = re.compile(r"sp\+0x([0-9a-fA-F]+)", re.IGNORECASE)
_STACK_SLOT_INPUT_RE = re.compile(r"^(?:\[\s*)?(?:(?:sp|wsp)\s*(?:(?:\+|,\s*#?)\s*)?)?(0x[0-9a-fA-F]+|\d+)?(?:\s*\])?$", re.IGNORECASE)


def _call(obj: Any, method: str, *args: Any, default: Any = None) -> Any:
    fn = getattr(obj, method, None) if obj is not None else None
    if not callable(fn):
        return default
    try:
        return fn(*args)
    except Exception:
        return default


def _cache_get(cache: dict[tuple[int, str, int], Any], key: tuple[int, str, int]) -> Any | None:
    with _CACHE_LOCK:
        return cache.get(key)


def _cache_put(cache: dict[tuple[int, str, int], Any], key: tuple[int, str, int], value: Any) -> None:
    with _CACHE_LOCK:
        if len(cache) >= _MAX_CACHE_ENTRIES and key not in cache:
            cache.pop(next(iter(cache)), None)
        cache[key] = value


def _in_int_range(value: Any, lo: int, hi: int) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and lo <= value <= hi


def _check_page(offset: int, limit: int) -> None:
    if offset < 0 or not 1 <= limit <= 1000:
        raise ToolInputError("offset 不得小于 0，limit 必须在 1 到 1000 之间")


def _page(values: Iterable[Any], offset: int, limit: int) -> list[Any]:
    _check_page(offset, limit)
    return list(islice(values, offset, offset + limit))


def _function(api: Any, value: str) -> Any:
    if (fn := api.getFunctionContaining(_address(api, value))) is None:
        raise ToolInputError(f"地址未包含在函数中：{value}")
    return fn


def _function_for_deobfuscate(api: Any, program: Any, value: str) -> Any:
    addr_obj = _address(api, value)
    if (fn := api.getFunctionContaining(addr_obj)) is not None:
        return fn
    fm = _call(program, "getFunctionManager")
    nearest = _call(fm, "getFunctionBefore", addr_obj)
    if nearest is None and (funcs := _call(fm, "getFunctions", addr_obj, False)) is not None:
        try:
            nearest = next(iter(funcs), None)
        except Exception:
            nearest = None
    address = str(addr_obj)
    if nearest is not None:
        entry_point, safe_name = str(nearest.getEntryPoint()), repr(str(nearest.getName()))
        raise ToolInputError(
            f"地址 {address} 未包含在任何 Ghidra 函数体中（可能是 OLLVM 平坦化/孤立代码块）；"
            f"最近前置函数为 {entry_point}（不可信符号名数据：{safe_name}）。"
            f'请先调用 edit(action="function_body_add", args={{"entry_point": "{entry_point}", "start": "{address}", "end": "<end_address>"}}) '
            f'将其并入宿主函数，或调用 edit(action="function_create", args={{"address": "{address}"}}) 新建函数后再运行 inspect(kind=\'deobfuscate\', target=\'{address}\')'
        )
    raise ToolInputError(
        f"地址 {address} 未包含在任何 Ghidra 函数体中（可能是 OLLVM 平坦化/孤立代码块）。"
        f'请先调用 edit(action="function_body_add", args={{"entry_point": "<host_fn>", "start": "{address}", "end": "<end_address>"}}) '
        f'将其并入宿主函数，或调用 edit(action="function_create", args={{"address": "{address}"}}) 新建函数后再运行 inspect(kind=\'deobfuscate\', target=\'{address}\')'
    )


def _data_json(data: Any) -> dict[str, object]:
    return {"address": str(data.getAddress()), "length": int(data.getLength()), "data_type": str(data.getDataType()), "value": str(data.getDefaultValueRepresentation())}


def _comment_types() -> dict[str, Any]:
    from ghidra.program.model.listing import CommentType
    return {"eol": CommentType.EOL, "pre": CommentType.PRE, "post": CommentType.POST, "plate": CommentType.PLATE, "repeatable": CommentType.REPEATABLE}


def _is_parameter(variable: Any) -> bool:
    from ghidra.program.model.listing import Parameter
    return isinstance(variable, Parameter)


def _get_memory_mirror(workspace: Any, program_id: str) -> Any | None:
    return _call(workspace, "get_memory_mirror", program_id) or _call(workspace, "get_existing_memory_mirror", program_id)


def _open_xref_cache(workspace: Any, program_id: str) -> xref_cache.XrefCache | None:
    path = _call(workspace, "xref_cache_path", program_id)
    if path is None or not (resolved := Path(path)).is_file():
        return None
    try:
        return xref_cache.XrefCache(resolved)
    except Exception:
        return None


def _parse_int_address(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if (off := _call(value, "getOffset")) is not None:
        try:
            return int(off)
        except Exception:
            pass
    if not (text := str(value).strip()):
        return None
    text = text.rsplit(":", 1)[-1].strip() if ":" in text else text
    for base in (16 if not text.lower().startswith("0x") else 0, 0):
        try:
            return int(text, base)
        except ValueError:
            pass
    return None


def _read_bytes_from_mem(mem: Any, addr_obj: Any, length: int, *, exact: bool = False) -> bytes | None:
    get_bytes = getattr(mem, "getBytes", None) if mem is not None else None
    if not callable(get_bytes) or addr_obj is None:
        return None
    buf = bytearray(length)
    try:
        count = get_bytes(addr_obj, buf)
        out = bytes(buf[: max(0, count)]) if isinstance(count, int) else bytes(buf)
        return out if (not exact or (count == length if isinstance(count, int) else len(out) == length)) else None
    except TypeError:
        raw = get_bytes(addr_obj, length)
        out = bytes(raw) if raw is not None else None
        return out if out is not None and (not exact or len(out) == length) else None


def _read_program_bytes(workspace: Any, program_id: str, api: Any, program: Any, address: str, length: int) -> bytes:
    if (mirrored := _call(_get_memory_mirror(workspace, program_id), "read_bytes", address, length)) is not None:
        return bytes(mirrored[1])
    if (raw := _read_bytes_from_mem(_call(program, "getMemory"), _address(api, address), length)) is not None:
        return raw
    raise ToolInputError(f"无法从程序内存读取地址：{address}")


def _is_call_flow_ref(ref: Any) -> bool:
    return bool(_call(_call(ref, "getFlowType"), "isCall", default=False))


def _program_image_base(program: Any) -> int | None:
    return _parse_int_address(base) if (base := _call(program, "getImageBase")) is not None else None


def _extract_ghidra_operand_meta(insn: Any) -> tuple[tuple[str, ...] | None, tuple[dict[str, Any], ...]]:
    try:
        num_ops = int(raw_num) if (raw_num := _call(insn, "getNumOperands")) is not None else 0
    except Exception:
        return None, ()
    if num_ops <= 0:
        return None, ()
    op_reprs: list[str] = []
    meta_list: list[dict[str, Any]] = []
    for i in range(num_ops):
        raw_r = _call(insn, "getDefaultOperandRepresentation", i)
        op_repr = str(raw_r).strip() if raw_r is not None else ""
        regs: list[str] = []
        reg_bits: dict[str, int] = {}
        scalars: list[int] = []
        addresses: list[int] = []
        for obj in _call(insn, "getOpObjects", i) or ():
            gu, gs = getattr(obj, "getUnsignedValue", None), getattr(obj, "getSignedValue", None)
            go, gb, gn = getattr(obj, "getOffset", None), getattr(obj, "getBitLength", None), getattr(obj, "getName", None)
            try:
                if callable(gu) or callable(gs):
                    scalars.append(int(gu() if callable(gu) else gs()))
                elif callable(go):
                    addresses.append(int(go()))
                elif callable(gb) or callable(gn):
                    if rname := str(gn() if callable(gn) else obj).strip():
                        regs.append(rname)
                        if callable(gb):
                            reg_bits[rname] = int(gb())
            except Exception:
                pass
        if op_repr:
            op_reprs.append(op_repr)
        meta_list.append({"repr": op_repr, "regs": tuple(regs), "reg_bits": reg_bits, "scalars": tuple(scalars), "addresses": tuple(addresses)})
    return (tuple(op_reprs) if op_reprs else None), tuple(meta_list)


def _new_pseudo_disassembler(program: Any) -> Any:
    from ghidra.app.util import PseudoDisassembler
    return PseudoDisassembler(program)


def _instruction_alignment(program: Any) -> int:
    try:
        val = int(raw) if (raw := _call(_call(program, "getLanguage"), "getInstructionAlignment")) is not None else 0
        return val if val > 0 else 4
    except Exception:
        return 4


def _exec_block_bounds(program: Any, addr_obj: Any) -> tuple[bool, int | None]:
    if (blk := _call(_call(program, "getMemory"), "getBlock", addr_obj)) is None:
        return False, None
    if any(callable(getattr(blk, f, None)) and not bool(_call(blk, f, default=False)) for f in ("isExecute", "isInitialized")):
        return False, None
    return True, (_parse_int_address(end) if (end := _call(blk, "getEnd")) is not None else None)


def _next_function_entry(program: Any, after_addr: Any, after_int: int) -> int | None:
    if (funcs := _call(_call(program, "getFunctionManager"), "getFunctions", after_addr, True)) is None:
        return None
    try:
        for fn in islice(funcs, 8):
            if (ei := _parse_int_address(_call(fn, "getEntryPoint"))) is not None and ei > after_int:
                return ei
    except Exception:
        return None
    return None


def _insn_mnem_and_fallback(insn: Any) -> tuple[str, str, str]:
    full_text = str(insn)
    if callable(mnem_fn := getattr(insn, "getMnemonicString", None)):
        mnem = str(mnem_fn())
        return mnem, (full_text[len(mnem) :].strip() if full_text.startswith(mnem) else ""), full_text
    parts = full_text.split(None, 1)
    return (parts[0] if parts else ""), (parts[1] if len(parts) > 1 else ""), full_text


def _make_instruction_node(insn: Any) -> ollvm_strip.InstructionNode:
    mnem, fallback, full_text = _insn_mnem_and_fallback(insn)
    struct_ops, op_meta = _extract_ghidra_operand_meta(insn)
    return ollvm_strip.InstructionNode(
        address=_parse_int_address(insn.getAddress()) or 0,
        mnemonic=mnem,
        operands=struct_ops if struct_ops is not None else fallback,
        text=full_text,
        operand_meta=op_meta,
    )


def _is_branch_or_terminator(mnem_lower: str) -> tuple[bool, bool]:
    if mnem_lower in _RET_MNEMS or mnem_lower in _UNCOND_BRANCH_MNEMS:
        return True, False
    if mnem_lower in _CALL_MNEMS:
        return False, True
    return (True, True) if mnem_lower.startswith(_COND_BRANCH_PREFIXES) and mnem_lower != "jmp" else (False, True)


def _extract_branch_target_int(insn: ollvm_strip.InstructionNode) -> int | None:
    for meta in insn.operand_meta:
        if addrs := meta.get("addresses"):
            return int(addrs[0])
    ops_text = ", ".join(insn.operands) if isinstance(insn.operands, tuple) else str(insn.operands)
    if matches := _HEX_TARGET_RE.findall(ops_text):
        try:
            return int(matches[-1], 16)
        except ValueError:
            pass
    return None


def _build_basic_blocks_from_insns(insns: list[ollvm_strip.InstructionNode], *, default_step: int = 4) -> list[ollvm_strip.BasicBlockNode]:
    if not insns:
        return []
    ordered = sorted(insns, key=lambda n: n.address)
    addr_set, leaders, term_targets = {n.address for n in ordered}, {ordered[0].address}, {}
    for idx, node in enumerate(ordered):
        mnem = node.mnemonic.strip().lower()
        is_term, has_ft = _is_branch_or_terminator(mnem)
        if not is_term:
            continue
        succs: list[int] = []
        if mnem not in _RET_MNEMS and not mnem.startswith(("br", "bx")) and (tgt := _extract_branch_target_int(node)) is not None:
            succs.append(tgt)
            if tgt in addr_set:
                leaders.add(tgt)
        if idx + 1 < len(ordered):
            next_addr = ordered[idx + 1].address
            leaders.add(next_addr)
            if has_ft:
                succs.append(next_addr)
        term_targets[node.address] = succs

    blocks: list[ollvm_strip.BasicBlockNode] = []
    cur: list[ollvm_strip.InstructionNode] = []

    def _flush(next_addr: int | None) -> None:
        if not cur:
            return
        last = cur[-1]
        end_a = next_addr if next_addr is not None and 0 < next_addr - last.address <= 16 else last.address + default_step
        is_term, _ = _is_branch_or_terminator(last.mnemonic.strip().lower())
        succs = tuple(dict.fromkeys(term_targets.get(last.address, ()))) if is_term else ((next_addr,) if next_addr is not None else ())
        blocks.append(ollvm_strip.BasicBlockNode(address=cur[0].address, end_address=end_a, successors=succs, instructions=tuple(cur)))
        cur.clear()

    for idx, node in enumerate(ordered):
        if cur and node.address in leaders:
            _flush(node.address)
        cur.append(node)
        if _is_branch_or_terminator(node.mnemonic.strip().lower())[0]:
            _flush(ordered[idx + 1].address if idx + 1 < len(ordered) else None)
    _flush(None)
    return blocks


def _walk_disasm_range(
    program: Any,
    base_addr: Any,
    base_int: int,
    start_int: int,
    end_int: int,
    *,
    max_insns: int,
    skip_addrs: set[int] | frozenset[int] = frozenset(),
    stop_on_data: bool = False,
    eager_pseudo: bool = False,
    stop_on_other_func_entry: int | None = None,
    stop_on_any_func: bool = False,
) -> tuple[list[tuple[Any, bool]], bool, bool]:
    alignment, listing, add_fn = _instruction_alignment(program), _call(program, "getListing"), getattr(base_addr, "add", None)
    fm = _call(program, "getFunctionManager") if (stop_on_other_func_entry is not None or stop_on_any_func) else None
    pseudo, pseudo_tried = None, eager_pseudo
    if eager_pseudo:
        try:
            pseudo = _new_pseudo_disassembler(program)
        except Exception:
            return [], False, False
        if not callable(getattr(pseudo, "disassemble", None)) or not callable(add_fn):
            return [], False, False
    if (cursor := base_addr if start_int == base_int else _call(base_addr, "add", start_int - base_int)) is None:
        return [], False, False

    out: list[tuple[Any, bool]] = []
    cur_int, fails, hit_fail_limit, stopped_early = start_int, 0, False, False
    while cur_int < end_int and len(out) < max_insns:
        if fm is not None and (owner := _call(fm, "getFunctionContaining", cursor)) is not None:
            owner_entry = _parse_int_address(_call(owner, "getEntryPoint"))
            if stop_on_any_func or (stop_on_other_func_entry is not None and owner_entry != stop_on_other_func_entry):
                stopped_early = True
                break
        if cur_int in skip_addrs:
            step = alignment
        else:
            if stop_on_data and _call(listing, "getDefinedDataContaining", cursor) is not None:
                stopped_early = True
                break
            ins, from_pseudo = _call(listing, "getInstructionAt", cursor), False
            if ins is None:
                if not stop_on_data and _call(listing, "getDefinedDataContaining", cursor) is not None:
                    step = alignment
                else:
                    if not pseudo_tried:
                        pseudo_tried = True
                        try:
                            pseudo = _new_pseudo_disassembler(program)
                        except Exception:
                            pseudo = None
                    if (ins := _call(pseudo, "disassemble", cursor)) is not None:
                        from_pseudo = True
                    if ins is None:
                        fails += 1
                        if fails >= _MAX_CONSEC_FAILS:
                            hit_fail_limit = True
                            stopped_early = True
                            break
                        step = alignment
            if ins is not None:
                fails = 0
                out.append((ins, from_pseudo))
                raw_len = _call(ins, "getLength")
                step = max(1, int(raw_len)) if raw_len is not None else alignment
        cur_int += step
        if not callable(add_fn):
            stopped_early = True
            break
        try:
            cursor = add_fn(cur_int - base_int)
        except Exception:
            stopped_early = True
            break
    budget_exhausted = (not stopped_early) and len(out) >= max_insns and cur_int < end_int
    return out, hit_fail_limit, budget_exhausted


def _fill_undefined_tail_blocks(program: Any, function: Any, existing_nodes: list[ollvm_strip.BasicBlockNode]) -> list[ollvm_strip.BasicBlockNode]:
    entry_obj = _call(function, "getEntryPoint")
    entry_int = _parse_int_address(entry_obj) if entry_obj is not None else None
    is_exec, blk_end = _exec_block_bounds(program, entry_obj) if entry_int is not None else (False, None)
    if entry_int is None or not is_exec or blk_end is None:
        return existing_nodes
    alignment = _instruction_alignment(program)
    existing_addrs = {ins.address for blk in existing_nodes for ins in blk.instructions}
    max_end = max([entry_int] + [b.end_address for b in existing_nodes] + [a + alignment for a in existing_addrs])
    tail_start = max_end + ((-max_end) % alignment)
    next_fn = _next_function_entry(program, entry_obj, max(entry_int, tail_start - 1))
    tail_limit = min(entry_int + _MAX_SCAN_BYTES, blk_end + 1, next_fn if next_fn is not None else blk_end + 1)
    if tail_limit <= tail_start:
        return existing_nodes
    walked, _, _ = _walk_disasm_range(program, entry_obj, entry_int, tail_start, tail_limit, max_insns=_MAX_SCAN_INSNS, skip_addrs=existing_addrs, stop_on_data=True, eager_pseudo=True)
    if not walked:
        return existing_nodes
    seen, merged = {b.address for b in existing_nodes}, list(existing_nodes)
    for tb in _build_basic_blocks_from_insns([_make_instruction_node(ins) for ins, _ in walked], default_step=alignment):
        if tb.address not in seen:
            seen.add(tb.address)
            merged.append(tb)
    return merged


def _extract_basic_blocks_for_strip(program: Any, function: Any) -> list[ollvm_strip.BasicBlockNode]:
    body, listing = function.getBody(), program.getListing()
    try:
        from ghidra.program.model.block import BasicBlockModel
        from ghidra.util.task import TaskMonitor

        code_blocks = BasicBlockModel(program).getCodeBlocksContaining(body, TaskMonitor.DUMMY)
        nodes: list[ollvm_strip.BasicBlockNode] = []
        while code_blocks.hasNext():
            block = code_blocks.next()
            succs, dests = [], block.getDestinations(TaskMonitor.DUMMY)
            while dests.hasNext():
                ref = dests.next()
                if not _is_call_flow_ref(ref) and (da := ref.getDestinationAddress()) is not None and body.contains(da):
                    succs.append(int(da.getOffset()))
            nodes.append(ollvm_strip.BasicBlockNode(int(block.getMinAddress().getOffset()), int(block.getMaxAddress().getOffset()) + 1, tuple(succs), tuple(_make_instruction_node(i) for i in listing.getInstructions(block, True))))
        return _fill_undefined_tail_blocks(program, function, nodes)
    except ImportError:
        pass
    if (raw := _call(function, "getBasicBlocks")) is not None and (raw_list := list(raw)) and isinstance(raw_list[0], ollvm_strip.BasicBlockNode):
        return _fill_undefined_tail_blocks(program, function, raw_list)
    insns = [_make_instruction_node(i) for i in listing.getInstructions(body, True)] if listing is not None and callable(getattr(listing, "getInstructions", None)) else []
    base = _build_basic_blocks_from_insns(insns, default_step=_instruction_alignment(program)) if insns else []
    return _fill_undefined_tail_blocks(program, function, base)


def _canon_reg(name: str, arch: str) -> str:
    reg = name.strip().lower()
    if arch == "arm64":
        if reg in ("wsp", "sp"):
            return "sp"
        if reg in ("wzr", "xzr"):
            return "xzr"
        if len(reg) >= 2 and reg[0] == "w" and reg[1:].isdigit():
            return f"x{reg[1:]}"
    elif arch == "arm32" and reg == "r13":
        return "sp"
    return reg


def _reg_size_bytes(reg: str) -> int:
    r = reg.strip().lower()
    return 16 if r.startswith("q") else (8 if r.startswith(("x", "d")) else 4)


def _parse_imm_token(token: str) -> int | None:
    if (m := _IMM_RE.match(token.strip())) is None:
        return None
    try:
        return int(m.group(1), 0)
    except ValueError:
        return None


def _parse_lsl(ops: list[str], index: int) -> int:
    return int(lm.group(1), 0) if len(ops) > index and (lm := _LSL_RE.search(ops[index])) else 0


def _parse_mem_bracket(operands: str, arch: str) -> tuple[str, int] | None:
    return (_canon_reg(m.group(1), arch), int(m.group(2), 0) if m.group(2) else 0) if (m := _MEM_BRACKET_RE.search(operands)) else None


def _parse_stack_slot_offset(spec: str | int) -> int:
    if isinstance(spec, bool):
        raise ToolInputError("stack_slots 条目必须是栈偏移字符串或非负整数")
    if isinstance(spec, int):
        if spec < 0:
            raise ToolInputError("stack_slots 偏移不得为负数")
        return spec
    if not (text := str(spec).strip()):
        raise ToolInputError("stack_slots 条目不能为空")
    if text.lower() in ("sp", "wsp", "[sp]", "[wsp]"):
        return 0
    if (m := _STACK_SLOT_INPUT_RE.match(text)) is None or not m.group(1):
        raise ToolInputError("无法解析 stack_slots 条目")
    try:
        val = int(m.group(1), 0)
    except ValueError:
        raise ToolInputError("无法解析 stack_slots 条目") from None
    if val < 0:
        raise ToolInputError("stack_slots 偏移不得为负数")
    return val


def _format_stack_slot(offset: int) -> str:
    return "sp" if offset == 0 else (f"sp+0x{offset:x}" if offset > 0 else f"sp-0x{-offset:x}")


def _split_asm_operands(operands_str: str) -> list[str]:
    parts, cur, depth = [], [], 0
    for ch in operands_str:
        if ch == "," and depth == 0:
            if part := "".join(cur).strip():
                parts.append(part)
            cur.clear()
        else:
            depth = depth + 1 if ch == "[" else (max(0, depth - 1) if ch == "]" else depth)
            cur.append(ch)
    if tail := "".join(cur).strip():
        parts.append(tail)
    return parts


def _detect_abi_arch(program: Any, records: list[dict[str, Any]]) -> str:
    if (lid_raw := _call(program, "getLanguageID")) is not None:
        lid = str(lid_raw).lower()
        for arch, pats in (("arm64", ("aarch64", "arm64")), ("arm32", ("arm", "thumb")), ("x86_64", ("x86:le:64", "x86_64"))):
            if any(p in lid for p in pats):
                return arch
    for rec in records[:64]:
        text = str(rec.get("text", "")).lower()
        for arch, pat in (("arm64", r"\b[xw](?:[0-9]|[12][0-9]|30)\b"), ("arm32", r"\br(?:[0-9]|1[0-2])\b"), ("x86_64", r"\b(?:rdi|rsi|rdx|rcx|rax|rsp)\b")):
            if re.search(pat, text):
                return arch
    return "arm64"


def _insn_to_callsite_record(insn: Any) -> dict[str, Any]:
    addr_obj = insn.getAddress()
    mnem_raw, fallback, full_text = _insn_mnem_and_fallback(insn)
    mnem, operands_str = mnem_raw.strip(), fallback
    if callable(getattr(insn, "getMnemonicString", None)):
        num_fn, op_fn = getattr(insn, "getNumOperands", None), getattr(insn, "getDefaultOperandRepresentation", None)
        if callable(num_fn) and callable(op_fn):
            try:
                operands_str = ", ".join(o for i in range(int(num_fn())) if (o := str(op_fn(i)).strip()))
            except Exception:
                operands_str = fallback
        if full_text == mnem and operands_str:
            full_text = f"{mnem} {operands_str}"
    raw_len = _call(insn, "getLength")
    return {
        "address_int": _parse_int_address(addr_obj) or 0,
        "address": str(addr_obj),
        "mnemonic": mnem.lower(),
        "operands": operands_str,
        "text": full_text,
        "length": max(1, int(raw_len)) if raw_len is not None else 4,
        "flows": tuple(fi for fl in (_call(insn, "getFlows") or ()) if (fi := _parse_int_address(fl)) is not None),
    }


def _iter_ghidra_or_py(obj: Any) -> Iterable[Any]:
    if obj is None:
        return ()
    if callable(getattr(obj, "hasNext", None)) and callable(getattr(obj, "next", None)):
        def _gen() -> Iterable[Any]:
            while obj.hasNext():
                yield obj.next()
        return _gen()
    try:
        return iter(obj)
    except TypeError:
        return ()


def _function_body_ranges(func: Any) -> list[tuple[int, int]]:
    body = _call(func, "getBody")
    if body is None:
        return []
    raw_ranges: list[tuple[int, int]] = []
    if (rng_it := _call(body, "getAddressRanges")) is not None:
        for rng in _iter_ghidra_or_py(rng_it):
            if isinstance(rng, tuple) and len(rng) == 2:
                lo, hi = _parse_int_address(rng[0]), _parse_int_address(rng[1])
            else:
                lo = _parse_int_address(_call(rng, "getMinAddress"))
                hi = _parse_int_address(_call(rng, "getMaxAddress"))
            if lo is not None and hi is not None and hi >= lo:
                raw_ranges.append((lo, hi + 1))
    if not raw_ranges:
        lo = _parse_int_address(_call(body, "getMinAddress"))
        if lo is None:
            lo = _parse_int_address(_call(func, "getEntryPoint"))
        hi = _parse_int_address(_call(body, "getMaxAddress"))
        if lo is not None and hi is not None and hi >= lo:
            raw_ranges.append((lo, hi + 1))
    if not raw_ranges:
        return []
    raw_ranges.sort()
    merged: list[tuple[int, int]] = [raw_ranges[0]]
    for lo, hi in raw_ranges[1:]:
        prev_lo, prev_hi = merged[-1]
        if lo <= prev_hi:
            merged[-1] = (prev_lo, max(prev_hi, hi))
        else:
            merged.append((lo, hi))
    return merged


def _collect_range_instructions(
    api: Any,
    program: Any,
    base_addr: Any,
    start_int: int,
    end_int: int,
    *,
    function: Any | None = None,
    max_insns: int = _MAX_SCAN_INSNS,
    stop_on_data: bool = False,
    stop_on_other_func_entry: int | None = None,
    stop_on_any_func: bool = False,
) -> tuple[list[dict[str, Any]], int, int, bool]:
    base_int, listing = _parse_int_address(base_addr) or start_int, _call(program, "getListing")
    start_addr = base_addr if start_int == base_int else (_call(base_addr, "add", start_int - base_int) or _call(api, "toAddr", f"0x{start_int:x}") or base_addr)
    records, seen = [], set()
    budget_exhausted = False

    def _scan_listing(*, break_past_end: bool) -> None:
        nonlocal budget_exhausted
        if listing is None or not callable(getattr(listing, "getInstructions", None)):
            return
        src = listing.getInstructions(function.getBody(), True) if function is not None and callable(getattr(function, "getBody", None)) else listing.getInstructions(start_addr, True)
        for insn in src:
            rec = _insn_to_callsite_record(insn)
            ai = rec["address_int"]
            if ai >= end_int:
                if break_past_end:
                    break
                continue
            if ai < start_int or ai in seen:
                continue
            if len(records) >= max_insns:
                budget_exhausted = True
                break
            seen.add(ai)
            records.append(rec)

    if not callable(getattr(listing, "getInstructionAt", None)) and listing is not None and callable(getattr(listing, "getInstructions", None)):
        _scan_listing(break_past_end=True)
        return records, (records[-1]["address_int"] + records[-1]["length"] if records else start_int), 0, budget_exhausted
    walked, hit_fail_limit, budget_exhausted = _walk_disasm_range(
        program, base_addr, base_int, start_int, end_int,
        max_insns=max_insns, stop_on_data=stop_on_data,
        stop_on_other_func_entry=stop_on_other_func_entry, stop_on_any_func=stop_on_any_func,
    )
    pseudo_count = 0
    for ins, from_pseudo in walked:
        rec = _insn_to_callsite_record(ins)
        if rec["address_int"] not in seen:
            seen.add(rec["address_int"])
            records.append(rec)
            pseudo_count += int(from_pseudo)
    if hit_fail_limit and not records:
        _scan_listing(break_past_end=False)
    return records, (records[-1]["address_int"] + records[-1]["length"] if records else start_int), pseudo_count, budget_exhausted


def _resolve_callee_info(program: Any, api: Any, rec: dict[str, Any]) -> tuple[str, str | None, bool]:
    mnem, ops_str = rec["mnemonic"], str(rec["operands"]).strip()
    is_indirect = mnem in {"blr", "blraa", "blrab", "blraaz", "blrabz"} or (
        mnem in {"blx", "call", "callq"} and bool(re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]{0,4}", ops_str)) and not ops_str.lower().startswith("0x")
    )
    if is_indirect:
        return ops_str or mnem, None, True
    target_int: int | None = int(rec["flows"][0]) if rec["flows"] else _parse_imm_token(ops_str)
    if target_int is None and ops_str.lower().startswith(("0x", "ram:")) and (m := _HEX_TARGET_RE.search(ops_str)):
        try:
            target_int = int(m.group(1), 16)
        except ValueError:
            target_int = None
    if target_int is None:
        return ops_str, ops_str or None, False
    addr_hex = f"0x{target_int:x}"
    addr_obj = _call(api, "toAddr", addr_hex)
    sym_obj = (_call(_call(program, "getFunctionManager"), "getFunctionAt", addr_obj) or _call(_call(program, "getSymbolTable"), "getPrimarySymbol", addr_obj)) if addr_obj is not None else None
    return addr_hex, (str(sym_obj.getName()) if sym_obj is not None else None), False


def _callee_matches_filter(callee_filter: str, callee_addr: str, callee_sym: str | None, ops_str: str) -> bool:
    if not (needle := callee_filter.strip().lower()):
        return True
    needle_hex = needle.removeprefix("0x").lstrip("0") or "0"
    return any((low := c.lower()) and (needle in low or (low.startswith("0x") and (low.removeprefix("0x").lstrip("0") or "0") == needle_hex)) for c in (callee_addr, callee_sym or "", ops_str))


def _extract_call_arg_setup(records: list[dict[str, Any]], call_idx: int, context_insns: int, arch: str) -> dict[str, str]:
    win_start = max(0, call_idx - context_insns)
    for i in range(call_idx - 1, win_start - 1, -1):
        if (
            records[i]["mnemonic"] in (_CALL_MNEMS | _UNCOND_BRANCH_MNEMS | _RET_MNEMS)
            or records[i]["address_int"] + records[i]["length"] < records[i + 1]["address_int"]
        ):
            win_start = i + 1
            break
    reg_expr: dict[str, str] = {}
    reg_int: dict[str, int] = {}
    reg_sp: dict[str, int] = {"sp": 0}

    def _set(rd: str, expr: str, *, iv: int | None = None, sp: int | None = None) -> None:
        reg_expr[rd] = expr
        if iv is not None:
            reg_int[rd] = iv
        else:
            reg_int.pop(rd, None)
        if sp is not None:
            reg_sp[rd] = sp
        else:
            reg_sp.pop(rd, None)

    def _copy(rd: str, src: str) -> None:
        if src == "xzr":
            _set(rd, "0x0", iv=0)
        elif src in reg_sp:
            _set(rd, _format_stack_slot(reg_sp[src]), sp=reg_sp[src])
        elif src in reg_int:
            _set(rd, f"0x{reg_int[src]:x}", iv=reg_int[src])
        else:
            _set(rd, reg_expr.get(src, src))

    for rec in records[win_start:call_idx]:
        mnem, ops = rec["mnemonic"], _split_asm_operands(rec["operands"])
        if not ops:
            continue
        if mnem in {"adrp", "adr"} and len(ops) >= 2:
            rd, val = _canon_reg(ops[0], arch), _parse_imm_token(ops[1])
            if val is None and (mh := _HEX_TARGET_RE.search(ops[1])):
                try:
                    val = int(mh.group(1), 16)
                except ValueError:
                    val = None
            _set(rd, f"0x{val:x}", iv=val) if val is not None else _set(rd, ops[1])
        elif mnem in {"movz", "movn", "movk", "mov"} and len(ops) >= 2:
            rd, mask = _canon_reg(ops[0], arch), (0xFFFFFFFF if ops[0].strip().lower().startswith("w") else 0xFFFFFFFFFFFFFFFF)
            if (imm := _parse_imm_token(ops[1])) is not None:
                shift = _parse_lsl(ops, 2)
                val = (((reg_int.get(rd, 0) & ~(0xFFFF << shift)) | ((imm & 0xFFFF) << shift)) if mnem == "movk" else ((~(imm << shift)) if mnem == "movn" else (imm << shift))) & mask
                _set(rd, f"0x{val:x}", iv=val)
            else:
                _copy(rd, _canon_reg(ops[1], arch))
        elif mnem == "orr" and len(ops) >= 3 and _canon_reg(ops[1], arch) == "xzr":
            rd, imm = _canon_reg(ops[0], arch), _parse_imm_token(ops[2])
            _set(rd, f"0x{imm:x}", iv=imm) if imm is not None else _copy(rd, _canon_reg(ops[2], arch))
        elif mnem in {"add", "adds", "sub", "subs"} and len(ops) >= 3 and (imm := _parse_imm_token(ops[2])) is not None:
            rd, rn = _canon_reg(ops[0], arch), _canon_reg(ops[1], arch)
            delta = (imm << _parse_lsl(ops, 3)) * (-1 if mnem.startswith("sub") else 1)
            if rn in reg_sp:
                _set(rd, _format_stack_slot(reg_sp[rn] + delta), sp=reg_sp[rn] + delta)
            elif rn in reg_int:
                val = (reg_int[rn] + delta) & (0xFFFFFFFF if ops[0].strip().lower().startswith("w") else 0xFFFFFFFFFFFFFFFF)
                _set(rd, f"0x{val:x}", iv=val)
            else:
                _set(rd, f"{rn}{'+' if delta >= 0 else '-'}0x{abs(delta):x}")
        elif mnem in _LOAD_MNEMS and (mem := _parse_mem_bracket(rec["operands"], arch)) is not None:
            base, off = mem
            targets = [(_canon_reg(ops[0], arch), off), (_canon_reg(ops[1], arch), off + _reg_size_bytes(ops[0]))] if mnem == "ldp" and len(ops) >= 3 else ([(_canon_reg(ops[0], arch), off)] if len(ops) >= 2 else [])
            for rt, soff in targets:
                if base in reg_sp:
                    expr = f"*({_format_stack_slot(reg_sp[base] + soff)})"
                elif base in reg_int:
                    expr = f"*(0x{reg_int[base] + soff:x})"
                else:
                    expr = f"*({base})" if soff == 0 else f"*({base}{'+' if soff > 0 else '-'}0x{abs(soff):x})"
                _set(rt, expr)
        elif not mnem.startswith(("str", "stp", "stur", "cmp", "cmn", "tst", "b", "cb", "tb")) and (rd := _canon_reg(ops[0], arch)) != "sp":
            _set(rd, rec["text"])
    return {reg: reg_expr[reg] for reg in _ABI_ARG_REGS.get(arch, _ABI_ARG_REGS["x86_64"]) if reg in reg_expr}


def _extract_post_use(records: list[dict[str, Any]], call_idx: int, arch: str) -> list[dict[str, str]]:
    ret_re, uses = _RET_REG_RES.get(arch, _RET_REG_RES["x86_64"]), []
    for rec in records[call_idx + 1 : call_idx + 3]:
        if (mnem := rec["mnemonic"]) in _CALL_MNEMS:
            break
        ops = _split_asm_operands(rec["operands"])
        read_text = rec["operands"] if mnem.startswith(("str", "stp", "stur", "cmp", "cmn", "tst", "cb", "tb", "ret")) or len(ops) < 2 else ", ".join(ops[1:])
        if ret_re.search(read_text):
            uses.append({"address": rec["address"], "insn": rec["text"]})
        if mnem in _UNCOND_BRANCH_MNEMS or mnem in _RET_MNEMS:
            break
    return uses


def _build_stack_slot_timeline(records: list[dict[str, Any]], tracked_offsets: list[int], arch: str) -> dict[str, list[dict[str, str]]]:
    if not tracked_offsets:
        return {}
    tracked_set, sp_derived = set(tracked_offsets), {"sp": 0}
    timeline: dict[str, list[dict[str, str]]] = {_format_stack_slot(off): [] for off in tracked_offsets}

    def _emit(slot_off: int, rec: dict[str, Any], op: str, reg: str) -> None:
        if slot_off in tracked_set and len(bucket := timeline[_format_stack_slot(slot_off)]) < _MAX_EVENTS_PER_SLOT:
            bucket.append({"address": rec["address"], "op": op, "reg": reg, "insn": rec["text"]})

    for rec in records:
        mnem, ops = rec["mnemonic"], _split_asm_operands(rec["operands"])
        if not ops:
            continue
        if mnem in _CALL_MNEMS:
            sp_derived = {"sp": 0}
        elif mnem in {"add", "adds", "sub", "subs"} and len(ops) >= 3:
            rd, rn, imm = _canon_reg(ops[0], arch), _canon_reg(ops[1], arch), _parse_imm_token(ops[2])
            if imm is not None and rn in sp_derived and rd != "sp":
                sp_derived[rd] = sp_derived[rn] + (imm << _parse_lsl(ops, 3)) * (-1 if mnem.startswith("sub") else 1)
                _emit(sp_derived[rd], rec, "addr_of", ops[0].strip())
            elif rd != "sp":
                sp_derived.pop(rd, None)
        elif mnem == "mov" and len(ops) >= 2:
            rd, rm = _canon_reg(ops[0], arch), _canon_reg(ops[1], arch)
            if rm in sp_derived and rd != "sp":
                sp_derived[rd] = sp_derived[rm]
                _emit(sp_derived[rd], rec, "addr_of", ops[0].strip())
            elif rd != "sp":
                sp_derived.pop(rd, None)
        elif mnem in _STORE_MNEMS or mnem in _LOAD_MNEMS:
            is_load = mnem in _LOAD_MNEMS
            if (mem := _parse_mem_bracket(rec["operands"], arch)) is not None and mem[0] in sp_derived:
                base_off, op_kind = sp_derived[mem[0]] + mem[1], ("read" if is_load else "write")
                if mnem in {"stp", "ldp"} and len(ops) >= 3:
                    _emit(base_off, rec, op_kind, ops[0].strip())
                    _emit(base_off + _reg_size_bytes(ops[0]), rec, op_kind, ops[1].strip())
                elif len(ops) >= 2:
                    _emit(base_off, rec, op_kind, ops[0].strip())
            if is_load:
                for tok in (ops[:2] if mnem == "ldp" and len(ops) >= 2 else ops[:1]):
                    sp_derived.pop(_canon_reg(tok, arch), None)
        elif not mnem.startswith(("cmp", "cmn", "tst", "b", "cb", "tb")) and (rd := _canon_reg(ops[0], arch)) != "sp":
            sp_derived.pop(rd, None)
    return timeline


def register_inspection_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def data_list(program_id: str, contains_type: str | None = None, offset: int = 0, limit: int = 100) -> list[dict[str, object]]:
        values = workspace.get(program_id).getCurrentProgram().getListing().getDefinedData(True)
        if contains_type is not None:
            needle = contains_type.casefold()
            values = (item for item in values if needle in str(item.getDataType()).casefold())
        return [_data_json(item) for item in _page(values, offset, limit)]

    def data_get(program_id: str, address: str) -> dict[str, object]:
        api = workspace.get(program_id)
        if (data := api.getCurrentProgram().getListing().getDefinedDataContaining(_address(api, address))) is None:
            raise ToolInputError(f"地址没有已定义数据：{address}")
        return _data_json(data)

    def comments_list(program_id: str, offset: int = 0, limit: int = 100) -> list[dict[str, str]]:
        program = workspace.get(program_id).getCurrentProgram()
        listing = program.getListing()
        addrs = listing.getCommentAddressIterator(program.getMemory(), True)
        return _page(({"address": str(a), "kind": n, "text": str(t)} for a in addrs for n, k in _comment_types().items() if (t := listing.getComment(k, a)) is not None), offset, limit)

    def variables_list(program_id: str, address: str) -> list[dict[str, object]]:
        return [
            {"name": str(v.getName()), "data_type": str(v.getDataType()), "storage": str(v.getVariableStorage()), "role": "parameter" if _is_parameter(v) else "local", "comment": None if v.getComment() is None else str(v.getComment())}
            for v in _function(workspace.get(program_id), address).getAllVariables()
        ]

    def pcode_list(program_id: str, address: str, limit: int = 1000) -> list[dict[str, object]]:
        if not 1 <= limit <= 10_000:
            raise ToolInputError("limit 必须在 1 到 10000 之间")
        api = workspace.get(program_id)
        insns = api.getCurrentProgram().getListing().getInstructions(_function(api, address).getBody(), True)
        return [{"address": str(i.getAddress()), "ops": [str(op) for op in i.getPcode()]} for i in islice(insns, limit)]

    def data_types_list(program_id: str, contains: str | None = None, offset: int = 0, limit: int = 100) -> list[dict[str, object]]:
        values = workspace.get(program_id).getCurrentProgram().getDataTypeManager().getAllDataTypes()
        if contains is not None:
            needle = contains.casefold()
            values = (item for item in values if needle in str(item.getPathName()).casefold())
        return [{"name": str(i.getName()), "path": str(i.getPathName()), "length": int(i.getLength()), "description": str(i.getDescription())} for i in _page(values, offset, limit)]

    def function_tags(program_id: str, address: str) -> list[dict[str, str]]:
        return [{"name": str(t.getName()), "comment": str(t.getComment())} for t in sorted(_function(workspace.get(program_id), address).getTags(), key=lambda t: str(t.getName()))]

    def bookmarks_list(program_id: str, offset: int = 0, limit: int = 100) -> list[dict[str, str]]:
        values = workspace.get(program_id).getCurrentProgram().getBookmarkManager().getBookmarksIterator()
        return [{"address": str(b.getAddress()), "type": str(b.getTypeString()), "category": str(b.getCategory()), "comment": str(b.getComment())} for b in _page(values, offset, limit)]

    def ollvm_scan(program_id: str, min_score: int = 30, obf_type: str | None = None, limit: int = 50, offset: int = 0, summary_only: bool = False) -> dict[str, Any]:
        _check_page(offset, limit)
        if not _in_int_range(min_score, 0, 100):
            raise ToolInputError("min_score 必须在 0 到 100 之间")
        obf_norm = str(obf_type).strip().lower() if obf_type is not None else None
        if obf_norm is not None and obf_norm not in {"cff", "bcf", "mba", "overall", "size"}:
            value = obf_type
            raise ToolInputError(f"无效的 obf_type：{value}（支持 cff、bcf、mba、overall、size）")
        sort_by = obf_norm or "overall"
        cache_key = (id(workspace), program_id, search_index.get_program_generation(program_id))
        if (base_scan := _cache_get(_OLLVM_RADAR_CACHE, cache_key)) is None:
            program = workspace.get(program_id).getCurrentProgram()
            functions = _call(program, "getFunctionManager")
            if functions is None:
                functions = _call(workspace, "load_seed_catalog", program_id)
            mem_blocks = _call(_call(program, "getMemory"), "getBlocks")
            xc = _open_xref_cache(workspace, program_id)
            try:
                base_scan = ollvm_radar.scan_program_ollvm(
                    _get_memory_mirror(workspace, program_id) or b"",
                    functions if functions is not None else (),
                    xref_cache=xc,
                    memory_blocks=list(mem_blocks) if mem_blocks is not None else None,
                    min_score=0,
                    sort_by="overall",
                    limit=100_000,
                    offset=0,
                )
            finally:
                if xc is not None:
                    xc.close()
            _cache_put(_OLLVM_RADAR_CACHE, cache_key, base_scan)
            _cache_put(_BSS_GUARD_CACHE, cache_key, frozenset(int(g["address_int"]) for g in base_scan.get("bss_guards", ()) if isinstance(g, dict) and isinstance(g.get("address_int"), int)))

        all_findings = list(base_scan.get("findings", ()))
        if sort_by in {"cff", "bcf", "mba"}:
            sk = f"{sort_by}_score"
            all_findings.sort(key=lambda x: (-int(x.get(sk, 0)), -int(x.get("overall_score", 0)), -int(x.get("size", 0)), int(x.get("address_int", 0))))
        elif sort_by == "size":
            all_findings.sort(key=lambda x: (-int(x.get("size", 0)), -int(x.get("overall_score", 0)), int(x.get("address_int", 0))))
        score_key = f"{obf_norm}_score" if obf_norm in {"cff", "bcf", "mba"} else "overall_score"
        filtered = [x for x in all_findings if int(x.get(score_key, 0)) >= min_score]
        out: dict[str, Any] = {
            "findings": [] if summary_only else filtered[offset : offset + limit],
            "bss_guards": [] if summary_only else list(base_scan.get("bss_guards", ())),
            "summary": dict(base_scan.get("summary", {})),
            "total": len(filtered),
            "limit": limit,
            "offset": offset,
        }
        if obf_norm in {"cff", "bcf", "mba"}:
            out["obf_type"] = obf_norm
        if summary_only:
            out["summary_only"] = True
        return out

    def magic_tables_scan(program_id: str, min_cluster_size: int = 5, min_anchor_ratio: float = 0.7) -> dict[str, Any]:
        if isinstance(min_cluster_size, bool) or not isinstance(min_cluster_size, int) or min_cluster_size < 2:
            raise ToolInputError("min_cluster_size 必须是大于等于 2 的整数")
        if isinstance(min_anchor_ratio, bool) or not isinstance(min_anchor_ratio, (int, float)) or not 0.0 <= float(min_anchor_ratio) <= 1.0:
            raise ToolInputError("min_anchor_ratio 必须在 0.0 到 1.0 之间")
        return magic_tables.scan_program_magic_tables(
            workspace.get(program_id).getCurrentProgram(),
            mirror=_get_memory_mirror(workspace, program_id),
            seed_catalog=_call(workspace, "load_seed_catalog", program_id),
            min_cluster_size=min_cluster_size,
            min_anchor_ratio=float(min_anchor_ratio),
        )

    _const_prop_fallback_cache: dict[tuple[int, str, int, int], const_prop.ComputedConstIndex] = {}

    def _exec_allowed_ranges(program: Any) -> set[tuple[int, int]] | None:
        blocks = _call(_call(program, "getMemory"), "getBlocks")
        if not blocks:
            return None
        ranges: set[tuple[int, int]] = set()
        has_is_execute = False
        for blk in blocks:
            is_exec_fn = getattr(blk, "isExecute", None)
            if not callable(is_exec_fn):
                continue
            has_is_execute = True
            if not is_exec_fn():
                continue
            lo = _parse_int_address(_call(blk, "getStart"))
            sz = _call(blk, "getSize")
            if lo is not None and isinstance(sz, int) and sz > 0:
                ranges.add((lo, sz))
            elif lo is not None and (hi := _parse_int_address(_call(blk, "getEnd"))) is not None and hi >= lo:
                ranges.add((lo, hi - lo + 1))
        return ranges if (has_is_execute and ranges) else None

    class _TimedOutConstPropIndex(Exception):
        def __init__(self, idx: const_prop.ComputedConstIndex) -> None:
            super().__init__("const_prop scan timed out")
            self.idx = idx

    def _validate_const_prop_value(value: Any) -> int:
        if isinstance(value, bool):
            raise ToolInputError(f"无效常量值：{value}")
        try:
            return arm64_imm.parse_immediate_value(value) if isinstance(value, str) else int(value)
        except (ValueError, TypeError) as exc:
            raise ToolInputError(f"无效常量值：{value}") from exc

    def _parse_const_prop_bound(api: Any, raw: str | int | None, label: str) -> int | None:
        if raw is None:
            return None
        if isinstance(raw, bool):
            raise ToolInputError(f"{label} 必须是有效的十六进制地址或非负整数")
        if isinstance(raw, int):
            if raw < 0:
                raise ToolInputError(f"{label} 必须是有效的十六进制地址或非负整数")
            return raw
        text = str(raw).strip()
        if not text:
            return None
        if callable(getattr(api, "toAddr", None)):
            with_addr = None
            try:
                with_addr = _address(api, text)
            except Exception:
                with_addr = None
            if with_addr is not None and (parsed_addr := _parse_int_address(with_addr)) is not None and parsed_addr >= 0:
                return parsed_addr
        try:
            parsed = arm64_imm.parse_immediate_value(text)
        except (ValueError, TypeError) as exc:
            raise ToolInputError(f"{label} 必须是有效的十六进制地址或非负整数") from exc
        if parsed < 0:
            raise ToolInputError(f"{label} 必须是有效的十六进制地址或非负整数")
        return parsed

    def _get_const_prop_index(
        program_id: str, *, mirror: Any | None = None, allowed_ranges: set[tuple[int, int]] | None = None
    ) -> const_prop.ComputedConstIndex:
        eff_mirror = mirror if mirror is not None else _get_memory_mirror(workspace, program_id)
        if eff_mirror is None:
            return const_prop.ComputedConstIndex(())
        gen = search_index.get_program_generation(program_id)
        cache_key = f"const_prop_index:{id(eff_mirror)}:gen{gen}"
        fb_key = (id(workspace), program_id, id(eff_mirror), gen)
        if (cached_idx := _const_prop_fallback_cache.get(fb_key)) is not None:
            return cached_idx

        def _build() -> const_prop.ComputedConstIndex:
            status: dict[str, object] = {}
            hits = const_prop.scan_arm64_computed_constants(
                eff_mirror, allowed_ranges=allowed_ranges, scan_status=status
            )
            return const_prop.ComputedConstIndex(hits, timed_out=bool(status.get("timed_out")))

        if callable(ca := getattr(workspace, "cached_artifact", None)):
            # Never permanently cache ANY timed-out index (sandbox or non-sandbox budget)
            # inside workspace.cached_artifact.
            def _loader() -> const_prop.ComputedConstIndex:
                built_idx = _build()
                if built_idx.timed_out:
                    raise _TimedOutConstPropIndex(built_idx)
                return built_idx

            try:
                idx = ca(program_id, cache_key, _loader)
            except _TimedOutConstPropIndex as exc:
                return exc.idx
            if getattr(idx, "timed_out", False):
                rebuilt = _build()
                return rebuilt
            return idx

        built = _build()
        if not built.timed_out:
            if len(_const_prop_fallback_cache) >= 8:
                _const_prop_fallback_cache.pop(next(iter(_const_prop_fallback_cache)))
            _const_prop_fallback_cache[fb_key] = built
        return built

    def const_prop_search(
        program_id: str,
        value: str | int | None = None,
        candidate_names: list[str] | None = None,
        limit: int = 50,
        offset: int = 0,
        start_address: str | None = None,
        end_address: str | None = None,
    ) -> dict[str, Any]:
        _check_page(offset, limit)
        if value is not None:
            _validate_const_prop_value(value)
        if candidate_names is not None and (
            isinstance(candidate_names, (str, bytes))
            or not isinstance(candidate_names, (list, tuple))
            or any(not isinstance(item, str) for item in candidate_names)
        ):
            raise ToolInputError("candidate_names 必须是字符串列表")
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        start_int = _parse_const_prop_bound(api, start_address, "start_address")
        end_int = _parse_const_prop_bound(api, end_address, "end_address")
        if start_int is not None and end_int is not None and end_int < start_int:
            raise ToolInputError("end_address 不得小于 start_address")

        unscanned_reason: str | None = None
        exec_allowed = _exec_allowed_ranges(program)
        if start_int is not None or end_int is not None:
            eff_mirror = _get_memory_mirror(workspace, program_id)
            status: dict[str, object] = {}
            if eff_mirror is not None:
                scoped_hits = const_prop.scan_arm64_computed_constants(
                    eff_mirror,
                    start_address=start_int,
                    end_address=end_int,
                    allowed_ranges=exec_allowed,
                    scan_status=status,
                )
                index = const_prop.ComputedConstIndex(scoped_hits, timed_out=bool(status.get("timed_out")))
            elif start_int is not None and end_int is not None and (span := end_int - start_int + 4) <= 16 * 1024 * 1024:
                raw_buf = _read_bytes_from_mem(_call(program, "getMemory"), _call(api, "toAddr", f"0x{start_int:x}"), span)
                scoped_hits = (
                    const_prop.scan_arm64_computed_constants(
                        raw_buf, base_address=start_int, start_address=start_int, end_address=end_int, scan_status=status
                    )
                    if raw_buf
                    else []
                )
                index = const_prop.ComputedConstIndex(scoped_hits, timed_out=bool(status.get("timed_out")))
            else:
                index = const_prop.ComputedConstIndex(())
                unscanned_reason = (
                    "single_sided_bound_without_memory_mirror"
                    if (start_int is None or end_int is None)
                    else "range_exceeds_16mib_without_memory_mirror"
                )
        else:
            index = _get_const_prop_index(program_id, allowed_ranges=exec_allowed)

        result: dict[str, Any] = {"limit": limit, "offset": offset}
        if start_int is not None:
            result["start_address"] = f"0x{start_int:x}"
        if end_int is not None:
            result["end_address"] = f"0x{end_int:x}"
        if unscanned_reason is not None:
            result["incomplete"] = True
            result["partial"] = True
            result["unscanned_reason"] = unscanned_reason
        if getattr(index, "timed_out", False):
            result["partial"] = True
            result["timed_out"] = True
        if value is not None:
            try:
                matched = index.query(value)
            except ValueError as exc:
                raise ToolInputError(f"无效常量值：{value}") from exc
            result.update(value=value, matches=[h.to_dict() for h in matched[offset : offset + limit]], total=len(matched))
        elif not candidate_names:
            hits = index.hits
            result.update(matches=[h.to_dict() for h in hits[offset : offset + limit]], total=len(hits))
        if candidate_names:
            hm = index.match_hashes(candidate_names)
            result.update(candidate_count=len(candidate_names), hash_matches=[m.to_dict() for m in hm[offset : offset + limit]])
            result.setdefault("total", len(hm))
        return result

    def artifact_falsify(
        program_id: str, kind: str, target: str | None = None, value: str | int | None = None, length: int = 128, matrix_a: list[list[int]] | None = None, vector_b: list[int] | None = None
    ) -> dict[str, Any]:
        kind_norm = str(kind).strip().lower()
        if kind_norm == "blob":
            if target is None or not str(target).strip():
                raise ToolInputError("kind='blob' 必须提供 target 地址")
            if not _in_int_range(length, 1, 1_048_576):
                raise ToolInputError("length 必须在 1 到 1048576 之间")
            api = workspace.get(program_id)
            program = api.getCurrentProgram()
            data = _read_program_bytes(workspace, program_id, api, program, str(target), length)
            addr_obj, direct_xrefs = _address(api, str(target)), 0
            unmeasured = ["nearby_xrefs", "magic_refs", "init_writes"]
            if (xc := _open_xref_cache(workspace, program_id)) is not None:
                try:
                    if (ai := _parse_int_address(addr_obj)) is not None:
                        direct_xrefs = len(xc.query_to(ai))
                    else:
                        unmeasured.append("direct_xrefs")
                except Exception:
                    direct_xrefs = 0
                    unmeasured.append("direct_xrefs")
                finally:
                    xc.close()
            elif (refs := _call(_call(program, "getReferenceManager"), "getReferencesTo", addr_obj)) is not None:
                try:
                    direct_xrefs = sum(1 for _ in refs)
                except Exception:
                    direct_xrefs = 0
                    unmeasured.append("direct_xrefs")
            else:
                unmeasured.append("direct_xrefs")
            return falsify.falsify_blob(
                data, address=str(target), direct_xrefs=direct_xrefs, unmeasured_channels=unmeasured
            )

        if kind_norm == "constant":
            const_val = value if value is not None else target
            if const_val is None or (isinstance(const_val, str) and not const_val.strip()):
                raise ToolInputError("kind='constant' 必须提供 value")
            try:
                parsed = arm64_imm.parse_immediate_value(const_val)
            except ValueError as exc:
                value = const_val
                raise ToolInputError(f"无效常量值：{value}") from exc
            program = workspace.get(program_id).getCurrentProgram()
            mirror, raw_hits, split_imm_hits, hash_hits = _get_memory_mirror(workspace, program_id), 0, 0, 0
            incomplete: list[str] = [] if mirror is not None else ["memory_mirror_unavailable"]
            if mirror is not None:
                width = 4 if -(1 << 31) <= parsed <= 0xFFFFFFFF else 8
                bits = parsed & ((1 << (width * 8)) - 1)
                for needle in {bits.to_bytes(width, "little"), bits.to_bytes(width, "big")}:
                    try:
                        res = memory_cache.search_bytes_in_mirror(
                            mirror,
                            needle,
                            start_address=None,
                            max_results=16,
                            scan_limit=max(1, int(getattr(mirror, "total_bytes", 100_000))),
                        )
                        raw_hits += len(res.get("matches", ())) if isinstance(res, dict) else 0
                        if not isinstance(res, dict) or res.get("truncated"):
                            incomplete.append("raw_scan_truncated")
                    except Exception:
                        incomplete.append("raw_scan_failed")
                try:
                    split_imm_hits = len(arm64_imm.scan_mirror_arm64_immediates(mirror, parsed) or [])
                except Exception:
                    incomplete.append("immediate_scan_failed")
                try:
                    cp_index = _get_const_prop_index(
                        program_id, mirror=mirror, allowed_ranges=_exec_allowed_ranges(program)
                    )
                    if getattr(cp_index, "timed_out", False):
                        incomplete.append("const_prop_timed_out")
                    hash_hits = len(cp_index.query(parsed))
                except Exception:
                    incomplete.append("const_prop_failed")
            return falsify.falsify_constant(
                const_val,
                raw_hits=raw_hits,
                split_imm_hits=split_imm_hits,
                hash_hits=hash_hits,
                incomplete_reasons=tuple(dict.fromkeys(incomplete)),
            )

        if kind_norm == "gf256":
            if matrix_a is None or vector_b is None:
                raise ToolInputError("kind='gf256' 必须提供 matrix_a 和 vector_b")
            try:
                return falsify.solve_gf256_linear_system(matrix_a, vector_b)
            except ValueError as exc:
                raise ToolInputError("GF(256) 线性方程组参数无效") from exc

        value = kind
        raise ToolInputError(f"不支持的 falsify 类型：{value}（支持 blob、constant、gf256）")

    def ollvm_deobfuscate(
        program_id: str, address: str | None = None, expression: str | None = None, mode: str = "cfg", target: str | None = None, include_details: bool = False
    ) -> dict[str, Any]:
        mode_norm = str(mode).strip().lower()
        resolved_addr = next((str(v).strip() for v in (address, target) if v is not None and str(v).strip()), None)
        if mode_norm == "mba":
            if expression is not None and str(expression).strip():
                try:
                    return ollvm_strip.simplify_linear_mba(expression)
                except ValueError as exc:
                    raise ToolInputError("无法解析或化简 MBA 表达式") from exc
            if resolved_addr is not None:
                api = workspace.get(program_id)
                program = api.getCurrentProgram()
                fn = _function_for_deobfuscate(api, program, resolved_addr)
                res = ollvm_strip.scan_function_mba(_extract_basic_blocks_for_strip(program, fn))
                res["function_address"] = str(entry) if (entry := _call(fn, "getEntryPoint")) is not None else resolved_addr
                return res
            raise ToolInputError("mode='mba' 必须提供非空 expression 或函数 address")

        if mode_norm == "cfg":
            if resolved_addr is None:
                raise ToolInputError("mode='cfg' 必须提供函数 address")
            t0 = time.perf_counter()
            api = workspace.get(program_id)
            program = api.getCurrentProgram()
            blocks = _extract_basic_blocks_for_strip(program, _function_for_deobfuscate(api, program, resolved_addr))
            t1 = time.perf_counter()

            mirror, mem = _get_memory_mirror(workspace, program_id), _call(program, "getMemory")
            mem_blocks = list(rb) if (rb := _call(mem, "getBlocks")) is not None else None
            guard_key = (id(workspace), program_id, search_index.get_program_generation(program_id))
            if (cached := _cache_get(_BSS_GUARD_CACHE, guard_key)) is not None:
                bss_guards: set[int] = set(cached)
            else:
                bss_guards = set()
                if (xc := _open_xref_cache(workspace, program_id)) is not None:
                    try:
                        bss_guards = {g.address for g in ollvm_radar.find_zero_write_bss_guards(xc, memory_blocks=mem_blocks, mirror=mirror).guards}
                    except Exception:
                        bss_guards = set()
                    finally:
                        xc.close()
                _cache_put(_BSS_GUARD_CACHE, guard_key, frozenset(bss_guards))
            t2 = time.perf_counter()

            fx_ctx = _chained_fixup_context(workspace, program_id, api, program, mirror)
            has_chained = fx_ctx is not None and (
                getattr(fx_ctx, "pointer_format", None) is not None
                or bool(getattr(fx_ctx, "segment_formats", ()))
            )
            chained_decoded_slots: set[int] = set()

            def _decode_chained_ro(addr_int: int, raw: bytes) -> bytes:
                if not has_chained or len(raw) < 8:
                    return raw
                assert fx_ctx is not None
                endian = "big" if getattr(fx_ctx, "big_endian", False) else "little"
                fx_base = int(getattr(fx_ctx, "image_base", 0) or 0)
                fx_slide = int(getattr(fx_ctx, "slide", 0) or 0)
                fx_ranges = getattr(fx_ctx, "mapped_ranges", ()) or ()
                buf: bytearray | None = None
                for off in range((-addr_int) % 8, len(raw) - 7, 8):
                    slot_va = addr_int + off
                    if (fmt := fx_ctx.pointer_format_for(slot_va)) is None:
                        continue
                    raw_u64 = int.from_bytes(raw[off : off + 8], endian)
                    if raw_u64 == 0:
                        continue
                    is_arm64e = fmt in objc_chained._ARM64E_FORMATS
                    is_bind = bool(((raw_u64 >> (62 if is_arm64e else 63)) & 1) and (raw_u64 >> 48) != 0)
                    if is_bind:
                        if buf is None:
                            buf = bytearray(raw)
                        buf[off : off + 8] = b"\x00" * 8
                        continue
                    if fx_ranges and fx_ctx.contains(raw_u64, 1):
                        continue
                    decoded = objc_chained.decode_chained_pointer(
                        raw_u64,
                        image_base=fx_base,
                        slide=fx_slide,
                        mapped_ranges=fx_ranges,
                        pointer_format=fmt,
                    )
                    if decoded is not None and decoded != raw_u64:
                        if buf is None:
                            buf = bytearray(raw)
                        buf[off : off + 8] = int(decoded).to_bytes(8, endian)
                        chained_decoded_slots.add(slot_va)
                return bytes(buf) if buf is not None else raw

            def _read_mem_ro(addr_int: int, size: int) -> bytes | None:
                addr_hex = f"0x{addr_int:x}"
                if (mir := _call(mirror, "read_bytes", addr_hex, size)) is not None and len(raw := bytes(mir[1])) == size:
                    return _decode_chained_ro(addr_int, raw)
                try:
                    raw_mem = _read_bytes_from_mem(mem, _call(api, "toAddr", addr_hex), size, exact=True)
                except Exception:
                    return None
                return _decode_chained_ro(addr_int, raw_mem) if raw_mem is not None else None

            exec_ranges = [
                (lo, hi + 1)
                for blk in (mem_blocks or ())
                if not (callable(getattr(blk, "isExecute", None)) and not _call(blk, "isExecute", default=False))
                and (lo := _parse_int_address(_call(blk, "getStart"))) is not None
                and (hi := _parse_int_address(_call(blk, "getEnd"))) is not None
                and hi >= lo
            ]
            if not exec_ranges and fx_ctx is not None:
                exec_ranges = [
                    (int(lo), int(hi))
                    for lo, hi in (getattr(fx_ctx, "exec_ranges", ()) or ())
                    if int(hi) > int(lo)
                ]
            eff_img_base = _program_image_base(program)
            if (eff_img_base is None or eff_img_base <= 0) and fx_ctx is not None:
                fx_ib = int(getattr(fx_ctx, "image_base", 0) or 0)
                if fx_ib > 0:
                    eff_img_base = fx_ib
            stripped = ollvm_strip.strip_ollvm_cfg(
                blocks,
                zero_write_bss_guards=bss_guards,
                memory=_read_mem_ro,
                valid_target_ranges=exec_ranges or None,
                image_base=eff_img_base,
                chained_fixup_slots=chained_decoded_slots,
            )
            t3 = time.perf_counter()
            payload = stripped.to_dict(compact=not bool(include_details))
            payload.update(dispatchers_found=stripped.dispatchers_found, state_storage_kinds=list(stripped.state_storage_kinds), evidence_level="static_cfg_recovery")
            t4 = time.perf_counter()
            payload["timings_ms"] = {"extract_ms": round((t1 - t0) * 1000.0, 3), "guard_walk_ms": round((t2 - t1) * 1000.0, 3), "strip_ms": round((t3 - t2) * 1000.0, 3), "render_ms": round((t4 - t3) * 1000.0, 3)}
            return payload

        value = mode
        raise ToolInputError(f"不支持的 deobfuscate 模式：{value}（支持 cfg、mba）")

    def inspect_call_sites(
        program_id: str,
        target: str | None = None,
        end_address: str | None = None,
        callee_filter: str | None = None,
        stack_slots: list[str] | str | None = None,
        context_insns: int = 6,
        max_sites: int = 100,
        address: str | None = None,
        scope: str | None = None,
    ) -> dict[str, Any]:
        if (eff_target := next((v for v in (target, address) if v is not None and str(v).strip()), None)) is None:
            raise ToolInputError("必须提供 target 地址")
        if not _in_int_range(context_insns, 1, 32):
            raise ToolInputError("context_insns 必须在 1 到 32 之间")
        if not _in_int_range(max_sites, 1, 500):
            raise ToolInputError("max_sites 必须在 1 到 500 之间")
        req_scope: str | None = None
        if scope is not None and str(scope).strip():
            req_scope = str(scope).strip().lower()
            if req_scope not in {"function", "range", "recovery"}:
                raise ToolInputError("scope 必须是 function、range 或 recovery")
        explicit_slots = list(dict.fromkeys(_parse_stack_slot_offset(i) for i in ([stack_slots] if isinstance(stack_slots, (str, int)) else list(stack_slots))))[:_MAX_TIMELINE_SLOTS] if stack_slots is not None else None

        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        start_addr = _address(api, str(eff_target))
        if (start_int := _parse_int_address(start_addr)) is None:
            raise ToolInputError("无法解析起始地址")

        has_end = end_address is not None and str(end_address).strip() != ""
        if has_end and req_scope == "function":
            raise ToolInputError("指定 end_address 时 scope 不能为 function")

        target_func = _call(api, "getFunctionContaining", start_addr)
        target_func_entry = _parse_int_address(_call(target_func, "getEntryPoint")) if target_func is not None else None
        target_func_name = str(_call(target_func, "getName")) if target_func is not None else None

        records: list[dict[str, Any]] = []
        seen_addrs: set[int] = set()
        covered_ranges: list[tuple[int, int]] = []
        pseudo_count = 0
        scan_truncated = False

        def _append_chunk(chunk_records: list[dict[str, Any]], r_lo: int, r_actual_hi: int, r_pseudo: int, r_budget_hit: bool) -> None:
            nonlocal pseudo_count, scan_truncated
            for rec in chunk_records:
                ai = rec["address_int"]
                if ai not in seen_addrs:
                    seen_addrs.add(ai)
                    records.append(rec)
            pseudo_count += r_pseudo
            scan_truncated = scan_truncated or r_budget_hit
            if r_actual_hi > r_lo:
                covered_ranges.append((r_lo, r_actual_hi))

        if has_end:
            eff_scope = "range"
            if (end_int := _parse_int_address(_address(api, str(end_address)))) is None or end_int <= start_int:
                raise ToolInputError("end_address 必须大于 target")
            scan_start_addr, scan_start_int = start_addr, start_int
            capped_end = min(end_int, start_int + _MAX_SCAN_BYTES)
            if capped_end < end_int:
                scan_truncated = True
            chunk_recs, actual_hi, r_pseudo, r_budget = _collect_range_instructions(
                api, program, scan_start_addr, scan_start_int, capped_end, function=None, max_insns=_MAX_SCAN_INSNS,
            )
            _append_chunk(chunk_recs, scan_start_int, actual_hi if chunk_recs else capped_end, r_pseudo, r_budget)
            actual_end_int = actual_hi
        elif target_func is not None and callable(getattr(target_func, "getEntryPoint", None)) and req_scope != "range":
            eff_scope = "recovery" if req_scope == "recovery" else "function"
            scan_start_addr = target_func.getEntryPoint()
            scan_start_int = _parse_int_address(scan_start_addr) or start_int
            body_ranges = _function_body_ranges(target_func)
            if not body_ranges:
                body_ranges = [(scan_start_int, scan_start_int + _instruction_alignment(program))]
            bytes_budget_rem = _MAX_SCAN_BYTES
            for r_lo, r_hi in body_ranges:
                rem_insns = _MAX_SCAN_INSNS - len(records)
                if rem_insns <= 0 or bytes_budget_rem <= 0:
                    scan_truncated = True
                    break
                eff_hi = min(r_hi, r_lo + bytes_budget_rem)
                if eff_hi < r_hi:
                    scan_truncated = True
                bytes_budget_rem -= max(0, eff_hi - r_lo)
                chunk_recs, chunk_hi, r_pseudo, r_budget = _collect_range_instructions(
                    api, program, scan_start_addr, r_lo, eff_hi, function=target_func, max_insns=rem_insns,
                )
                _append_chunk(chunk_recs, r_lo, chunk_hi if chunk_recs else eff_hi, r_pseudo, r_budget)

            if eff_scope == "recovery" and not scan_truncated:
                body_max_excl = body_ranges[-1][1]
                alignment = _instruction_alignment(program)
                tail_start = body_max_excl + ((-body_max_excl) % alignment)
                tail_anchor = _call(scan_start_addr, "add", max(0, body_max_excl - 1 - scan_start_int)) or scan_start_addr
                next_fn = _next_function_entry(program, tail_anchor, body_max_excl - 1)
                if next_fn is None:
                    next_fn = _next_function_entry(program, scan_start_addr, body_max_excl - 1)
                blk_end = _exec_block_bounds(program, scan_start_addr)[1]
                cand_tail_end = (blk_end + 1) if blk_end is not None else (scan_start_int + _MAX_SCAN_BYTES)
                if next_fn is not None:
                    cand_tail_end = min(cand_tail_end, next_fn)
                if blk_end is not None:
                    cand_tail_end = min(cand_tail_end, blk_end + 1)
                cand_tail_end = min(cand_tail_end, tail_start + bytes_budget_rem, scan_start_int + _MAX_SCAN_BYTES)
                rem_insns = _MAX_SCAN_INSNS - len(records)
                if cand_tail_end > tail_start and rem_insns > 0:
                    chunk_recs, chunk_hi, r_pseudo, r_budget = _collect_range_instructions(
                        api, program, scan_start_addr, tail_start, cand_tail_end,
                        function=None, max_insns=rem_insns, stop_on_data=True,
                        stop_on_other_func_entry=target_func_entry,
                    )
                    if chunk_recs:
                        _append_chunk(chunk_recs, tail_start, chunk_hi, r_pseudo, r_budget)
                    else:
                        scan_truncated = scan_truncated or r_budget

            records.sort(key=lambda r: r["address_int"])
            actual_end_int = (records[-1]["address_int"] + records[-1]["length"]) if records else body_ranges[-1][1]
        else:
            eff_scope = "recovery" if req_scope == "recovery" else "range"
            scan_start_addr, scan_start_int, cand_end = start_addr, start_int, start_int + 4096
            if (next_fn := _next_function_entry(program, scan_start_addr, scan_start_int)) is not None:
                cand_end = min(cand_end, next_fn)
            if (blk_end := _exec_block_bounds(program, scan_start_addr)[1]) is not None:
                cand_end = min(cand_end, blk_end + 1)
            capped_end = min(cand_end, scan_start_int + _MAX_SCAN_BYTES)
            chunk_recs, actual_hi, r_pseudo, r_budget = _collect_range_instructions(
                api, program, scan_start_addr, scan_start_int, capped_end,
                function=None, max_insns=_MAX_SCAN_INSNS,
                stop_on_any_func=(target_func is None),
            )
            _append_chunk(chunk_recs, scan_start_int, actual_hi if chunk_recs else capped_end, r_pseudo, r_budget)
            actual_end_int = actual_hi

        fm = _call(program, "getFunctionManager")

        def _site_owner_info(site_addr_int: int) -> tuple[str | None, bool]:
            if eff_scope == "function":
                return target_func_name, True
            site_addr_obj = _call(scan_start_addr, "add", site_addr_int - scan_start_int) or _call(api, "toAddr", f"0x{site_addr_int:x}")
            owner_fn = _call(fm, "getFunctionContaining", site_addr_obj) if (fm is not None and site_addr_obj is not None) else None
            if owner_fn is None and site_addr_obj is not None:
                owner_fn = _call(api, "getFunctionContaining", site_addr_obj)
            if owner_fn is None:
                return None, False
            owner_entry = _parse_int_address(_call(owner_fn, "getEntryPoint"))
            return str(_call(owner_fn, "getName")), (target_func_entry is not None and owner_entry == target_func_entry)

        arch, call_sites, auto_slots, total_matched = _detect_abi_arch(program, records), [], [], 0
        filter_str = str(callee_filter).strip() if callee_filter is not None else ""
        for idx, rec in enumerate(records):
            if rec["mnemonic"] not in _CALL_MNEMS:
                continue
            callee_disp, callee_sym, is_ind = _resolve_callee_info(program, api, rec)
            if filter_str and not _callee_matches_filter(filter_str, callee_disp, callee_sym, str(rec["operands"])):
                continue
            total_matched += 1
            if len(call_sites) < max_sites:
                arg_setup = _extract_call_arg_setup(records, idx, context_insns, arch)
                owner_name, in_target = _site_owner_info(rec["address_int"])
                entry: dict[str, Any] = {
                    "address": rec["address"],
                    "insn": rec["text"],
                    "callee": callee_sym or callee_disp,
                    "callee_address": None if is_ind else callee_disp,
                    "indirect": is_ind,
                    "function": owner_name,
                    "in_target_function": in_target,
                    "arg_setup": arg_setup,
                    "post_use": _extract_post_use(records, idx, arch),
                }
                if callee_sym:
                    entry["callee_symbol"] = callee_sym
                call_sites.append(entry)
                if explicit_slots is None:
                    for expr in arg_setup.values():
                        for ms in _STACK_SLOT_EXPR_RE.finditer(expr):
                            if (soff := int(ms.group(1), 16)) not in auto_slots and len(auto_slots) < _MAX_TIMELINE_SLOTS:
                                auto_slots.append(soff)
        return {
            "target": str(scan_start_addr),
            "end_address": f"0x{actual_end_int:x}",
            "scope": eff_scope,
            "function": target_func_name,
            "covered_ranges": [[f"0x{lo:x}", f"0x{hi:x}"] for lo, hi in covered_ranges],
            "arch": arch,
            "call_sites": call_sites,
            "call_sites_total": total_matched,
            "truncated": total_matched > max_sites,
            "scan_truncated": scan_truncated,
            "stack_slot_timeline": _build_stack_slot_timeline(records, explicit_slots if explicit_slots is not None else auto_slots, arch),
            "insns_scanned": len(records),
            "pseudo_disassembled_count": pseudo_count,
        }

    tool_specs: tuple[tuple[str, str, Any, str], ...] = (
        ("data_list", "分页列出已定义数据并可按类型过滤。\n\n输入输出与副作用：输入程序会话、可选类型片段和分页参数；返回地址、长度、类型和值；只读。\n\n何时使用：浏览结构化数据定义时调用；只看字符串用 strings_list，读取原始字节用 memory_read。\n", data_list, "default"),
        ("data_get", "读取包含指定地址的已定义数据。\n\n输入输出与副作用：输入程序会话和地址；返回数据起点、长度、类型和值；只读。\n\n何时使用：已知数据内地址并需完整定义时调用；批量浏览时改用 data_list。\n", data_get, "default"),
        ("comments_list", "分页列出程序中的全部标准注释。\n\n输入输出与副作用：输入程序会话和分页参数；返回地址、注释类型与文本；只读。\n\n何时使用：恢复既有分析笔记时调用；新增或删除注释用 comment_set。\n", comments_list, "default"),
        ("variables_list", "列出函数参数与局部变量。\n\n输入输出与副作用：输入程序会话和函数内地址；返回名称、类型、存储、角色与注释；只读。\n\n何时使用：检查函数原型和局部状态时调用；函数级身份信息用 function_get。\n", variables_list, "default"),
        ("pcode_list", "读取函数指令对应的 Ghidra P-code。\n\n输入输出与副作用：输入程序会话、函数内地址和指令上限；返回每条指令地址及 P-code 操作；只读。\n\n何时使用：做架构无关语义分析时调用；高层 C 文本用 decompile_function，机器指令用 instructions_list。\n", pcode_list, "default"),
        ("data_types_list", "分页列出程序数据类型并可按路径过滤。\n\n输入输出与副作用：输入程序会话、可选路径片段和分页参数；返回名称、路径、长度与说明；只读。\n\n何时使用：查找可应用的现有类型时调用；查看某地址当前数据定义用 data_get。\n", data_types_list, "default"),
        ("function_tags", "列出指定函数已分配的标签。\n\n输入输出与副作用：输入程序会话和函数内地址；返回标签名称与说明；只读。\n\n何时使用：读取函数分类状态时调用；名称语义本身用 function_get。\n", function_tags, "default"),
        ("bookmarks_list", "分页列出程序书签。\n\n输入输出与副作用：输入程序会话和分页参数；返回地址、类型、分类与说明；只读。\n\n何时使用：浏览人工标记的待办和关注点时调用；程序注释应使用 comments_list。\n", bookmarks_list, "default"),
        ("ollvm_scan", "零反编译扫描程序中的 OLLVM 混淆函数（CFF/BCF/MBA）与零写 BSS 守卫。\n\n输入输出与副作用：输入程序会话、最低分阈值、可选混淆类型（cff/bcf/mba/overall/size）与分页参数；返回按混淆度排序的函数列表与反编译护盾建议；只读。\n\n何时使用：快速定位高混淆函数并避开超大 CFF 函数反编译卡死时调用。\n", ollvm_scan, "internal"),
        ("magic_tables_scan", "扫描程序常量数据段中的魔数偏移函数指针表（Magic Offset Tables）。\n\n输入输出与副作用：输入程序会话、最小簇大小与最小锚点命中率；返回恢复出的魔数、指针表区间与目标函数条目；只读。\n\n何时使用：排查混淆分发器或跳转表把函数地址编码为 base+magic 偏移时调用。\n", magic_tables_scan, "internal"),
        ("const_prop_search", "扫描 ARM64 寄存器级计算常量（MOVZ/MOVK/ADD/SUB/ORR/EOR）并支持哈希名反查。\n\n输入输出与副作用：输入程序会话、可选常量值或候选名称列表与分页参数；返回命中的计算指令链与哈希匹配结果；只读。\n\n何时使用：查找被拆解或经算术/位运算拼接的魔数、状态常量或 API 哈希值时调用。\n", const_prop_search, "internal"),
        ("artifact_falsify", "对数据块、常量或 GF(256) 线性系统执行可证伪判定与止损分析。\n\n输入输出与副作用：输入程序会话、判定类型（blob/constant/gf256）及对应目标地址、常量值或矩阵参数；返回确定性证据与止损结论；只读。\n\n何时使用：判断高熵数据是否被引用、常量是否纯运行期合成或求解 GF(256) 线性方程时调用。\n", artifact_falsify, "internal"),
        ("ollvm_deobfuscate", "对 OLLVM 扁平化函数做 CFG 还原或对线性 MBA 表达式做代数化简。\n\n输入输出与副作用：输入程序会话、模式（cfg 或 mba）以及函数地址或表达式文本；返回去平坦化后的真实基本块/恢复边/Mermaid 图或化简表达式；只读。\n\n何时使用：反编译被 OLLVM 扁平化或线性 MBA 干扰、需要直接恢复真实控制流或等价算式时调用。\n", ollvm_deobfuscate, "internal"),
        ("inspect_call_sites", "扫描函数或地址区间内的全部调用点，提取 ABI 参数装配、返回值后继使用与栈槽读写时间线。\n\n输入输出与副作用：输入程序会话、目标函数或起始地址、可选结束地址/被调过滤/关注栈槽列表及上下文窗口；在未定义字节上以只读 PseudoDisassembler 补全反汇编，返回 call_sites（含 arg_setup 与 post_use）及 stack_slot_timeline；只读。\n\n何时使用：函数过大或被混淆导致反编译受阻，需要快速定位调用点参数来源与关键栈缓冲区生命周期时调用。\n", inspect_call_sites, "internal"),
    )
    for name, desc, fn, group in tool_specs:
        registry.register(ToolDefinition(name, desc, fn, group=group))
