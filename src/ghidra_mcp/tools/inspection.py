"""数据、注释、变量、中间表示与标记的只读检查工具。"""

from itertools import islice
from pathlib import Path
import re
import threading
import time
from typing import Any, Iterable

from .. import arm64_imm, const_prop, falsify, magic_tables, memory_cache, ollvm_radar, ollvm_strip, search_index, xref_cache
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from .navigation import ToolInputError

_CACHE_LOCK = threading.Lock()
_BSS_GUARD_CACHE: dict[tuple[int, str, int], frozenset[int]] = {}
_OLLVM_RADAR_CACHE: dict[tuple[int, str, int], dict[str, Any]] = {}
_MAX_CACHE_ENTRIES = 32


def _cache_get(cache: dict[tuple[int, str, int], Any], key: tuple[int, str, int]) -> Any | None:
    with _CACHE_LOCK:
        return cache.get(key)


def _cache_put(cache: dict[tuple[int, str, int], Any], key: tuple[int, str, int], value: Any) -> None:
    with _CACHE_LOCK:
        if len(cache) >= _MAX_CACHE_ENTRIES and key not in cache:
            oldest = next(iter(cache))
            cache.pop(oldest, None)
        cache[key] = value


def _page(values: Iterable[Any], offset: int, limit: int) -> list[Any]:
    if offset < 0 or not 1 <= limit <= 1000:
        raise ToolInputError("offset 不得小于 0，limit 必须在 1 到 1000 之间")
    return list(islice(values, offset, offset + limit))


from ghidra_mcp.tools._address import parse_address as _address


def _function(api: Any, value: str) -> Any:
    function = api.getFunctionContaining(_address(api, value))
    if function is None:
        raise ToolInputError(f"地址未包含在函数中：{value}")
    return function


def _function_for_deobfuscate(api: Any, program: Any, value: str) -> Any:
    addr_obj = _address(api, value)
    function = api.getFunctionContaining(addr_obj)
    if function is not None:
        return function

    nearest = None
    get_fm = getattr(program, "getFunctionManager", None)
    fm = get_fm() if callable(get_fm) else None
    if fm is not None:
        get_before = getattr(fm, "getFunctionBefore", None)
        if callable(get_before):
            try:
                nearest = get_before(addr_obj)
            except Exception:
                nearest = None
        if nearest is None:
            get_funcs = getattr(fm, "getFunctions", None)
            if callable(get_funcs):
                try:
                    nearest = next(iter(get_funcs(addr_obj, False)), None)
                except Exception:
                    nearest = None

    address = str(addr_obj)
    if nearest is not None:
        entry_point = str(nearest.getEntryPoint())
        name = str(nearest.getName())
        raise ToolInputError(
            f"地址 {address} 未包含在任何 Ghidra 函数体中（可能是 OLLVM 平坦化/孤立代码块）；"
            f"最近前置函数为 {name} ({entry_point})。"
            f"请先调用 edit(action=\"function_body_add\", args={{\"entry_point\": \"{entry_point}\", \"start\": \"{address}\", \"end\": \"<end_address>\"}}) "
            f"将其并入宿主函数，或调用 edit(action=\"function_create\", args={{\"address\": \"{address}\"}}) 新建函数后再运行 ollvm_deobfuscate"
        )
    raise ToolInputError(
        f"地址 {address} 未包含在任何 Ghidra 函数体中（可能是 OLLVM 平坦化/孤立代码块）。"
        f"请先调用 edit(action=\"function_body_add\", args={{\"entry_point\": \"<host_fn>\", \"start\": \"{address}\", \"end\": \"<end_address>\"}}) "
        f"将其并入宿主函数，或调用 edit(action=\"function_create\", args={{\"address\": \"{address}\"}}) 新建函数后再运行 ollvm_deobfuscate"
    )


def _data_json(data: Any) -> dict[str, object]:
    return {
        "address": str(data.getAddress()),
        "length": int(data.getLength()),
        "data_type": str(data.getDataType()),
        "value": str(data.getDefaultValueRepresentation()),
    }


def _comment_types() -> dict[str, Any]:
    from ghidra.program.model.listing import CommentType

    return {
        "eol": CommentType.EOL,
        "pre": CommentType.PRE,
        "post": CommentType.POST,
        "plate": CommentType.PLATE,
        "repeatable": CommentType.REPEATABLE,
    }


def _is_parameter(variable: Any) -> bool:
    from ghidra.program.model.listing import Parameter

    return isinstance(variable, Parameter)


def _get_memory_mirror(workspace: Any, program_id: str) -> Any | None:
    for method_name in ("get_memory_mirror", "get_existing_memory_mirror"):
        getter = getattr(workspace, method_name, None)
        if callable(getter):
            try:
                mirror = getter(program_id)
                if mirror is not None:
                    return mirror
            except Exception:
                continue
    return None


def _open_xref_cache(workspace: Any, program_id: str) -> xref_cache.XrefCache | None:
    getter = getattr(workspace, "xref_cache_path", None)
    if not callable(getter):
        return None
    try:
        path = getter(program_id)
    except Exception:
        return None
    if path is None:
        return None
    resolved = Path(path)
    if not resolved.is_file():
        return None
    try:
        return xref_cache.XrefCache(resolved)
    except Exception:
        return None


def _parse_int_address(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    get_offset = getattr(value, "getOffset", None)
    if callable(get_offset):
        try:
            return int(get_offset())
        except Exception:
            pass
    text = str(value).strip()
    if not text:
        return None
    if ":" in text:
        text = text.rsplit(":", 1)[-1].strip()
    try:
        return int(text, 16 if not text.lower().startswith("0x") else 0)
    except ValueError:
        try:
            return int(text, 0)
        except ValueError:
            return None


def _read_program_bytes(
    workspace: Any, program_id: str, api: Any, program: Any, address: str, length: int
) -> bytes:
    mirror = _get_memory_mirror(workspace, program_id)
    if mirror is not None:
        read_bytes_fn = getattr(mirror, "read_bytes", None)
        if callable(read_bytes_fn):
            try:
                mirrored = read_bytes_fn(address, length)
                if mirrored is not None:
                    return bytes(mirrored[1])
            except Exception:
                pass
    addr_obj = _address(api, address)
    get_memory = getattr(program, "getMemory", None)
    memory = get_memory() if callable(get_memory) else None
    if memory is not None:
        get_bytes = getattr(memory, "getBytes", None)
        if callable(get_bytes):
            buf = bytearray(length)
            try:
                count = get_bytes(addr_obj, buf)
                if isinstance(count, int):
                    return bytes(buf[: max(0, count)])
                return bytes(buf)
            except TypeError:
                raw = get_bytes(addr_obj, length)
                return bytes(raw)
    raise ToolInputError(f"无法从程序内存读取地址：{address}")


def _is_call_flow_ref(ref: Any) -> bool:
    """True when a CodeBlockReference's flow type is a call (must not become a CFG jump edge)."""
    get_flow = getattr(ref, "getFlowType", None)
    if not callable(get_flow):
        return False
    try:
        flow = get_flow()
        is_call = getattr(flow, "isCall", None)
        return bool(is_call()) if callable(is_call) else False
    except Exception:
        return False


def _program_image_base(program: Any) -> int | None:
    get_base = getattr(program, "getImageBase", None)
    if not callable(get_base):
        return None
    try:
        return _parse_int_address(get_base())
    except Exception:
        return None


def _extract_ghidra_operand_meta(
    insn: Any,
) -> tuple[tuple[str, ...] | None, tuple[dict[str, Any], ...]]:
    """Extract structured operand representations and metadata from a Ghidra Instruction if available."""
    get_num = getattr(insn, "getNumOperands", None)
    if not callable(get_num):
        return None, ()
    try:
        num_ops = int(get_num())
    except Exception:
        return None, ()
    if num_ops <= 0:
        return None, ()

    get_repr = getattr(insn, "getDefaultOperandRepresentation", None)
    get_objs = getattr(insn, "getOpObjects", None)
    op_reprs: list[str] = []
    meta_list: list[dict[str, Any]] = []

    for i in range(num_ops):
        op_repr = ""
        if callable(get_repr):
            try:
                raw_r = get_repr(i)
                if raw_r is not None:
                    op_repr = str(raw_r).strip()
            except Exception:
                op_repr = ""
        regs: list[str] = []
        reg_bits: dict[str, int] = {}
        scalars: list[int] = []
        addresses: list[int] = []
        if callable(get_objs):
            try:
                objs = get_objs(i) or ()
            except Exception:
                objs = ()
            for obj in objs:
                get_signed = getattr(obj, "getSignedValue", None)
                get_unsigned = getattr(obj, "getUnsignedValue", None)
                get_offset = getattr(obj, "getOffset", None)
                get_bits = getattr(obj, "getBitLength", None)
                get_name = getattr(obj, "getName", None)
                if callable(get_unsigned) or callable(get_signed):
                    try:
                        val = int(get_unsigned()) if callable(get_unsigned) else int(get_signed())
                        scalars.append(val)
                    except Exception:
                        pass
                elif callable(get_offset):
                    try:
                        addresses.append(int(get_offset()))
                    except Exception:
                        pass
                elif callable(get_bits) or callable(get_name):
                    try:
                        rname = str(get_name()).strip() if callable(get_name) else str(obj).strip()
                        if rname:
                            regs.append(rname)
                            if callable(get_bits):
                                reg_bits[rname] = int(get_bits())
                    except Exception:
                        pass
        if op_repr:
            op_reprs.append(op_repr)
        meta_list.append(
            {
                "repr": op_repr,
                "regs": tuple(regs),
                "reg_bits": reg_bits,
                "scalars": tuple(scalars),
                "addresses": tuple(addresses),
            }
        )

    return (tuple(op_reprs) if op_reprs else None), tuple(meta_list)


_TAIL_MAX_BYTES = 256 * 1024
_TAIL_MAX_INSNS = 8000
_TAIL_MAX_CONSECUTIVE_FAILURES = 16

_UNCOND_BRANCH_MNEMS = frozenset({"b", "b.al", "jmp", "br", "braa", "brab", "braaz", "brabz", "bx"})
_RET_MNEMS = frozenset({"ret", "retaa", "retab", "bx lr", "eret", "retq"})
_COND_BRANCH_PREFIXES = ("b.", "cbz", "cbnz", "tbz", "tbnz", "j")
_HEX_TARGET_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{3,16})\b")


def _new_pseudo_disassembler(program: Any) -> Any:
    from ghidra.app.util import PseudoDisassembler

    return PseudoDisassembler(program)


def _instruction_alignment(program: Any) -> int:
    get_lang = getattr(program, "getLanguage", None)
    if callable(get_lang):
        try:
            lang = get_lang()
            get_align = getattr(lang, "getInstructionAlignment", None)
            if callable(get_align):
                val = int(get_align())
                if val > 0:
                    return val
        except Exception:
            pass
    return 4


def _exec_block_bounds(program: Any, addr_obj: Any) -> tuple[bool, int | None]:
    """Return ``(is_exec_and_initialized, block_end_inclusive)`` for the memory block containing ``addr_obj``."""
    get_mem = getattr(program, "getMemory", None)
    mem = get_mem() if callable(get_mem) else None
    if mem is None:
        return False, None
    get_block = getattr(mem, "getBlock", None)
    if not callable(get_block):
        return False, None
    try:
        blk = get_block(addr_obj)
    except Exception:
        return False, None
    if blk is None:
        return False, None
    is_exec = getattr(blk, "isExecute", None)
    is_init = getattr(blk, "isInitialized", None)
    try:
        if callable(is_exec) and not bool(is_exec()):
            return False, None
        if callable(is_init) and not bool(is_init()):
            return False, None
    except Exception:
        return False, None
    get_end = getattr(blk, "getEnd", None)
    end_int = _parse_int_address(get_end()) if callable(get_end) else None
    return True, end_int


def _next_function_entry(program: Any, after_addr: Any, after_int: int) -> int | None:
    """Find the entry address of the next function strictly after ``after_int``."""
    get_fm = getattr(program, "getFunctionManager", None)
    fm = get_fm() if callable(get_fm) else None
    if fm is None:
        return None
    get_funcs = getattr(fm, "getFunctions", None)
    if not callable(get_funcs):
        return None
    try:
        it = iter(get_funcs(after_addr, True))
        for _ in range(8):
            fn = next(it, None)
            if fn is None:
                break
            get_entry = getattr(fn, "getEntryPoint", None)
            entry_int = _parse_int_address(get_entry()) if callable(get_entry) else None
            if entry_int is not None and entry_int > after_int:
                return entry_int
    except Exception:
        return None
    return None


def _make_instruction_node(insn: Any) -> ollvm_strip.InstructionNode:
    addr_val = _parse_int_address(insn.getAddress()) or 0
    mnemonic_fn = getattr(insn, "getMnemonicString", None)
    full_text = str(insn)
    struct_ops, op_meta = _extract_ghidra_operand_meta(insn)
    if callable(mnemonic_fn):
        mnemonic = str(mnemonic_fn())
        operands: str | tuple[str, ...] = (
            struct_ops
            if struct_ops is not None
            else (full_text[len(mnemonic) :].strip() if full_text.startswith(mnemonic) else "")
        )
    else:
        parts = full_text.split(None, 1)
        mnemonic = parts[0] if parts else ""
        operands = (
            struct_ops if struct_ops is not None else (parts[1] if len(parts) > 1 else "")
        )
    return ollvm_strip.InstructionNode(
        address=addr_val,
        mnemonic=mnemonic,
        operands=operands,
        text=full_text,
        operand_meta=op_meta,
    )


def _is_branch_or_terminator(mnem_lower: str) -> tuple[bool, bool]:
    """Return ``(is_terminator, has_fallthrough)`` for a lowercase mnemonic."""
    if mnem_lower in _RET_MNEMS or mnem_lower in _UNCOND_BRANCH_MNEMS:
        return True, False
    if mnem_lower in {"bl", "blr", "blx", "bl.w", "blx.w", "call", "callq", "blraa", "blrab"}:
        return False, True
    if mnem_lower.startswith(_COND_BRANCH_PREFIXES) and mnem_lower != "jmp":
        return True, True
    return False, True


def _extract_branch_target_int(insn: ollvm_strip.InstructionNode) -> int | None:
    for meta in insn.operand_meta:
        addrs = meta.get("addresses")
        if addrs:
            return int(addrs[0])
    ops_text = (
        ", ".join(insn.operands) if isinstance(insn.operands, tuple) else str(insn.operands)
    )
    matches = _HEX_TARGET_RE.findall(ops_text)
    if matches:
        try:
            return int(matches[-1], 16)
        except ValueError:
            return None
    return None


def _build_basic_blocks_from_insns(
    insns: list[ollvm_strip.InstructionNode],
    *,
    default_step: int = 4,
) -> list[ollvm_strip.BasicBlockNode]:
    """Partition a sorted sequence of ``InstructionNode``s into ``BasicBlockNode``s."""
    if not insns:
        return []
    ordered = sorted(insns, key=lambda n: n.address)
    addr_set = {n.address for n in ordered}
    leaders: set[int] = {ordered[0].address}
    term_targets: dict[int, list[int]] = {}

    for idx, node in enumerate(ordered):
        mnem = node.mnemonic.strip().lower()
        is_term, has_ft = _is_branch_or_terminator(mnem)
        if not is_term:
            continue
        succs: list[int] = []
        if mnem not in _RET_MNEMS and not mnem.startswith(("br", "bx")):
            tgt = _extract_branch_target_int(node)
            if tgt is not None:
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

    def _flush(next_block_addr: int | None) -> None:
        if not cur:
            return
        start_a = cur[0].address
        last_node = cur[-1]
        end_a = (
            next_block_addr
            if next_block_addr is not None and 0 < next_block_addr - last_node.address <= 16
            else last_node.address + default_step
        )
        last_mnem = last_node.mnemonic.strip().lower()
        is_term, _has_ft = _is_branch_or_terminator(last_mnem)
        if is_term:
            succs = tuple(dict.fromkeys(term_targets.get(last_node.address, ())))
        elif next_block_addr is not None:
            succs = (next_block_addr,)
        else:
            succs = ()
        blocks.append(
            ollvm_strip.BasicBlockNode(
                address=start_a,
                end_address=end_a,
                successors=succs,
                instructions=tuple(cur),
            )
        )
        cur.clear()

    for node in ordered:
        if cur and node.address in leaders:
            _flush(node.address)
        cur.append(node)
        is_term, _ = _is_branch_or_terminator(node.mnemonic.strip().lower())
        if is_term:
            next_idx = ordered.index(node) + 1
            _flush(ordered[next_idx].address if next_idx < len(ordered) else None)
    if cur:
        _flush(None)
    return blocks


def _fill_undefined_tail_blocks(
    program: Any,
    function: Any,
    existing_nodes: list[ollvm_strip.BasicBlockNode],
) -> list[ollvm_strip.BasicBlockNode]:
    """Read-only PseudoDisassembler gap-filling for undefined tail bytes after indirect jumps."""
    get_entry = getattr(function, "getEntryPoint", None)
    if not callable(get_entry):
        return existing_nodes
    entry_obj = get_entry()
    entry_int = _parse_int_address(entry_obj)
    if entry_int is None:
        return existing_nodes

    is_exec, blk_end = _exec_block_bounds(program, entry_obj)
    if not is_exec or blk_end is None:
        return existing_nodes

    alignment = _instruction_alignment(program)
    existing_addrs: set[int] = set()
    max_existing_end = entry_int
    for blk in existing_nodes:
        if blk.end_address > max_existing_end:
            max_existing_end = blk.end_address
        for insn in blk.instructions:
            existing_addrs.add(insn.address)
            if insn.address + alignment > max_existing_end:
                max_existing_end = insn.address + alignment

    tail_start_int = max_existing_end
    if tail_start_int % alignment:
        tail_start_int += alignment - (tail_start_int % alignment)

    next_fn_int = _next_function_entry(program, entry_obj, max(entry_int, tail_start_int - 1))
    tail_limit = min(entry_int + _TAIL_MAX_BYTES, blk_end + 1)
    if next_fn_int is not None:
        tail_limit = min(tail_limit, next_fn_int)
    if tail_limit <= tail_start_int:
        return existing_nodes

    try:
        pseudo = _new_pseudo_disassembler(program)
    except Exception:
        return existing_nodes
    if pseudo is None or not callable(getattr(pseudo, "disassemble", None)):
        return existing_nodes

    add_fn = getattr(entry_obj, "add", None)
    if not callable(add_fn):
        return existing_nodes
    try:
        cursor = add_fn(tail_start_int - entry_int)
    except Exception:
        return existing_nodes

    get_listing = getattr(program, "getListing", None)
    listing = get_listing() if callable(get_listing) else None
    get_ins_at = getattr(listing, "getInstructionAt", None) if listing is not None else None
    get_data_at = (
        getattr(listing, "getDefinedDataContaining", None) if listing is not None else None
    )

    tail_insns: list[ollvm_strip.InstructionNode] = []
    cur_int = tail_start_int
    consecutive_failures = 0

    while cur_int < tail_limit and len(tail_insns) < _TAIL_MAX_INSNS:
        if cur_int in existing_addrs:
            cur_int += alignment
            try:
                cursor = entry_obj.add(cur_int - entry_int)
            except Exception:
                break
            continue
        if callable(get_data_at):
            try:
                if get_data_at(cursor) is not None:
                    break
            except Exception:
                pass
        ins = None
        if callable(get_ins_at):
            try:
                ins = get_ins_at(cursor)
            except Exception:
                ins = None
        if ins is None:
            try:
                ins = pseudo.disassemble(cursor)
            except Exception:
                ins = None
        if ins is None:
            consecutive_failures += 1
            if consecutive_failures >= _TAIL_MAX_CONSECUTIVE_FAILURES:
                break
            cur_int += alignment
            try:
                cursor = entry_obj.add(cur_int - entry_int)
            except Exception:
                break
            continue

        consecutive_failures = 0
        tail_insns.append(_make_instruction_node(ins))
        get_len = getattr(ins, "getLength", None)
        step = max(1, int(get_len())) if callable(get_len) else alignment
        cur_int += step
        try:
            cursor = entry_obj.add(cur_int - entry_int)
        except Exception:
            break

    if not tail_insns:
        return existing_nodes

    tail_blocks = _build_basic_blocks_from_insns(tail_insns, default_step=alignment)
    seen_block_addrs = {b.address for b in existing_nodes}
    merged = list(existing_nodes)
    for tb in tail_blocks:
        if tb.address not in seen_block_addrs:
            seen_block_addrs.add(tb.address)
            merged.append(tb)
    return merged


def _extract_basic_blocks_for_strip(
    program: Any, function: Any
) -> list[ollvm_strip.BasicBlockNode]:
    """Build ollvm_strip.BasicBlockNode list from Ghidra BasicBlockModel or listing fallback."""
    body = function.getBody()
    listing = program.getListing()

    # 1. Preferred path: real Ghidra BasicBlockModel
    try:
        from ghidra.program.model.block import BasicBlockModel
        from ghidra.util.task import TaskMonitor

        model = BasicBlockModel(program)
        code_blocks = model.getCodeBlocksContaining(body, TaskMonitor.DUMMY)
        nodes: list[ollvm_strip.BasicBlockNode] = []
        while code_blocks.hasNext():
            block = code_blocks.next()
            start_int = int(block.getMinAddress().getOffset())
            end_int = int(block.getMaxAddress().getOffset()) + 1
            succs: list[int] = []
            dests = block.getDestinations(TaskMonitor.DUMMY)
            while dests.hasNext():
                ref = dests.next()
                if _is_call_flow_ref(ref):
                    # Call edges are not intra-procedural control flow (BL/BLR keep falling through).
                    continue
                dest_addr = ref.getDestinationAddress()
                if dest_addr is not None and body.contains(dest_addr):
                    succs.append(int(dest_addr.getOffset()))
            insns: list[ollvm_strip.InstructionNode] = []
            for insn in listing.getInstructions(block, True):
                insns.append(_make_instruction_node(insn))
            nodes.append(
                ollvm_strip.BasicBlockNode(
                    address=start_int,
                    end_address=end_int,
                    successors=tuple(succs),
                    instructions=tuple(insns),
                )
            )
        return _fill_undefined_tail_blocks(program, function, nodes)
    except ImportError:
        pass

    # 2. Fallback path for test doubles or lightweight Python wrappers
    get_blocks = getattr(function, "getBasicBlocks", None)
    if callable(get_blocks):
        raw_blocks = list(get_blocks())
        if raw_blocks and isinstance(raw_blocks[0], ollvm_strip.BasicBlockNode):
            return _fill_undefined_tail_blocks(program, function, raw_blocks)

    insns_list: list[ollvm_strip.InstructionNode] = []
    if listing is not None and callable(getattr(listing, "getInstructions", None)):
        for insn in listing.getInstructions(body, True):
            insns_list.append(_make_instruction_node(insn))
    if not insns_list:
        return _fill_undefined_tail_blocks(program, function, [])
    base_blocks = _build_basic_blocks_from_insns(
        insns_list, default_step=_instruction_alignment(program)
    )
    return _fill_undefined_tail_blocks(program, function, base_blocks)


_CALL_SITE_MAX_INSNS = 8000
_CALL_SITE_MAX_BYTES = 256 * 1024
_CALL_SITE_MAX_TIMELINE_SLOTS = 16
_CALL_SITE_MAX_EVENTS_PER_SLOT = 64

_CALL_MNEMS = frozenset(
    {"bl", "blr", "blx", "bl.w", "blx.w", "call", "callq", "blraa", "blrab", "blraaz", "blrabz"}
)
_ARM64_ARG_REGS = tuple(f"x{i}" for i in range(8))
_ARM32_ARG_REGS = tuple(f"r{i}" for i in range(4))
_X86_64_ARG_REGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")

_IMM_RE = re.compile(r"^#?(-?0x[0-9a-fA-F]+|-?\d+)$")
_LSL_RE = re.compile(r"lsl\s+#?(0x[0-9a-fA-F]+|\d+)", re.IGNORECASE)
_MEM_BRACKET_RE = re.compile(r"\[\s*([a-zA-Z0-9_]+)(?:\s*,\s*#?(-?0x[0-9a-fA-F]+|-?\d+))?\s*\]")
_STACK_SLOT_EXPR_RE = re.compile(r"sp\+0x([0-9a-fA-F]+)", re.IGNORECASE)
_STACK_SLOT_INPUT_RE = re.compile(
    r"^(?:\[\s*)?(?:(?:sp|wsp)\s*(?:(?:\+|,\s*#?)\s*)?)?(0x[0-9a-fA-F]+|\d+)?(?:\s*\])?$",
    re.IGNORECASE,
)


def _canon_reg(name: str, arch: str) -> str:
    reg = name.strip().lower()
    if arch == "arm64":
        if reg in ("wsp", "sp"):
            return "sp"
        if reg in ("wzr", "xzr"):
            return "xzr"
        if len(reg) >= 2 and reg[0] == "w" and reg[1:].isdigit():
            return f"x{reg[1:]}"
        return reg
    if arch == "arm32":
        if reg == "r13":
            return "sp"
        return reg
    return reg


def _reg_size_bytes(reg: str) -> int:
    r = reg.strip().lower()
    if r.startswith("q"):
        return 16
    if r.startswith(("x", "d")):
        return 8
    return 4


def _parse_imm_token(token: str) -> int | None:
    m = _IMM_RE.match(token.strip())
    if m is None:
        return None
    try:
        return int(m.group(1), 0)
    except ValueError:
        return None


def _parse_stack_slot_offset(spec: str | int) -> int:
    if isinstance(spec, bool):
        raise ToolInputError("stack_slots 条目必须是栈偏移字符串或非负整数")
    if isinstance(spec, int):
        if spec < 0:
            raise ToolInputError("stack_slots 偏移不得为负数")
        return spec
    text = str(spec).strip()
    if not text:
        raise ToolInputError("stack_slots 条目不能为空")
    low = text.lower()
    if low in ("sp", "wsp", "[sp]", "[wsp]"):
        return 0
    m = _STACK_SLOT_INPUT_RE.match(text)
    if m is None or not m.group(1):
        raise ToolInputError("无法解析 stack_slots 条目")
    try:
        val = int(m.group(1), 0)
    except ValueError:
        raise ToolInputError("无法解析 stack_slots 条目") from None
    if val < 0:
        raise ToolInputError("stack_slots 偏移不得为负数")
    return val


def _format_stack_slot(offset: int) -> str:
    if offset == 0:
        return "sp"
    if offset > 0:
        return f"sp+0x{offset:x}"
    return f"sp-0x{-offset:x}"


def _split_asm_operands(operands_str: str) -> list[str]:
    """Split comma-separated assembly operands without splitting inside ``[...]``."""
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in operands_str:
        if ch == "[":
            depth += 1
            cur.append(ch)
        elif ch == "]":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            part = "".join(cur).strip()
            if part:
                parts.append(part)
            cur.clear()
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _detect_abi_arch(program: Any, records: list[dict[str, Any]]) -> str:
    get_lang_id = getattr(program, "getLanguageID", None)
    if callable(get_lang_id):
        try:
            lid = str(get_lang_id()).lower()
            if "aarch64" in lid or "arm64" in lid:
                return "arm64"
            if "arm" in lid or "thumb" in lid:
                return "arm32"
            if "x86:le:64" in lid or "x86_64" in lid:
                return "x86_64"
        except Exception:
            pass
    for rec in records[:64]:
        text = str(rec.get("text", "")).lower()
        if re.search(r"\b[xw](?:[0-9]|[12][0-9]|30)\b", text):
            return "arm64"
        if re.search(r"\br(?:[0-9]|1[0-2])\b", text):
            return "arm32"
        if re.search(r"\b(?:rdi|rsi|rdx|rcx|rax|rsp)\b", text):
            return "x86_64"
    return "arm64"


def _insn_to_callsite_record(insn: Any) -> dict[str, Any]:
    addr_obj = insn.getAddress()
    addr_int = _parse_int_address(addr_obj) or 0
    addr_str = str(addr_obj)
    mnem_fn = getattr(insn, "getMnemonicString", None)
    full_text = str(insn)
    if callable(mnem_fn):
        mnem = str(mnem_fn()).strip()
        num_ops_fn = getattr(insn, "getNumOperands", None)
        op_repr_fn = getattr(insn, "getDefaultOperandRepresentation", None)
        if callable(num_ops_fn) and callable(op_repr_fn):
            try:
                ops = [str(op_repr_fn(i)).strip() for i in range(int(num_ops_fn()))]
                operands_str = ", ".join(o for o in ops if o)
            except Exception:
                operands_str = (
                    full_text[len(mnem) :].strip() if full_text.startswith(mnem) else ""
                )
        else:
            operands_str = full_text[len(mnem) :].strip() if full_text.startswith(mnem) else ""
        if full_text == mnem and operands_str:
            full_text = f"{mnem} {operands_str}"
    else:
        parts = full_text.split(None, 1)
        mnem = parts[0] if parts else ""
        operands_str = parts[1] if len(parts) > 1 else ""
    get_len = getattr(insn, "getLength", None)
    length = max(1, int(get_len())) if callable(get_len) else 4
    flows: list[int] = []
    get_flows = getattr(insn, "getFlows", None)
    if callable(get_flows):
        try:
            for fl in get_flows() or ():
                fl_int = _parse_int_address(fl)
                if fl_int is not None:
                    flows.append(fl_int)
        except Exception:
            pass
    return {
        "address_int": addr_int,
        "address": addr_str,
        "mnemonic": mnem.lower(),
        "operands": operands_str,
        "text": full_text,
        "length": length,
        "flows": tuple(flows),
    }


def _collect_range_instructions(
    api: Any,
    program: Any,
    start_addr: Any,
    end_int: int,
    *,
    function: Any | None = None,
    max_insns: int = _CALL_SITE_MAX_INSNS,
) -> tuple[list[dict[str, Any]], int, int]:
    """Collect instructions in ``[start_addr, end_int)`` with read-only PseudoDisassembler fallback."""
    start_int = _parse_int_address(start_addr) or 0
    alignment = _instruction_alignment(program)
    get_listing = getattr(program, "getListing", None)
    listing = get_listing() if callable(get_listing) else None
    get_ins_at = getattr(listing, "getInstructionAt", None) if listing is not None else None
    get_data_at = (
        getattr(listing, "getDefinedDataContaining", None) if listing is not None else None
    )

    records: list[dict[str, Any]] = []
    seen_addrs: set[int] = set()
    pseudo_count = 0

    # If listing only supports getInstructions(...) (e.g. lightweight mocks without getInstructionAt)
    if not callable(get_ins_at) and listing is not None and callable(getattr(listing, "getInstructions", None)):
        src_iter = (
            listing.getInstructions(function.getBody(), True)
            if function is not None and callable(getattr(function, "getBody", None))
            else listing.getInstructions(start_addr, True)
        )
        for insn in src_iter:
            if len(records) >= max_insns:
                break
            rec = _insn_to_callsite_record(insn)
            if rec["address_int"] < start_int:
                continue
            if rec["address_int"] >= end_int:
                break
            if rec["address_int"] not in seen_addrs:
                seen_addrs.add(rec["address_int"])
                records.append(rec)
        actual_end = records[-1]["address_int"] + records[-1]["length"] if records else start_int
        return records, actual_end, 0

    pseudo: Any | None = None
    pseudo_tried = False
    add_fn = getattr(start_addr, "add", None)

    cur_int = start_int
    cursor = start_addr
    consecutive_failures = 0

    while cur_int < end_int and len(records) < max_insns:
        ins = None
        from_pseudo = False
        if callable(get_ins_at):
            try:
                ins = get_ins_at(cursor)
            except Exception:
                ins = None
        if ins is None:
            if callable(get_data_at):
                try:
                    if get_data_at(cursor) is not None:
                        cur_int += alignment
                        if callable(add_fn):
                            try:
                                cursor = add_fn(cur_int - start_int)
                            except Exception:
                                break
                        else:
                            break
                        continue
                except Exception:
                    pass
            if not pseudo_tried:
                pseudo_tried = True
                try:
                    pseudo = _new_pseudo_disassembler(program)
                except Exception:
                    pseudo = None
            if pseudo is not None and callable(getattr(pseudo, "disassemble", None)):
                try:
                    ins = pseudo.disassemble(cursor)
                    if ins is not None:
                        from_pseudo = True
                except Exception:
                    ins = None
        if ins is None:
            consecutive_failures += 1
            if consecutive_failures >= _TAIL_MAX_CONSECUTIVE_FAILURES:
                # If we haven't found anything via getInstructionAt, try listing.getInstructions fallback once
                if not records and listing is not None and callable(getattr(listing, "getInstructions", None)):
                    src_iter = (
                        listing.getInstructions(function.getBody(), True)
                        if function is not None and callable(getattr(function, "getBody", None))
                        else listing.getInstructions(start_addr, True)
                    )
                    for fallback_ins in src_iter:
                        if len(records) >= max_insns:
                            break
                        rec = _insn_to_callsite_record(fallback_ins)
                        if start_int <= rec["address_int"] < end_int and rec["address_int"] not in seen_addrs:
                            seen_addrs.add(rec["address_int"])
                            records.append(rec)
                break
            cur_int += alignment
            if callable(add_fn):
                try:
                    cursor = add_fn(cur_int - start_int)
                except Exception:
                    break
            else:
                break
            continue

        consecutive_failures = 0
        rec = _insn_to_callsite_record(ins)
        if rec["address_int"] not in seen_addrs:
            seen_addrs.add(rec["address_int"])
            records.append(rec)
            if from_pseudo:
                pseudo_count += 1
        step = max(1, int(rec["length"]))
        cur_int += step
        if callable(add_fn):
            try:
                cursor = add_fn(cur_int - start_int)
            except Exception:
                break
        else:
            break

    actual_end = records[-1]["address_int"] + records[-1]["length"] if records else start_int
    return records, actual_end, pseudo_count


def _resolve_callee_info(
    program: Any, api: Any, rec: dict[str, Any]
) -> tuple[str, str | None, bool]:
    """Return ``(callee_display, callee_symbol, is_indirect)`` for a call instruction record."""
    mnem = rec["mnemonic"]
    ops_str = str(rec["operands"]).strip()
    is_indirect = mnem in {"blr", "blraa", "blrab", "blraaz", "blrabz"} or (
        mnem in {"blx", "call", "callq"}
        and bool(re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]{0,4}", ops_str))
        and not ops_str.lower().startswith("0x")
    )
    if is_indirect:
        return ops_str or mnem, None, True

    target_int: int | None = None
    if rec["flows"]:
        target_int = int(rec["flows"][0])
    else:
        parsed_imm = _parse_imm_token(ops_str)
        if parsed_imm is not None:
            target_int = parsed_imm
        else:
            m = _HEX_TARGET_RE.search(ops_str)
            if m is not None and ops_str.lower().startswith(("0x", "ram:")):
                try:
                    target_int = int(m.group(1), 16)
                except ValueError:
                    target_int = None

    symbol_name: str | None = None
    if target_int is not None:
        addr_hex = f"0x{target_int:x}"
        addr_obj = None
        to_addr = getattr(api, "toAddr", None)
        if callable(to_addr):
            try:
                addr_obj = to_addr(addr_hex)
            except Exception:
                addr_obj = None
        if addr_obj is not None:
            get_fm = getattr(program, "getFunctionManager", None)
            fm = get_fm() if callable(get_fm) else None
            get_fn_at = getattr(fm, "getFunctionAt", None) if fm is not None else None
            if callable(get_fn_at):
                try:
                    fn = get_fn_at(addr_obj)
                    if fn is not None:
                        symbol_name = str(fn.getName())
                except Exception:
                    pass
            if symbol_name is None:
                get_st = getattr(program, "getSymbolTable", None)
                st = get_st() if callable(get_st) else None
                get_sym = getattr(st, "getPrimarySymbol", None) if st is not None else None
                if callable(get_sym):
                    try:
                        sym = get_sym(addr_obj)
                        if sym is not None:
                            symbol_name = str(sym.getName())
                    except Exception:
                        pass
        return addr_hex, symbol_name, False

    return ops_str, ops_str or None, False


def _callee_matches_filter(
    callee_filter: str, callee_addr: str, callee_sym: str | None, ops_str: str
) -> bool:
    needle = callee_filter.strip().lower()
    if not needle:
        return True
    needle_hex = needle.removeprefix("0x").lstrip("0") or "0"
    for cand in (callee_addr, callee_sym or "", ops_str):
        low = cand.lower()
        if not low:
            continue
        if needle in low:
            return True
        if low.startswith("0x"):
            cand_hex = low.removeprefix("0x").lstrip("0") or "0"
            if cand_hex == needle_hex:
                return True
    return False


def _extract_call_arg_setup(
    records: list[dict[str, Any]],
    call_idx: int,
    context_insns: int,
    arch: str,
) -> dict[str, str]:
    """Forward-evaluate the preceding ``context_insns`` before ``call_idx`` to extract ABI arg_setup."""
    win_start = max(0, call_idx - context_insns)
    # Trim window backward so we don't bleed across an earlier call or unconditional branch/ret
    for i in range(call_idx - 1, win_start - 1, -1):
        m = records[i]["mnemonic"]
        if m in _CALL_MNEMS or m in _UNCOND_BRANCH_MNEMS or m in _RET_MNEMS:
            win_start = i + 1
            break

    reg_expr: dict[str, str] = {}
    reg_int: dict[str, int] = {}
    reg_sp_off: dict[str, int] = {"sp": 0}

    for i in range(win_start, call_idx):
        rec = records[i]
        mnem = rec["mnemonic"]
        ops = _split_asm_operands(rec["operands"])
        if not ops:
            continue

        # ADRP / ADR
        if mnem in {"adrp", "adr"} and len(ops) >= 2:
            rd = _canon_reg(ops[0], arch)
            val = _parse_imm_token(ops[1])
            if val is None:
                m_hex = _HEX_TARGET_RE.search(ops[1])
                if m_hex:
                    try:
                        val = int(m_hex.group(1), 16)
                    except ValueError:
                        val = None
            if val is not None:
                reg_int[rd] = val
                reg_expr[rd] = f"0x{val:x}"
                reg_sp_off.pop(rd, None)
            else:
                reg_expr[rd] = ops[1]
                reg_int.pop(rd, None)
                reg_sp_off.pop(rd, None)
            continue

        # MOVZ / MOVN / MOVK / MOV
        if mnem in {"movz", "movn", "movk", "mov"} and len(ops) >= 2:
            rd = _canon_reg(ops[0], arch)
            is_32 = ops[0].strip().lower().startswith("w")
            mask = 0xFFFFFFFF if is_32 else 0xFFFFFFFFFFFFFFFF
            imm = _parse_imm_token(ops[1])
            shift = 0
            if len(ops) >= 3:
                lm = _LSL_RE.search(ops[2])
                if lm:
                    shift = int(lm.group(1), 0)
            if imm is not None:
                if mnem == "movk":
                    base = reg_int.get(rd, 0)
                    new_val = (base & ~(0xFFFF << shift)) | ((imm & 0xFFFF) << shift)
                    new_val &= mask
                    reg_int[rd] = new_val
                    reg_expr[rd] = f"0x{new_val:x}"
                elif mnem == "movn":
                    new_val = (~(imm << shift)) & mask
                    reg_int[rd] = new_val
                    reg_expr[rd] = f"0x{new_val:x}"
                else:
                    new_val = (imm << shift) & mask
                    reg_int[rd] = new_val
                    reg_expr[rd] = f"0x{new_val:x}"
                reg_sp_off.pop(rd, None)
            else:
                src = _canon_reg(ops[1], arch)
                if src == "xzr":
                    reg_int[rd] = 0
                    reg_expr[rd] = "0x0"
                    reg_sp_off.pop(rd, None)
                elif src in reg_sp_off:
                    off = reg_sp_off[src]
                    reg_sp_off[rd] = off
                    reg_expr[rd] = _format_stack_slot(off)
                    reg_int.pop(rd, None)
                elif src in reg_int:
                    reg_int[rd] = reg_int[src]
                    reg_expr[rd] = reg_expr[src]
                    reg_sp_off.pop(rd, None)
                elif src in reg_expr:
                    reg_expr[rd] = reg_expr[src]
                    reg_int.pop(rd, None)
                    reg_sp_off.pop(rd, None)
                else:
                    reg_expr[rd] = src
                    reg_int.pop(rd, None)
                    reg_sp_off.pop(rd, None)
            continue

        # ORR rd, xzr/wzr, rm (ARM64 mov alias)
        if mnem == "orr" and len(ops) >= 3:
            rd = _canon_reg(ops[0], arch)
            rn = _canon_reg(ops[1], arch)
            if rn == "xzr":
                imm = _parse_imm_token(ops[2])
                if imm is not None:
                    reg_int[rd] = imm
                    reg_expr[rd] = f"0x{imm:x}"
                    reg_sp_off.pop(rd, None)
                else:
                    rm = _canon_reg(ops[2], arch)
                    if rm in reg_sp_off:
                        reg_sp_off[rd] = reg_sp_off[rm]
                        reg_expr[rd] = _format_stack_slot(reg_sp_off[rm])
                        reg_int.pop(rd, None)
                    elif rm in reg_int:
                        reg_int[rd] = reg_int[rm]
                        reg_expr[rd] = reg_expr[rm]
                        reg_sp_off.pop(rd, None)
                    else:
                        reg_expr[rd] = reg_expr.get(rm, rm)
                        reg_int.pop(rd, None)
                        reg_sp_off.pop(rd, None)
                continue

        # ADD / SUB (immediate or sp-relative)
        if mnem in {"add", "adds", "sub", "subs"} and len(ops) >= 3:
            rd = _canon_reg(ops[0], arch)
            rn = _canon_reg(ops[1], arch)
            imm = _parse_imm_token(ops[2])
            if imm is not None:
                shift = 0
                if len(ops) >= 4:
                    lm = _LSL_RE.search(ops[3])
                    if lm:
                        shift = int(lm.group(1), 0)
                delta = (imm << shift) * (-1 if mnem.startswith("sub") else 1)
                if rn in reg_sp_off:
                    new_off = reg_sp_off[rn] + delta
                    reg_sp_off[rd] = new_off
                    reg_expr[rd] = _format_stack_slot(new_off)
                    reg_int.pop(rd, None)
                elif rn in reg_int:
                    is_32 = ops[0].strip().lower().startswith("w")
                    mask = 0xFFFFFFFF if is_32 else 0xFFFFFFFFFFFFFFFF
                    new_val = (reg_int[rn] + delta) & mask
                    reg_int[rd] = new_val
                    reg_expr[rd] = f"0x{new_val:x}"
                    reg_sp_off.pop(rd, None)
                else:
                    sign = "+" if delta >= 0 else "-"
                    reg_expr[rd] = f"{rn}{sign}0x{abs(delta):x}"
                    reg_int.pop(rd, None)
                    reg_sp_off.pop(rd, None)
                continue

        # Loads: LDR / LDRB / LDRH / LDRSW / LDUR / LDP
        if mnem in {"ldr", "ldrb", "ldrh", "ldrsw", "ldrsh", "ldrsb", "ldur", "ldp"}:
            mem_m = _MEM_BRACKET_RE.search(rec["operands"])
            if mem_m is not None:
                base = _canon_reg(mem_m.group(1), arch)
                off = int(mem_m.group(2), 0) if mem_m.group(2) else 0
                targets_load: list[tuple[str, int]] = []
                if mnem == "ldp" and len(ops) >= 3:
                    rt1 = _canon_reg(ops[0], arch)
                    rt2 = _canon_reg(ops[1], arch)
                    targets_load.append((rt1, off))
                    targets_load.append((rt2, off + _reg_size_bytes(ops[0])))
                elif len(ops) >= 2:
                    targets_load.append((_canon_reg(ops[0], arch), off))
                for rt, slot_off in targets_load:
                    if base in reg_sp_off:
                        eff_off = reg_sp_off[base] + slot_off
                        reg_expr[rt] = f"*({_format_stack_slot(eff_off)})"
                    elif base in reg_int:
                        reg_expr[rt] = f"*(0x{reg_int[base] + slot_off:x})"
                    elif slot_off == 0:
                        reg_expr[rt] = f"*({base})"
                    elif slot_off > 0:
                        reg_expr[rt] = f"*({base}+0x{slot_off:x})"
                    else:
                        reg_expr[rt] = f"*({base}-0x{-slot_off:x})"
                    reg_int.pop(rt, None)
                    reg_sp_off.pop(rt, None)
                continue

        # Stores / compares / branches don't clobber destination arg registers
        if mnem.startswith(("str", "stp", "stur", "cmp", "cmn", "tst", "b", "cb", "tb")):
            continue

        # Generic write to ops[0]
        rd = _canon_reg(ops[0], arch)
        if rd != "sp":
            reg_expr[rd] = rec["text"]
            reg_int.pop(rd, None)
            reg_sp_off.pop(rd, None)

    if arch == "arm64":
        abi_regs = _ARM64_ARG_REGS
    elif arch == "arm32":
        abi_regs = _ARM32_ARG_REGS
    else:
        abi_regs = _X86_64_ARG_REGS

    return {reg: reg_expr[reg] for reg in abi_regs if reg in reg_expr}


def _extract_post_use(
    records: list[dict[str, Any]],
    call_idx: int,
    arch: str,
) -> list[dict[str, str]]:
    """Inspect up to 2 instructions after ``call_idx`` that consume the return register."""
    if arch == "arm64":
        ret_re = re.compile(r"\b[xw]0\b", re.IGNORECASE)
    elif arch == "arm32":
        ret_re = re.compile(r"\br0\b", re.IGNORECASE)
    else:
        ret_re = re.compile(r"\b(?:rax|eax|ax|al)\b", re.IGNORECASE)

    uses: list[dict[str, str]] = []
    for j in range(call_idx + 1, min(len(records), call_idx + 3)):
        rec = records[j]
        mnem = rec["mnemonic"]
        if mnem in _CALL_MNEMS:
            break
        ops = _split_asm_operands(rec["operands"])
        # Check if return reg is read: for stores/compares/branches, any operand counts;
        # for 2+ operand ALU/mov/ldr, check source operands (ops[1:]).
        if mnem.startswith(("str", "stp", "stur", "cmp", "cmn", "tst", "cb", "tb", "ret")):
            read_text = rec["operands"]
        elif len(ops) >= 2:
            read_text = ", ".join(ops[1:])
        else:
            read_text = rec["operands"]
        if ret_re.search(read_text):
            uses.append({"address": rec["address"], "insn": rec["text"]})
        if mnem in _UNCOND_BRANCH_MNEMS or mnem in _RET_MNEMS:
            break
    return uses


def _build_stack_slot_timeline(
    records: list[dict[str, Any]],
    tracked_offsets: list[int],
    arch: str,
) -> dict[str, list[dict[str, str]]]:
    """Build chronological ``{slot: [{address, op, reg, insn}, ...]}`` events for tracked stack offsets."""
    if not tracked_offsets:
        return {}
    tracked_set = set(tracked_offsets)
    timeline: dict[str, list[dict[str, str]]] = {
        _format_stack_slot(off): [] for off in tracked_offsets
    }
    # Track sp-derived temporary registers (e.g. `add x0, sp, #0x2, lsl #12` -> `x0 = sp+0x2000`)
    sp_derived: dict[str, int] = {"sp": 0}

    def _emit(slot_off: int, addr_str: str, op: str, reg: str, insn_text: str) -> None:
        if slot_off not in tracked_set:
            return
        key = _format_stack_slot(slot_off)
        bucket = timeline[key]
        if len(bucket) < _CALL_SITE_MAX_EVENTS_PER_SLOT:
            bucket.append({"address": addr_str, "op": op, "reg": reg, "insn": insn_text})

    for rec in records:
        mnem = rec["mnemonic"]
        ops = _split_asm_operands(rec["operands"])
        if not ops:
            continue

        # Reset non-sp derived registers across calls/branches conservatively
        if mnem in _CALL_MNEMS:
            sp_derived = {"sp": 0}
            continue

        # ADD / SUB sp-relative address formation
        if mnem in {"add", "adds", "sub", "subs"} and len(ops) >= 3:
            rd = _canon_reg(ops[0], arch)
            rn = _canon_reg(ops[1], arch)
            imm = _parse_imm_token(ops[2])
            if imm is not None and rn in sp_derived and rd != "sp":
                shift = 0
                if len(ops) >= 4:
                    lm = _LSL_RE.search(ops[3])
                    if lm:
                        shift = int(lm.group(1), 0)
                delta = (imm << shift) * (-1 if mnem.startswith("sub") else 1)
                new_off = sp_derived[rn] + delta
                sp_derived[rd] = new_off
                _emit(new_off, rec["address"], "addr_of", ops[0].strip(), rec["text"])
                continue
            if rd != "sp":
                sp_derived.pop(rd, None)
            continue

        # MOV reg copy preserving sp-derived offset
        if mnem == "mov" and len(ops) >= 2:
            rd = _canon_reg(ops[0], arch)
            rm = _canon_reg(ops[1], arch)
            if rm in sp_derived and rd != "sp":
                sp_derived[rd] = sp_derived[rm]
                _emit(sp_derived[rd], rec["address"], "addr_of", ops[0].strip(), rec["text"])
            elif rd != "sp":
                sp_derived.pop(rd, None)
            continue

        # Stores to stack slot
        if mnem in {"str", "strb", "strh", "stur", "stp"}:
            mem_m = _MEM_BRACKET_RE.search(rec["operands"])
            if mem_m is not None:
                base = _canon_reg(mem_m.group(1), arch)
                off = int(mem_m.group(2), 0) if mem_m.group(2) else 0
                if base in sp_derived:
                    base_off = sp_derived[base]
                    if mnem == "stp" and len(ops) >= 3:
                        _emit(base_off + off, rec["address"], "write", ops[0].strip(), rec["text"])
                        _emit(
                            base_off + off + _reg_size_bytes(ops[0]),
                            rec["address"],
                            "write",
                            ops[1].strip(),
                            rec["text"],
                        )
                    elif len(ops) >= 2:
                        _emit(base_off + off, rec["address"], "write", ops[0].strip(), rec["text"])
            continue

        # Loads from stack slot
        if mnem in {"ldr", "ldrb", "ldrh", "ldrsw", "ldrsh", "ldrsb", "ldur", "ldp"}:
            mem_m = _MEM_BRACKET_RE.search(rec["operands"])
            if mem_m is not None:
                base = _canon_reg(mem_m.group(1), arch)
                off = int(mem_m.group(2), 0) if mem_m.group(2) else 0
                if base in sp_derived:
                    base_off = sp_derived[base]
                    if mnem == "ldp" and len(ops) >= 3:
                        _emit(base_off + off, rec["address"], "read", ops[0].strip(), rec["text"])
                        _emit(
                            base_off + off + _reg_size_bytes(ops[0]),
                            rec["address"],
                            "read",
                            ops[1].strip(),
                            rec["text"],
                        )
                    elif len(ops) >= 2:
                        _emit(base_off + off, rec["address"], "read", ops[0].strip(), rec["text"])
            # Clobber destination register(s) in sp_derived
            if mnem == "ldp" and len(ops) >= 2:
                sp_derived.pop(_canon_reg(ops[0], arch), None)
                sp_derived.pop(_canon_reg(ops[1], arch), None)
            elif ops:
                sp_derived.pop(_canon_reg(ops[0], arch), None)
            continue

        # Any other instruction writing ops[0] invalidates sp_derived[rd]
        if not mnem.startswith(("cmp", "cmn", "tst", "b", "cb", "tb")):
            rd = _canon_reg(ops[0], arch)
            if rd != "sp":
                sp_derived.pop(rd, None)

    return timeline


def register_inspection_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def data_list(
        program_id: str, contains_type: str | None = None, offset: int = 0, limit: int = 100
    ) -> list[dict[str, object]]:
        values = workspace.get(program_id).getCurrentProgram().getListing().getDefinedData(True)
        if contains_type is not None:
            needle = contains_type.casefold()
            values = (item for item in values if needle in str(item.getDataType()).casefold())
        return [_data_json(item) for item in _page(values, offset, limit)]

    def data_get(program_id: str, address: str) -> dict[str, object]:
        api = workspace.get(program_id)
        data = api.getCurrentProgram().getListing().getDefinedDataContaining(_address(api, address))
        if data is None:
            raise ToolInputError(f"地址没有已定义数据：{address}")
        return _data_json(data)

    def comments_list(program_id: str, offset: int = 0, limit: int = 100) -> list[dict[str, str]]:
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        listing = program.getListing()
        addresses = listing.getCommentAddressIterator(program.getMemory(), True)

        def comments() -> Iterable[dict[str, str]]:
            for address in addresses:
                for name, kind in _comment_types().items():
                    text = listing.getComment(kind, address)
                    if text is not None:
                        yield {"address": str(address), "kind": name, "text": str(text)}

        return _page(comments(), offset, limit)

    def variables_list(program_id: str, address: str) -> list[dict[str, object]]:
        api = workspace.get(program_id)
        return [
            {
                "name": str(variable.getName()),
                "data_type": str(variable.getDataType()),
                "storage": str(variable.getVariableStorage()),
                "role": "parameter" if _is_parameter(variable) else "local",
                "comment": None if variable.getComment() is None else str(variable.getComment()),
            }
            for variable in _function(api, address).getAllVariables()
        ]

    def pcode_list(program_id: str, address: str, limit: int = 1000) -> list[dict[str, object]]:
        if not 1 <= limit <= 10_000:
            raise ToolInputError("limit 必须在 1 到 10000 之间")
        api = workspace.get(program_id)
        function = _function(api, address)
        instructions = (
            api.getCurrentProgram().getListing().getInstructions(function.getBody(), True)
        )
        return [
            {
                "address": str(instruction.getAddress()),
                "ops": [str(op) for op in instruction.getPcode()],
            }
            for instruction in islice(instructions, limit)
        ]

    def data_types_list(
        program_id: str, contains: str | None = None, offset: int = 0, limit: int = 100
    ) -> list[dict[str, object]]:
        values = (
            workspace.get(program_id).getCurrentProgram().getDataTypeManager().getAllDataTypes()
        )
        if contains is not None:
            needle = contains.casefold()
            values = (item for item in values if needle in str(item.getPathName()).casefold())
        return [
            {
                "name": str(item.getName()),
                "path": str(item.getPathName()),
                "length": int(item.getLength()),
                "description": str(item.getDescription()),
            }
            for item in _page(values, offset, limit)
        ]

    def function_tags(program_id: str, address: str) -> list[dict[str, str]]:
        api = workspace.get(program_id)
        tags = sorted(_function(api, address).getTags(), key=lambda item: str(item.getName()))
        return [{"name": str(tag.getName()), "comment": str(tag.getComment())} for tag in tags]

    def bookmarks_list(program_id: str, offset: int = 0, limit: int = 100) -> list[dict[str, str]]:
        values = (
            workspace.get(program_id)
            .getCurrentProgram()
            .getBookmarkManager()
            .getBookmarksIterator()
        )
        return [
            {
                "address": str(item.getAddress()),
                "type": str(item.getTypeString()),
                "category": str(item.getCategory()),
                "comment": str(item.getComment()),
            }
            for item in _page(values, offset, limit)
        ]

    def ollvm_scan(
        program_id: str,
        min_score: int = 30,
        obf_type: str | None = None,
        limit: int = 50,
        offset: int = 0,
        summary_only: bool = False,
    ) -> dict[str, Any]:
        if offset < 0 or not 1 <= limit <= 1000:
            raise ToolInputError("offset 不得小于 0，limit 必须在 1 到 1000 之间")
        if isinstance(min_score, bool) or not isinstance(min_score, int) or not 0 <= min_score <= 100:
            raise ToolInputError("min_score 必须在 0 到 100 之间")
        obf_norm: str | None = None
        sort_by = "overall"
        if obf_type is not None:
            obf_norm = str(obf_type).strip().lower()
            if obf_norm not in {"cff", "bcf", "mba", "overall", "size"}:
                value = obf_type
                raise ToolInputError(f"无效的 obf_type：{value}（支持 cff、bcf、mba、overall、size）")
            sort_by = obf_norm

        gen = search_index.get_program_generation(program_id)
        cache_key = (id(workspace), program_id, gen)
        base_scan = _cache_get(_OLLVM_RADAR_CACHE, cache_key)
        if base_scan is None:
            api = workspace.get(program_id)
            program = api.getCurrentProgram()
            mirror = _get_memory_mirror(workspace, program_id)
            source: Any = mirror if mirror is not None else b""

            get_fm = getattr(program, "getFunctionManager", None)
            fm = get_fm() if callable(get_fm) else None
            functions: Any = fm
            if functions is None:
                seed_loader = getattr(workspace, "load_seed_catalog", None)
                if callable(seed_loader):
                    functions = seed_loader(program_id)
            if functions is None:
                functions = ()

            get_mem = getattr(program, "getMemory", None)
            mem = get_mem() if callable(get_mem) else None
            blocks = list(mem.getBlocks()) if mem is not None and callable(getattr(mem, "getBlocks", None)) else None

            xc = _open_xref_cache(workspace, program_id)
            try:
                base_scan = ollvm_radar.scan_program_ollvm(
                    source,
                    functions,
                    xref_cache=xc,
                    memory_blocks=blocks,
                    min_score=0,
                    sort_by="overall",
                    limit=100_000,
                    offset=0,
                )
            finally:
                if xc is not None:
                    xc.close()
            _cache_put(_OLLVM_RADAR_CACHE, cache_key, base_scan)
            # Also warm bss_guards cache for this (workspace, program_id, gen)
            bss_set = frozenset(
                int(g["address_int"])
                for g in base_scan.get("bss_guards", ())
                if isinstance(g, dict) and isinstance(g.get("address_int"), int)
            )
            _cache_put(_BSS_GUARD_CACHE, cache_key, bss_set)

        all_findings = list(base_scan.get("findings", ()))
        if sort_by == "cff":
            all_findings.sort(
                key=lambda item: (-int(item.get("cff_score", 0)), -int(item.get("overall_score", 0)), -int(item.get("size", 0)), int(item.get("address_int", 0)))
            )
        elif sort_by == "bcf":
            all_findings.sort(
                key=lambda item: (-int(item.get("bcf_score", 0)), -int(item.get("overall_score", 0)), -int(item.get("size", 0)), int(item.get("address_int", 0)))
            )
        elif sort_by == "mba":
            all_findings.sort(
                key=lambda item: (-int(item.get("mba_score", 0)), -int(item.get("overall_score", 0)), -int(item.get("size", 0)), int(item.get("address_int", 0)))
            )
        elif sort_by == "size":
            all_findings.sort(
                key=lambda item: (-int(item.get("size", 0)), -int(item.get("overall_score", 0)), int(item.get("address_int", 0)))
            )

        if obf_norm in {"cff", "bcf", "mba"}:
            score_key = f"{obf_norm}_score"
            filtered = [item for item in all_findings if int(item.get(score_key, 0)) >= min_score]
        else:
            filtered = [item for item in all_findings if int(item.get("overall_score", 0)) >= min_score]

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

    def magic_tables_scan(
        program_id: str,
        min_cluster_size: int = 5,
        min_anchor_ratio: float = 0.7,
    ) -> dict[str, Any]:
        if isinstance(min_cluster_size, bool) or not isinstance(min_cluster_size, int) or min_cluster_size < 2:
            raise ToolInputError("min_cluster_size 必须是大于等于 2 的整数")
        if (
            isinstance(min_anchor_ratio, bool)
            or not isinstance(min_anchor_ratio, (int, float))
            or not 0.0 <= float(min_anchor_ratio) <= 1.0
        ):
            raise ToolInputError("min_anchor_ratio 必须在 0.0 到 1.0 之间")

        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        mirror = _get_memory_mirror(workspace, program_id)
        load_seed = getattr(workspace, "load_seed_catalog", None)
        seed_catalog = load_seed(program_id) if callable(load_seed) else None
        return magic_tables.scan_program_magic_tables(
            program,
            mirror=mirror,
            seed_catalog=seed_catalog,
            min_cluster_size=min_cluster_size,
            min_anchor_ratio=float(min_anchor_ratio),
        )

    def const_prop_search(
        program_id: str,
        value: str | int | None = None,
        candidate_names: list[str] | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        if offset < 0 or not 1 <= limit <= 1000:
            raise ToolInputError("offset 不得小于 0，limit 必须在 1 到 1000 之间")

        api = workspace.get(program_id)
        _ = api.getCurrentProgram()
        mirror = _get_memory_mirror(workspace, program_id)
        source: Any = mirror if mirror is not None else b""
        hits = const_prop.scan_arm64_computed_constants(source)
        index = const_prop.ComputedConstIndex(hits)

        result: dict[str, Any] = {"limit": limit, "offset": offset}
        if value is not None:
            try:
                matched = index.query(value)
            except ValueError as exc:
                raise ToolInputError(f"无效常量值：{value}") from exc
            result["value"] = value
            result["matches"] = [h.to_dict() for h in matched[offset : offset + limit]]
            result["total"] = len(matched)
        elif not candidate_names:
            result["matches"] = [h.to_dict() for h in hits[offset : offset + limit]]
            result["total"] = len(hits)

        if candidate_names:
            hash_matches = index.match_hashes(candidate_names)
            result["candidate_count"] = len(candidate_names)
            result["hash_matches"] = [m.to_dict() for m in hash_matches[offset : offset + limit]]
            if "total" not in result:
                result["total"] = len(hash_matches)

        return result

    def artifact_falsify(
        program_id: str,
        kind: str,
        target: str | None = None,
        value: str | int | None = None,
        length: int = 128,
        matrix_a: list[list[int]] | None = None,
        vector_b: list[int] | None = None,
    ) -> dict[str, Any]:
        kind_norm = str(kind).strip().lower()
        if kind_norm == "blob":
            if target is None or not str(target).strip():
                raise ToolInputError("kind='blob' 必须提供 target 地址")
            if isinstance(length, bool) or not isinstance(length, int) or not 1 <= length <= 1_048_576:
                raise ToolInputError("length 必须在 1 到 1048576 之间")
            api = workspace.get(program_id)
            program = api.getCurrentProgram()
            data = _read_program_bytes(workspace, program_id, api, program, str(target), length)
            direct_xrefs = 0
            addr_obj = _address(api, str(target))
            addr_int = _parse_int_address(addr_obj)
            xc = _open_xref_cache(workspace, program_id)
            if xc is not None:
                try:
                    if addr_int is not None:
                        direct_xrefs = len(xc.query_to(addr_int))
                finally:
                    xc.close()
            else:
                get_rm = getattr(program, "getReferenceManager", None)
                rm = get_rm() if callable(get_rm) else None
                if rm is not None and callable(getattr(rm, "getReferencesTo", None)):
                    try:
                        direct_xrefs = sum(1 for _ in rm.getReferencesTo(addr_obj))
                    except Exception:
                        direct_xrefs = 0
            return falsify.falsify_blob(data, address=str(target), direct_xrefs=direct_xrefs)

        if kind_norm == "constant":
            const_val = value if value is not None else target
            if const_val is None or (isinstance(const_val, str) and not const_val.strip()):
                raise ToolInputError("kind='constant' 必须提供 value")
            try:
                parsed = arm64_imm.parse_immediate_value(const_val)
            except ValueError as exc:
                value = const_val
                raise ToolInputError(f"无效常量值：{value}") from exc
            api = workspace.get(program_id)
            _ = api.getCurrentProgram()
            mirror = _get_memory_mirror(workspace, program_id)
            raw_hits = 0
            split_imm_hits = 0
            hash_hits = 0
            if mirror is not None:
                width = 4 if parsed <= 0xFFFFFFFF else 8
                needles = {
                    parsed.to_bytes(width, "little"),
                    parsed.to_bytes(width, "big"),
                }
                for needle in needles:
                    try:
                        search_res = memory_cache.search_bytes_in_mirror(
                            mirror,
                            needle,
                            start_address=None,
                            max_results=16,
                            scan_limit=100_000,
                        )
                        if isinstance(search_res, dict):
                            raw_hits += len(search_res.get("matches", ()))
                    except Exception:
                        pass
                try:
                    imm_hits = arm64_imm.scan_mirror_arm64_immediates(mirror, parsed) or []
                    split_imm_hits = len(imm_hits)
                except Exception:
                    split_imm_hits = 0
                try:
                    cp_hits = const_prop.scan_arm64_computed_constants(mirror)
                    hash_hits = len(const_prop.ComputedConstIndex(cp_hits).query(parsed))
                except Exception:
                    hash_hits = 0
            return falsify.falsify_constant(
                const_val,
                raw_hits=raw_hits,
                split_imm_hits=split_imm_hits,
                hash_hits=hash_hits,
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
        program_id: str,
        address: str | None = None,
        expression: str | None = None,
        mode: str = "cfg",
        target: str | None = None,
        include_details: bool = False,
    ) -> dict[str, Any]:
        mode_norm = str(mode).strip().lower()
        resolved_addr: str | None = None
        if address is not None and str(address).strip():
            resolved_addr = str(address).strip()
        elif target is not None and str(target).strip():
            resolved_addr = str(target).strip()

        if mode_norm == "mba":
            if expression is not None and str(expression).strip():
                try:
                    return ollvm_strip.simplify_linear_mba(expression)
                except ValueError as exc:
                    raise ToolInputError("无法解析或化简 MBA 表达式") from exc
            if resolved_addr is not None:
                api = workspace.get(program_id)
                program = api.getCurrentProgram()
                function = _function_for_deobfuscate(api, program, resolved_addr)
                blocks = _extract_basic_blocks_for_strip(program, function)
                res = ollvm_strip.scan_function_mba(blocks)
                get_entry = getattr(function, "getEntryPoint", None)
                res["function_address"] = (
                    str(get_entry()) if callable(get_entry) else resolved_addr
                )
                return res
            raise ToolInputError("mode='mba' 必须提供非空 expression 或函数 address")

        if mode_norm == "cfg":
            if resolved_addr is None:
                raise ToolInputError("mode='cfg' 必须提供函数 address")
            t0 = time.perf_counter()
            api = workspace.get(program_id)
            program = api.getCurrentProgram()
            function = _function_for_deobfuscate(api, program, resolved_addr)
            blocks = _extract_basic_blocks_for_strip(program, function)
            t1 = time.perf_counter()

            mirror = _get_memory_mirror(workspace, program_id)
            get_mem = getattr(program, "getMemory", None)
            mem = get_mem() if callable(get_mem) else None
            mem_blocks = (
                list(mem.getBlocks())
                if mem is not None and callable(getattr(mem, "getBlocks", None))
                else None
            )

            gen = search_index.get_program_generation(program_id)
            guard_cache_key = (id(workspace), program_id, gen)
            cached_guards = _cache_get(_BSS_GUARD_CACHE, guard_cache_key)
            if cached_guards is not None:
                bss_guards: set[int] = set(cached_guards)
            else:
                bss_guards = set()
                xc = _open_xref_cache(workspace, program_id)
                if xc is not None:
                    try:
                        report = ollvm_radar.find_zero_write_bss_guards(
                            xc,
                            memory_blocks=mem_blocks,
                            mirror=mirror,
                        )
                        bss_guards = {g.address for g in report.guards}
                    except Exception:
                        bss_guards = set()
                    finally:
                        xc.close()
                _cache_put(_BSS_GUARD_CACHE, guard_cache_key, frozenset(bss_guards))
            t2 = time.perf_counter()

            # Build read-only memory accessor for ARM64/ARM32 indirect-branch jump table recovery
            def _read_mem_ro(addr_int: int, size: int) -> bytes | None:
                addr_hex = f"0x{addr_int:x}"
                if mirror is not None:
                    read_fn = getattr(mirror, "read_bytes", None)
                    if callable(read_fn):
                        try:
                            mirrored = read_fn(addr_hex, size)
                            if mirrored is not None:
                                raw = bytes(mirrored[1])
                                if len(raw) == size:
                                    return raw
                        except Exception:
                            pass
                if mem is not None:
                    get_bytes = getattr(mem, "getBytes", None)
                    if callable(get_bytes):
                        try:
                            addr_obj = api.toAddr(addr_hex)
                            if addr_obj is not None:
                                buf = bytearray(size)
                                try:
                                    count = get_bytes(addr_obj, buf)
                                    if isinstance(count, int):
                                        return bytes(buf[:count]) if count == size else None
                                    return bytes(buf) if len(buf) == size else None
                                except TypeError:
                                    raw = get_bytes(addr_obj, size)
                                    return bytes(raw) if raw is not None and len(raw) == size else None
                        except Exception:
                            return None
                return None

            exec_ranges: list[tuple[int, int]] = []
            if mem_blocks:
                for blk in mem_blocks:
                    is_exec_fn = getattr(blk, "isExecute", None)
                    if callable(is_exec_fn):
                        try:
                            if not is_exec_fn():
                                continue
                        except Exception:
                            continue
                    start_fn = getattr(blk, "getStart", None)
                    end_fn = getattr(blk, "getEnd", None)
                    if callable(start_fn) and callable(end_fn):
                        lo = _parse_int_address(start_fn())
                        hi = _parse_int_address(end_fn())
                        if lo is not None and hi is not None and hi >= lo:
                            exec_ranges.append((lo, hi + 1))

            stripped = ollvm_strip.strip_ollvm_cfg(
                blocks,
                zero_write_bss_guards=bss_guards,
                memory=_read_mem_ro,
                valid_target_ranges=exec_ranges or None,
                image_base=_program_image_base(program),
            )
            t3 = time.perf_counter()
            payload = stripped.to_dict(compact=not bool(include_details))
            payload["dispatchers_found"] = stripped.dispatchers_found
            payload["state_storage_kinds"] = list(stripped.state_storage_kinds)
            payload["evidence_level"] = "static_cfg_recovery"
            t4 = time.perf_counter()
            payload["timings_ms"] = {
                "extract_ms": round((t1 - t0) * 1000.0, 3),
                "guard_walk_ms": round((t2 - t1) * 1000.0, 3),
                "strip_ms": round((t3 - t2) * 1000.0, 3),
                "render_ms": round((t4 - t3) * 1000.0, 3),
            }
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
    ) -> dict[str, Any]:
        eff_target = (
            target
            if (target is not None and str(target).strip())
            else (address if (address is not None and str(address).strip()) else None)
        )
        if eff_target is None:
            raise ToolInputError("必须提供 target 地址")
        if (
            isinstance(context_insns, bool)
            or not isinstance(context_insns, int)
            or not 1 <= context_insns <= 32
        ):
            raise ToolInputError("context_insns 必须在 1 到 32 之间")
        if (
            isinstance(max_sites, bool)
            or not isinstance(max_sites, int)
            or not 1 <= max_sites <= 500
        ):
            raise ToolInputError("max_sites 必须在 1 到 500 之间")

        explicit_slots: list[int] | None = None
        if stack_slots is not None:
            raw_slots = [stack_slots] if isinstance(stack_slots, (str, int)) else list(stack_slots)
            parsed_slots: list[int] = []
            for item in raw_slots:
                off = _parse_stack_slot_offset(item)
                if off not in parsed_slots:
                    parsed_slots.append(off)
                if len(parsed_slots) >= _CALL_SITE_MAX_TIMELINE_SLOTS:
                    break
            explicit_slots = parsed_slots

        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        start_addr = _address(api, str(eff_target))
        start_int = _parse_int_address(start_addr)
        if start_int is None:
            raise ToolInputError("无法解析起始地址")

        func: Any | None = None
        if end_address is not None and str(end_address).strip():
            end_addr = _address(api, str(end_address))
            end_int = _parse_int_address(end_addr)
            if end_int is None or end_int <= start_int:
                raise ToolInputError("end_address 必须大于 target")
            scan_start_addr = start_addr
            scan_start_int = start_int
            scan_end_int = min(end_int, scan_start_int + _CALL_SITE_MAX_BYTES)
        else:
            get_func_containing = getattr(api, "getFunctionContaining", None)
            if callable(get_func_containing):
                try:
                    func = get_func_containing(start_addr)
                except Exception:
                    func = None
            if func is not None and callable(getattr(func, "getEntryPoint", None)):
                scan_start_addr = func.getEntryPoint()
                scan_start_int = _parse_int_address(scan_start_addr) or start_int
                body = func.getBody() if callable(getattr(func, "getBody", None)) else None
                body_max_int = (
                    (_parse_int_address(body.getMaxAddress()) + 1)
                    if body is not None
                    and callable(getattr(body, "getMaxAddress", None))
                    and _parse_int_address(body.getMaxAddress()) is not None
                    else scan_start_int + 4096
                )
                next_fn_int = _next_function_entry(program, scan_start_addr, scan_start_int)
                _is_exec, blk_end = _exec_block_bounds(program, scan_start_addr)
                candidate_end = body_max_int
                if next_fn_int is not None and next_fn_int > candidate_end:
                    candidate_end = next_fn_int
                elif blk_end is not None and (blk_end + 1) > candidate_end:
                    candidate_end = min(blk_end + 1, scan_start_int + _CALL_SITE_MAX_BYTES)
                if blk_end is not None:
                    candidate_end = min(candidate_end, blk_end + 1)
                scan_end_int = min(candidate_end, scan_start_int + _CALL_SITE_MAX_BYTES)
            else:
                scan_start_addr = start_addr
                scan_start_int = start_int
                next_fn_int = _next_function_entry(program, scan_start_addr, scan_start_int)
                _is_exec, blk_end = _exec_block_bounds(program, scan_start_addr)
                candidate_end = scan_start_int + 4096
                if next_fn_int is not None:
                    candidate_end = min(candidate_end, next_fn_int)
                if blk_end is not None:
                    candidate_end = min(candidate_end, blk_end + 1)
                scan_end_int = min(candidate_end, scan_start_int + _CALL_SITE_MAX_BYTES)

        records, actual_end_int, pseudo_count = _collect_range_instructions(
            api,
            program,
            scan_start_addr,
            scan_end_int,
            function=func,
            max_insns=_CALL_SITE_MAX_INSNS,
        )
        arch = _detect_abi_arch(program, records)

        call_sites: list[dict[str, Any]] = []
        total_matched = 0
        auto_slots: list[int] = []

        for idx, rec in enumerate(records):
            if rec["mnemonic"] not in _CALL_MNEMS:
                continue
            callee_display, callee_sym, is_indirect = _resolve_callee_info(program, api, rec)
            if callee_filter is not None and str(callee_filter).strip():
                if not _callee_matches_filter(
                    str(callee_filter), callee_display, callee_sym, str(rec["operands"])
                ):
                    continue
            total_matched += 1
            if len(call_sites) < max_sites:
                arg_setup = _extract_call_arg_setup(records, idx, context_insns, arch)
                post_use = _extract_post_use(records, idx, arch)
                site_entry: dict[str, Any] = {
                    "address": rec["address"],
                    "insn": rec["text"],
                    "callee": callee_sym or callee_display,
                    "callee_address": None if is_indirect else callee_display,
                    "indirect": is_indirect,
                    "arg_setup": arg_setup,
                    "post_use": post_use,
                }
                if callee_sym:
                    site_entry["callee_symbol"] = callee_sym
                call_sites.append(site_entry)

                if explicit_slots is None:
                    for expr in arg_setup.values():
                        for m_slot in _STACK_SLOT_EXPR_RE.finditer(expr):
                            slot_off = int(m_slot.group(1), 16)
                            if (
                                slot_off not in auto_slots
                                and len(auto_slots) < _CALL_SITE_MAX_TIMELINE_SLOTS
                            ):
                                auto_slots.append(slot_off)

        tracked_slots = explicit_slots if explicit_slots is not None else auto_slots
        stack_slot_timeline = _build_stack_slot_timeline(records, tracked_slots, arch)

        return {
            "target": str(scan_start_addr),
            "end_address": f"0x{actual_end_int:x}",
            "arch": arch,
            "call_sites": call_sites,
            "call_sites_total": total_matched,
            "truncated": total_matched > max_sites,
            "stack_slot_timeline": stack_slot_timeline,
            "insns_scanned": len(records),
            "pseudo_disassembled_count": pseudo_count,
        }

    definitions = (
        ToolDefinition(
            "data_list",
            """分页列出已定义数据并可按类型过滤。\n\n输入输出与副作用：输入程序会话、可选类型片段和分页参数；返回地址、长度、类型和值；只读。\n\n何时使用：浏览结构化数据定义时调用；只看字符串用 strings_list，读取原始字节用 memory_read。\n""",
            data_list,
        ),
        ToolDefinition(
            "data_get",
            """读取包含指定地址的已定义数据。\n\n输入输出与副作用：输入程序会话和地址；返回数据起点、长度、类型和值；只读。\n\n何时使用：已知数据内地址并需完整定义时调用；批量浏览时改用 data_list。\n""",
            data_get,
        ),
        ToolDefinition(
            "comments_list",
            """分页列出程序中的全部标准注释。\n\n输入输出与副作用：输入程序会话和分页参数；返回地址、注释类型与文本；只读。\n\n何时使用：恢复既有分析笔记时调用；新增或删除注释用 comment_set。\n""",
            comments_list,
        ),
        ToolDefinition(
            "variables_list",
            """列出函数参数与局部变量。\n\n输入输出与副作用：输入程序会话和函数内地址；返回名称、类型、存储、角色与注释；只读。\n\n何时使用：检查函数原型和局部状态时调用；函数级身份信息用 function_get。\n""",
            variables_list,
        ),
        ToolDefinition(
            "pcode_list",
            """读取函数指令对应的 Ghidra P-code。\n\n输入输出与副作用：输入程序会话、函数内地址和指令上限；返回每条指令地址及 P-code 操作；只读。\n\n何时使用：做架构无关语义分析时调用；高层 C 文本用 decompile_function，机器指令用 instructions_list。\n""",
            pcode_list,
        ),
        ToolDefinition(
            "data_types_list",
            """分页列出程序数据类型并可按路径过滤。\n\n输入输出与副作用：输入程序会话、可选路径片段和分页参数；返回名称、路径、长度与说明；只读。\n\n何时使用：查找可应用的现有类型时调用；查看某地址当前数据定义用 data_get。\n""",
            data_types_list,
        ),
        ToolDefinition(
            "function_tags",
            """列出指定函数已分配的标签。\n\n输入输出与副作用：输入程序会话和函数内地址；返回标签名称与说明；只读。\n\n何时使用：读取函数分类状态时调用；名称语义本身用 function_get。\n""",
            function_tags,
        ),
        ToolDefinition(
            "bookmarks_list",
            """分页列出程序书签。\n\n输入输出与副作用：输入程序会话和分页参数；返回地址、类型、分类与说明；只读。\n\n何时使用：浏览人工标记的待办和关注点时调用；程序注释应使用 comments_list。\n""",
            bookmarks_list,
        ),
        ToolDefinition(
            "ollvm_scan",
            """零反编译扫描程序中的 OLLVM 混淆函数（CFF/BCF/MBA）与零写 BSS 守卫。\n\n输入输出与副作用：输入程序会话、最低分阈值、可选混淆类型（cff/bcf/mba/overall/size）与分页参数；返回按混淆度排序的函数列表与反编译护盾建议；只读。\n\n何时使用：快速定位高混淆函数并避开超大 CFF 函数反编译卡死时调用。\n""",
            ollvm_scan,
            group="internal",
        ),
        ToolDefinition(
            "magic_tables_scan",
            """扫描程序常量数据段中的魔数偏移函数指针表（Magic Offset Tables）。\n\n输入输出与副作用：输入程序会话、最小簇大小与最小锚点命中率；返回恢复出的魔数、指针表区间与目标函数条目；只读。\n\n何时使用：排查混淆分发器或跳转表把函数地址编码为 base+magic 偏移时调用。\n""",
            magic_tables_scan,
            group="internal",
        ),
        ToolDefinition(
            "const_prop_search",
            """扫描 ARM64 寄存器级计算常量（MOVZ/MOVK/ADD/SUB/ORR/EOR）并支持哈希名反查。\n\n输入输出与副作用：输入程序会话、可选常量值或候选名称列表与分页参数；返回命中的计算指令链与哈希匹配结果；只读。\n\n何时使用：查找被拆解或经算术/位运算拼接的魔数、状态常量或 API 哈希值时调用。\n""",
            const_prop_search,
            group="internal",
        ),
        ToolDefinition(
            "artifact_falsify",
            """对数据块、常量或 GF(256) 线性系统执行可证伪判定与止损分析。\n\n输入输出与副作用：输入程序会话、判定类型（blob/constant/gf256）及对应目标地址、常量值或矩阵参数；返回确定性证据与止损结论；只读。\n\n何时使用：判断高熵数据是否被引用、常量是否纯运行期合成或求解 GF(256) 线性方程时调用。\n""",
            artifact_falsify,
            group="internal",
        ),
        ToolDefinition(
            "ollvm_deobfuscate",
            """对 OLLVM 扁平化函数做 CFG 还原或对线性 MBA 表达式做代数化简。\n\n输入输出与副作用：输入程序会话、模式（cfg 或 mba）以及函数地址或表达式文本；返回去平坦化后的真实基本块/恢复边/Mermaid 图或化简表达式；只读。\n\n何时使用：反编译被 OLLVM 扁平化或线性 MBA 干扰、需要直接恢复真实控制流或等价算式时调用。\n""",
            ollvm_deobfuscate,
            group="internal",
        ),
        ToolDefinition(
            "inspect_call_sites",
            """扫描函数或地址区间内的全部调用点，提取 ABI 参数装配、返回值后继使用与栈槽读写时间线。\n\n输入输出与副作用：输入程序会话、目标函数或起始地址、可选结束地址/被调过滤/关注栈槽列表及上下文窗口；在未定义字节上以只读 PseudoDisassembler 补全反汇编，返回 call_sites（含 arg_setup 与 post_use）及 stack_slot_timeline；只读。\n\n何时使用：函数过大或被混淆导致反编译受阻，需要快速定位调用点参数来源与关键栈缓冲区生命周期时调用。\n""",
            inspect_call_sites,
            group="internal",
        ),
    )
    for definition in definitions:
        registry.register(definition)
