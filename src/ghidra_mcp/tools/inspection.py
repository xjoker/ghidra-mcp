"""数据、注释、变量、中间表示与标记的只读检查工具。"""

from itertools import islice
from pathlib import Path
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
                insn_addr = int(insn.getAddress().getOffset())
                mnemonic = str(insn.getMnemonicString())
                full_text = str(insn)
                struct_ops, op_meta = _extract_ghidra_operand_meta(insn)
                operands: str | tuple[str, ...] = (
                    struct_ops
                    if struct_ops is not None
                    else (full_text[len(mnemonic) :].strip() if full_text.startswith(mnemonic) else "")
                )
                insns.append(
                    ollvm_strip.InstructionNode(
                        address=insn_addr,
                        mnemonic=mnemonic,
                        operands=operands,
                        text=full_text,
                        operand_meta=op_meta,
                    )
                )
            nodes.append(
                ollvm_strip.BasicBlockNode(
                    address=start_int,
                    end_address=end_int,
                    successors=tuple(succs),
                    instructions=tuple(insns),
                )
            )
        return nodes
    except ImportError:
        pass

    # 2. Fallback path for test doubles or lightweight Python wrappers
    get_blocks = getattr(function, "getBasicBlocks", None)
    if callable(get_blocks):
        raw_blocks = list(get_blocks())
        if raw_blocks and isinstance(raw_blocks[0], ollvm_strip.BasicBlockNode):
            return raw_blocks

    insns_list: list[ollvm_strip.InstructionNode] = []
    if listing is not None and callable(getattr(listing, "getInstructions", None)):
        for insn in listing.getInstructions(body, True):
            addr_val = _parse_int_address(insn.getAddress()) or 0
            mnemonic_fn = getattr(insn, "getMnemonicString", None)
            full_text = str(insn)
            struct_ops, op_meta = _extract_ghidra_operand_meta(insn)
            if callable(mnemonic_fn):
                mnemonic = str(mnemonic_fn())
                operands = (
                    struct_ops
                    if struct_ops is not None
                    else (full_text[len(mnemonic) :].strip() if full_text.startswith(mnemonic) else "")
                )
            else:
                parts = full_text.split(None, 1)
                mnemonic = parts[0] if parts else ""
                operands = struct_ops if struct_ops is not None else (parts[1] if len(parts) > 1 else "")
            insns_list.append(
                ollvm_strip.InstructionNode(
                    address=addr_val,
                    mnemonic=mnemonic,
                    operands=operands,
                    text=full_text,
                    operand_meta=op_meta,
                )
            )
    if not insns_list:
        return []
    start_addr = insns_list[0].address
    end_addr = insns_list[-1].address + 4
    return [
        ollvm_strip.BasicBlockNode(
            address=start_addr,
            end_address=end_addr,
            successors=(),
            instructions=tuple(insns_list),
        )
    ]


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
    )
    for definition in definitions:
        registry.register(definition)
