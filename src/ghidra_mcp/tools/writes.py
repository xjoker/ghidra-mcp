"""函数、符号和注释的事务写工具。"""

import base64
from contextlib import contextmanager
import re
from typing import Any

from .. import search_index
from ..patch_journal import PatchJournal, get_patch_journal
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from ..transaction import program_transaction
from .navigation import ToolInputError


def _user_defined_source() -> Any:
    try:
        from ghidra.program.model.symbol import SourceType

        return SourceType.USER_DEFINED
    except ImportError:
        return "USER_DEFINED"


def _computed_jump_ref_type() -> Any:
    try:
        from ghidra.program.model.symbol import RefType

        return RefType.COMPUTED_JUMP
    except ImportError:
        return "COMPUTED_JUMP"


def _comment_type(value: str) -> Any:
    try:
        from ghidra.program.model.listing import CommentType
    except ImportError:
        upper = value.upper()
        if upper not in {"EOL", "PRE", "POST", "PLATE", "REPEATABLE"}:
            raise ToolInputError("kind 必须是 eol、pre、post、plate 或 repeatable")
        return upper

    try:
        return getattr(CommentType, value.upper())
    except AttributeError as error:
        raise ToolInputError("kind 必须是 eol、pre、post、plate 或 repeatable") from error


def _address_set(start: Any, end: Any) -> Any:
    from ghidra.program.model.address import AddressSet

    return AddressSet(start, end)


def _body_ranges(body: Any) -> list[dict[str, str]]:
    return [
        {"start": str(address_range.getMinAddress()), "end": str(address_range.getMaxAddress())}
        for address_range in body.getAddressRanges()
    ]


def _address(api: Any, value: str) -> Any:
    address = api.toAddr(value)
    if address is None:
        raise ToolInputError(f"无法解析地址：{value}")
    return address


def _name(value: str) -> str:
    name = value.strip()
    if not name:
        raise ToolInputError("name 不得为空")
    return name


def _get_program_generation(program_id: str) -> int:
    fn = getattr(search_index, "get_program_generation", None)
    if callable(fn):
        return int(fn(program_id))
    return 0


def _bump_program_generation(program_id: str) -> int:
    fn = getattr(search_index, "bump_program_generation", None)
    if callable(fn):
        res = fn(program_id)
        return int(res) if res is not None else _get_program_generation(program_id)
    return 0


@contextmanager
def _suppress_program_events(program: Any):
    set_events = getattr(program, "setEventsEnabled", None)
    if not callable(set_events):
        yield
        return
    set_events(False)
    try:
        yield
    finally:
        set_events(True)


def _parse_int_address(raw: Any) -> int | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw if raw >= 0 else None
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        if ":" in text:
            text = text.rsplit(":", 1)[-1].strip()
        try:
            val = int(text, 16) if text.lower().startswith("0x") else int(text, 16)
            return val if val >= 0 else None
        except ValueError:
            return None
    return None


def _offset_to_addr(api: Any, program: Any, offset: int) -> Any:
    addr = api.toAddr(f"0x{offset:x}")
    if addr is not None:
        return addr
    get_af = getattr(program, "getAddressFactory", None)
    if callable(get_af):
        space = get_af().getDefaultAddressSpace()
        return space.getAddress(offset)
    raise ToolInputError("无法解析目标地址")


def _image_base_offset(program: Any) -> int:
    get_base = getattr(program, "getImageBase", None)
    if callable(get_base):
        base = get_base()
        if base is not None:
            parsed = _address_offset(base)
            if parsed is not None:
                return parsed
    return 0


def _read_memory_bytes(api: Any, memory: Any, start_addr: Any, length: int) -> bytes:
    get_bytes_api = getattr(api, "getBytes", None)
    if callable(get_bytes_api):
        raw = get_bytes_api(start_addr, length)
        return bytes(int(b) & 0xFF for b in raw)
    get_bytes_mem = getattr(memory, "getBytes", None)
    if callable(get_bytes_mem):
        buf = bytearray(length)
        get_bytes_mem(start_addr, buf)
        return bytes(buf)
    return b"\x00" * length


def _decode_patch_bytes(region: dict[str, Any]) -> bytes:
    if region.get("data_b64") is not None:
        raw_b64 = region["data_b64"]
        if not isinstance(raw_b64, str) or not raw_b64.strip():
            raise ToolInputError("补丁区域 data_b64 必须是非空 Base64 字符串")
        try:
            data = base64.b64decode(raw_b64, validate=True)
        except Exception as error:
            raise ToolInputError("补丁区域 data_b64 解码失败") from error
    elif region.get("data_hex") is not None or region.get("bytes_hex") is not None:
        raw_hex = region.get("data_hex") if region.get("data_hex") is not None else region.get("bytes_hex")
        if not isinstance(raw_hex, str) or not raw_hex.strip():
            raise ToolInputError("补丁区域 data_hex 必须是非空十六进制字符串")
        try:
            data = bytes.fromhex(re.sub(r"\s+", "", raw_hex))
        except ValueError as error:
            raise ToolInputError("补丁区域 data_hex 必须是偶数位十六进制字节") from error
    else:
        raise ToolInputError("补丁区域格式无效，每个区域必须包含 data_b64 或 data_hex")
    if not data:
        raise ToolInputError("补丁区域字节长度必须大于 0")
    return data


def _extract_ghidra_blocks_meta(program: Any) -> list[dict[str, Any]]:
    get_memory = getattr(program, "getMemory", None)
    if not callable(get_memory):
        return []
    memory = get_memory()
    get_blocks = getattr(memory, "getBlocks", None)
    if not callable(get_blocks):
        return []
    metas: list[dict[str, Any]] = []
    for block in get_blocks():
        start_off = _address_offset(block.getStart())
        end_off = _address_offset(block.getEnd())
        if start_off is None or end_off is None:
            continue
        size = end_off - start_off + 1
        get_size = getattr(block, "getSize", None)
        if callable(get_size):
            try:
                size = int(get_size())
            except Exception:
                pass
        file_offset: int | None = None
        get_sources = getattr(block, "getSourceInfos", None)
        if callable(get_sources):
            try:
                sources = list(get_sources())
                if sources:
                    get_fo = getattr(sources[0], "getFileBytesOffset", None)
                    if callable(get_fo):
                        fo = int(get_fo())
                        if fo >= 0:
                            file_offset = fo
            except Exception:
                pass
        if file_offset is None:
            raw_fo = getattr(block, "file_offset", None)
            if isinstance(raw_fo, int) and raw_fo >= 0:
                file_offset = raw_fo
        get_name = getattr(block, "getName", None)
        metas.append(
            {
                "block": block,
                "name": str(get_name()) if callable(get_name) else "",
                "start": start_off,
                "end": end_off,
                "size": size,
                "file_offset": file_offset,
            }
        )
    return metas


def _va_in_blocks(va: int, blocks_meta: list[dict[str, Any]]) -> bool:
    return any(m["start"] <= va <= m["end"] for m in blocks_meta)


def _translate_va_to_ghidra(
    raw_va: int,
    *,
    is_relative_offset: bool,
    segments: list[dict[str, Any]] | None,
    module_base_int: int | None,
    ghidra_image_base: int,
    blocks_meta: list[dict[str, Any]],
) -> int:
    """Translate dynamic VA or relative offset to Ghidra VA using segment-wise mapping."""

    if is_relative_offset:
        # Check if any segment matches by file_offset first.
        if segments:
            for seg in segments:
                if not isinstance(seg, dict):
                    continue
                seg_fo = _parse_int_address(seg.get("file_offset"))
                seg_sz = _parse_int_address(seg.get("size") if seg.get("size") is not None else seg.get("memsz"))
                if seg_fo is not None and seg_sz is not None and seg_fo <= raw_va < seg_fo + seg_sz:
                    delta = raw_va - seg_fo
                    if seg.get("ghidra_vaddr") is not None:
                        gv = _parse_int_address(seg["ghidra_vaddr"])
                        if gv is not None:
                            return gv + delta
                    for bm in blocks_meta:
                        if bm["file_offset"] is not None and bm["file_offset"] <= seg_fo < bm["file_offset"] + bm["size"]:
                            return bm["start"] + (seg_fo - bm["file_offset"]) + delta
        candidate = ghidra_image_base + raw_va
        if _va_in_blocks(candidate, blocks_meta) or not _va_in_blocks(raw_va, blocks_meta):
            return candidate
        return raw_va

    # Strategy 1: Segment-wise mapping (seg.ghidra_vaddr + (emu_vaddr - seg.emu_vaddr))
    if segments:
        for seg in segments:
            if not isinstance(seg, dict):
                continue
            seg_emu_va = _parse_int_address(
                seg.get("emu_vaddr") if seg.get("emu_vaddr") is not None else seg.get("vaddr")
            )
            seg_size = _parse_int_address(
                seg.get("size") if seg.get("size") is not None else seg.get("memsz")
            )
            if seg_emu_va is None or seg_size is None or seg_size <= 0:
                continue
            if not (seg_emu_va <= raw_va < seg_emu_va + seg_size):
                continue
            delta = raw_va - seg_emu_va
            # 1a. Explicit ghidra_vaddr on segment
            if seg.get("ghidra_vaddr") is not None:
                gv = _parse_int_address(seg["ghidra_vaddr"])
                if gv is not None:
                    return gv + delta
            # 1b. Match Ghidra block by file_offset
            seg_fo = _parse_int_address(seg.get("file_offset"))
            if seg_fo is not None:
                for bm in blocks_meta:
                    bfo = bm["file_offset"]
                    if bfo is not None and bfo == seg_fo:
                        return bm["start"] + delta
                for bm in blocks_meta:
                    bfo = bm["file_offset"]
                    if bfo is not None and bfo <= seg_fo < bfo + bm["size"]:
                        return bm["start"] + (seg_fo - bfo) + delta
            # 1c. Match Ghidra block by segment name
            seg_name = str(seg.get("name") or "").strip().lower()
            if seg_name:
                for bm in blocks_meta:
                    if bm["name"].strip().lower() == seg_name:
                        return bm["start"] + delta
            # 1d. Fallback via module_base delta
            if module_base_int is not None and seg_emu_va >= module_base_int:
                return ghidra_image_base + (seg_emu_va - module_base_int) + delta
            # 1e. Fallback via ghidra_image_base + file_offset
            if seg_fo is not None:
                candidate = ghidra_image_base + seg_fo + delta
                if _va_in_blocks(candidate, blocks_meta):
                    return candidate

    # Strategy 2: module_base delta
    if module_base_int is not None and raw_va >= module_base_int:
        candidate = ghidra_image_base + (raw_va - module_base_int)
        if _va_in_blocks(candidate, blocks_meta):
            return candidate

    # Strategy 3: direct Ghidra VA
    if _va_in_blocks(raw_va, blocks_meta):
        return raw_va

    # Strategy 4: relative offset fallback if ghidra_image_base > 0
    if ghidra_image_base > 0:
        candidate = ghidra_image_base + raw_va
        if _va_in_blocks(candidate, blocks_meta):
            return candidate

    return raw_va


def _clean_jni_symbol_name(cls_name: str, method_name: str) -> str:
    cls = cls_name.strip()
    if cls.startswith("L") and cls.endswith(";"):
        cls = cls[1:-1]
    cls = re.sub(r"[/$.]+", "_", cls).strip("_")
    method = method_name.strip()
    combined = f"{cls}_{method}" if cls else method
    sanitized = re.sub(r"[^A-Za-z0-9_]", "_", combined)
    sanitized = re.sub(r"_+", "_", sanitized).strip("_")
    if not sanitized:
        return "jni_native"
    if sanitized[0].isdigit():
        sanitized = f"jni_{sanitized}"
    return sanitized


def _invalidate_caches_after_write(workspace: Any, program_id: str, *, invalidate_mirror: bool) -> None:
    if invalidate_mirror:
        inv_mirror = getattr(workspace, "invalidate_memory_mirror", None)
        if callable(inv_mirror):
            try:
                inv_mirror(program_id)
            except Exception:
                pass
    inv_xref = getattr(workspace, "invalidate_xref_cache", None)
    if callable(inv_xref):
        try:
            inv_xref(program_id)
        except Exception:
            pass


def _address_offset(resolved: Any) -> int | None:
    get_offset = getattr(resolved, "getOffset", None)
    if callable(get_offset):
        return int(get_offset())
    text = str(resolved).strip()
    if ":" in text:
        text = text.rsplit(":", 1)[-1]
    try:
        return int(text, 16)
    except ValueError:
        return None


def _is_arm32_thumb_target(program: Any) -> bool:
    """判断目标程序是否为 32 位 ARM（支持 Thumb interworking 奇地址）。"""

    get_ptr_size = getattr(program, "getDefaultPointerSize", None)
    ptr_size = int(get_ptr_size()) if callable(get_ptr_size) else None
    if ptr_size is not None and ptr_size != 4:
        return False

    get_language = getattr(program, "getLanguage", None)
    language = get_language() if callable(get_language) else None
    get_proc = getattr(language, "getProcessor", None) if language is not None else None
    if callable(get_proc):
        proc = str(get_proc()).strip().upper()
        if proc == "ARM":
            return True if ptr_size is None else ptr_size == 4
        return False

    lang_id = None
    for candidate in (program, language):
        if candidate is None:
            continue
        get_lid = getattr(candidate, "getLanguageID", None)
        if callable(get_lid):
            lang_id = get_lid()
            if lang_id is not None:
                break
    if lang_id is not None:
        lid = str(lang_id).strip().upper()
        if lid.startswith(("AARCH64", "ARM64")):
            return False
        if lid == "ARM" or lid.startswith("ARM:") or "THUMB" in lid:
            return True if ptr_size is None else ptr_size == 4
    return False


def _align_thumb_address(api: Any, program: Any, resolved: Any, aligned_offset: int) -> Any:
    """将 ARM32 Thumb 奇地址对齐到偶数入口地址（offset & ~1）。"""

    get_new = getattr(resolved, "getNewAddress", None)
    if callable(get_new):
        return get_new(aligned_offset)
    subtract = getattr(resolved, "subtract", None)
    if callable(subtract):
        return subtract(1)
    to_addr = getattr(api, "toAddr", None)
    if callable(to_addr):
        addr = to_addr(f"0x{aligned_offset:x}")
        if addr is not None:
            return addr
    get_af = getattr(program, "getAddressFactory", None)
    if callable(get_af):
        space = get_af().getDefaultAddressSpace()
        return space.getAddress(aligned_offset)
    return resolved


def _set_thumb_tmode(program: Any, address: Any) -> bool:
    """在 ARM32 Thumb 入口地址设置 ProgramContext 的 TMode=1；mock 缺少接口时静默跳过。"""

    get_ctx = getattr(program, "getProgramContext", None)
    if not callable(get_ctx):
        return False
    ctx = get_ctx()
    if ctx is None:
        return False
    get_reg = getattr(ctx, "getRegister", None)
    set_val = getattr(ctx, "setValue", None)
    if not callable(get_reg) or not callable(set_val):
        return False
    tmode = get_reg("TMode")
    if tmode is None:
        return False
    value: Any = 1
    try:
        from java.math import BigInteger

        value = BigInteger.ONE
    except Exception:
        value = 1
    try:
        set_val(tmode, address, address, value)
        return True
    except TypeError:
        if value != 1:
            set_val(tmode, address, address, 1)
            return True
        return False
    except Exception:
        return False


def _validate_function_create_target(
    program: Any, resolved: Any, address: str, *, thumb_mode: bool = False
) -> None:
    """校验 function_create 目标地址位于已初始化可执行段且满足架构指令对齐。"""

    get_memory = getattr(program, "getMemory", None)
    if callable(get_memory):
        memory = get_memory()
        get_block = getattr(memory, "getBlock", None)
        if callable(get_block):
            block = get_block(resolved)
            if block is None:
                raise ToolInputError(f"地址不在任何已映射内存段中，不能创建函数：{address}")
            is_init_fn = getattr(block, "isInitialized", None)
            is_exec_fn = getattr(block, "isExecute", None)
            is_init = bool(is_init_fn()) if callable(is_init_fn) else True
            is_exec = bool(is_exec_fn()) if callable(is_exec_fn) else True
            if not is_init or not is_exec:
                get_name = getattr(block, "getName", None)
                name = str(get_name()) if callable(get_name) else "<unknown>"
                is_read_fn = getattr(block, "isRead", None)
                is_write_fn = getattr(block, "isWrite", None)
                r = "r" if (callable(is_read_fn) and is_read_fn()) else "-"
                w = "w" if (callable(is_write_fn) and is_write_fn()) else "-"
                x = "x" if is_exec else "-"
                init_label = "已初始化" if is_init else "未初始化"
                reason = f"rwx={r}{w}{x}，{init_label}"
                raise ToolInputError(
                    f"地址位于非可执行/未初始化段 {name}（{reason}），"
                    f"不能创建函数：{address}"
                )

    get_language = getattr(program, "getLanguage", None)
    if callable(get_language):
        language = get_language()
        get_align = getattr(language, "getInstructionAlignment", None)
        if callable(get_align):
            alignment = int(get_align())
            effective_alignment = min(alignment, 2) if thumb_mode else alignment
            if effective_alignment > 1:
                offset = _address_offset(resolved)
                if offset is not None and offset % effective_alignment != 0:
                    reason = f"需要 {effective_alignment} 字节对齐，当前偏移 0x{offset:x}"
                    raise ToolInputError(
                        f"地址未按指令对齐（{reason}），"
                        f"不能创建函数：{address}"
                    )


def register_write_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def function_rename(program_id: str, address: str, name: str) -> dict[str, str]:
        api = workspace.get(program_id)
        resolved = _address(api, address)
        function = api.getFunctionContaining(resolved)
        if function is None:
            raise ToolInputError(f"地址未包含在函数中：{address}")
        program = api.getCurrentProgram()
        old_name = str(function.getName())
        new_name = _name(name)
        entry_point = str(function.getEntryPoint())
        save_rename = getattr(workspace, "save_after_rename", None)

        def _persist_fn_rename() -> None:
            if callable(save_rename):
                save_rename(
                    program_id,
                    address=entry_point,
                    old_name=old_name,
                    new_name=new_name,
                    is_function=True,
                )
            else:
                workspace.save(program_id)

        with program_transaction(program, "Rename function", persist=_persist_fn_rename):
            function.setName(new_name, _user_defined_source())
        _bump_program_generation(program_id)
        return {
            "entry_point": entry_point,
            "old_name": old_name,
            "name": new_name,
        }

    def symbol_rename(program_id: str, address: str, name: str) -> dict[str, str]:
        api = workspace.get(program_id)
        resolved = _address(api, address)
        program = api.getCurrentProgram()
        symbol = program.getSymbolTable().getPrimarySymbol(resolved)
        if symbol is None:
            raise ToolInputError(f"地址没有主符号：{address}")
        old_name = str(symbol.getName())
        new_name = _name(name)
        sym_addr = str(symbol.getAddress())
        save_rename = getattr(workspace, "save_after_rename", None)

        def _persist_sym_rename() -> None:
            if callable(save_rename):
                save_rename(
                    program_id,
                    address=sym_addr,
                    old_name=old_name,
                    new_name=new_name,
                    is_function=False,
                )
            else:
                workspace.save(program_id)

        with program_transaction(program, "Rename symbol", persist=_persist_sym_rename):
            symbol.setName(new_name, _user_defined_source())
        _bump_program_generation(program_id)
        return {
            "address": sym_addr,
            "old_name": old_name,
            "name": new_name,
        }

    def comment_set(
        program_id: str, address: str, kind: str, text: str | None
    ) -> dict[str, str | None]:
        api = workspace.get(program_id)
        resolved = _address(api, address)
        program = api.getCurrentProgram()
        normalized_kind = kind.lower()
        comment_type = _comment_type(normalized_kind)
        def _persist_comment() -> None:
            try:
                workspace.save(
                    program_id,
                    preserve_search_index=True,
                    preserve_memory_mirror=True,
                    preserve_decompilers=True,
                )
            except TypeError:
                workspace.save(program_id)

        with program_transaction(program, "Set comment", persist=_persist_comment):
            program.getListing().setComment(resolved, comment_type, text)
        _bump_program_generation(program_id)
        return {"address": str(resolved), "kind": normalized_kind, "text": text}

    def function_create(
        program_id: str, address: str, name: str | None = None
    ) -> dict[str, str]:
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        resolved = _address(api, address)
        raw_offset = _address_offset(resolved)
        is_thumb_interworking = (
            _is_arm32_thumb_target(program)
            and raw_offset is not None
            and (raw_offset & 1) == 1
        )
        aligned_offset = (raw_offset & ~1) if (is_thumb_interworking and raw_offset is not None) else raw_offset
        if is_thumb_interworking and aligned_offset is not None:
            resolved = _align_thumb_address(api, program, resolved, aligned_offset)
        if api.getFunctionAt(resolved) is not None:
            raise ToolInputError(f"地址已有函数：{address}")
        get_containing = getattr(api, "getFunctionContaining", None)
        if callable(get_containing) and get_containing(resolved) is not None:
            raise ToolInputError(f"地址位于已有函数内部，不能创建重叠函数：{address}")
        _validate_function_create_target(
            program, resolved, address, thumb_mode=is_thumb_interworking
        )
        if name is None or not str(name).strip():
            resolved_offset = _address_offset(resolved)
            if resolved_offset is not None:
                new_name = f"FUN_{resolved_offset:08x}"
            else:
                raw_addr = str(resolved).strip()
                if ":" in raw_addr:
                    raw_addr = raw_addr.rsplit(":", 1)[-1].strip()
                if raw_addr.lower().startswith("0x"):
                    raw_addr = raw_addr[2:]
                new_name = f"FUN_{raw_addr}"
        else:
            new_name = _name(name)
        created_meta: dict[str, Any] = {}

        def _persist_fn_create() -> None:
            index_synced = True
            path_fn = getattr(workspace, "search_index_path", None)
            lock_fn = getattr(workspace, "search_index_lock", None)
            db_path = path_fn(program_id) if callable(path_fn) else None
            if db_path is not None and db_path.is_file() and created_meta:
                if callable(lock_fn):
                    with lock_fn(program_id):
                        index_synced = search_index.insert_function(
                            db_path,
                            created_meta["entry_point"],
                            created_meta["name"],
                            signature=created_meta["signature"],
                            external=created_meta["external"],
                            thunk=created_meta["thunk"],
                        )
                else:
                    index_synced = search_index.insert_function(
                        db_path,
                        created_meta["entry_point"],
                        created_meta["name"],
                        signature=created_meta["signature"],
                        external=created_meta["external"],
                        thunk=created_meta["thunk"],
                    )
            try:
                workspace.save(
                    program_id,
                    preserve_search_index=index_synced,
                    preserve_memory_mirror=True,
                )
            except TypeError:
                workspace.save(program_id)

        with program_transaction(program, "Create function", persist=_persist_fn_create):
            if is_thumb_interworking:
                _set_thumb_tmode(program, resolved)
            function = api.createFunction(resolved, new_name)
            if function is None:
                get_insn = getattr(api, "getInstructionAt", None)
                disassemble = getattr(api, "disassemble", None)
                if callable(disassemble) and (
                    not callable(get_insn) or get_insn(resolved) is None
                ):
                    disassemble(resolved)
                    function = api.createFunction(resolved, new_name)
            if function is None:
                raise RuntimeError(f"Ghidra 未能在 {address} 创建函数")
            proto_fn = getattr(function, "getPrototypeString", None)
            if callable(proto_fn):
                try:
                    sig = str(proto_fn(False, False) or "")
                except Exception:
                    sig = ""
            else:
                get_sig = getattr(function, "getSignature", None)
                sig = str(get_sig()) if callable(get_sig) else ""
            is_ext = getattr(function, "isExternal", None)
            is_thunk = getattr(function, "isThunk", None)
            created_meta.update(
                {
                    "entry_point": str(function.getEntryPoint()),
                    "name": str(function.getName()),
                    "signature": sig,
                    "external": bool(is_ext()) if callable(is_ext) else False,
                    "thunk": bool(is_thunk()) if callable(is_thunk) else False,
                }
            )
        _bump_program_generation(program_id)
        result: dict[str, str] = {
            "name": str(function.getName()),
            "entry_point": str(function.getEntryPoint()),
        }
        if is_thumb_interworking and aligned_offset is not None:
            result["isa_mode"] = "thumb"
            result["interworking_address"] = hex(aligned_offset | 1)
        return result

    def function_delete(program_id: str, address: str) -> dict[str, str]:
        api = workspace.get(program_id)
        resolved = _address(api, address)
        function = api.getFunctionAt(resolved)
        if function is None:
            raise ToolInputError(f"地址不是函数入口：{address}")
        entry_point = str(function.getEntryPoint())
        program = api.getCurrentProgram()

        def _persist_fn_delete() -> None:
            index_synced = True
            path_fn = getattr(workspace, "search_index_path", None)
            lock_fn = getattr(workspace, "search_index_lock", None)
            db_path = path_fn(program_id) if callable(path_fn) else None
            if db_path is not None and db_path.is_file():
                if callable(lock_fn):
                    with lock_fn(program_id):
                        index_synced = search_index.delete_function(db_path, entry_point)
                else:
                    index_synced = search_index.delete_function(db_path, entry_point)
            try:
                workspace.save(
                    program_id,
                    preserve_search_index=index_synced,
                    preserve_memory_mirror=True,
                )
            except TypeError:
                workspace.save(program_id)

        with program_transaction(program, "Delete function", persist=_persist_fn_delete):
            api.removeFunction(function)
        _bump_program_generation(program_id)
        return {"deleted": entry_point}

    def function_body_add(
        program_id: str,
        entry_point: str | None = None,
        start: str | None = None,
        end: str | None = None,
        ranges: list[dict[str, Any]] | None = None,
        skip_overlapping: bool = True,
        function_address: str | None = None,
        address: str | None = None,
        size: int | None = None,
        length: int | None = None,
    ) -> dict[str, object]:
        eff_entry = entry_point if entry_point is not None else function_address
        if eff_entry is None or not str(eff_entry).strip():
            raise ToolInputError("必须提供 entry_point 或 function_address")

        api = workspace.get(program_id)
        resolved_entry = _address(api, str(eff_entry))

        def _resolve_range_pair(
            s_raw: Any,
            e_raw: Any,
            addr_raw: Any,
            size_raw: Any,
            len_raw: Any,
        ) -> tuple[Any, Any]:
            eff_s = s_raw if s_raw is not None else addr_raw
            if eff_s is None or not str(eff_s).strip():
                raise ToolInputError("每个范围必须提供 start 或 address")
            res_s = _address(api, str(eff_s))
            if e_raw is not None:
                res_e = _address(api, str(e_raw))
            else:
                eff_span = size_raw if size_raw is not None else len_raw
                if eff_span is None:
                    raise ToolInputError("每个范围必须提供 end 或 size/length")
                if isinstance(eff_span, bool) or not isinstance(eff_span, int) or eff_span < 1:
                    raise ToolInputError("size/length 必须是正整数")
                add_fn = getattr(res_s, "add", None)
                if callable(add_fn):
                    res_e = add_fn(eff_span - 1)
                else:
                    s_off = _parse_int_address(res_s)
                    if s_off is None:
                        raise ToolInputError("无法根据 size/length 计算结束地址")
                    res_e = _address(api, f"0x{s_off + eff_span - 1:x}")
            if res_s.compareTo(res_e) > 0:
                raise ToolInputError("start 不得大于 end")
            return res_s, res_e

        requested_pairs: list[tuple[Any, Any]] = []
        if any(v is not None for v in (start, end, address, size, length)):
            requested_pairs.append(_resolve_range_pair(start, end, address, size, length))
        if ranges is not None:
            if not isinstance(ranges, list):
                raise ToolInputError("ranges 必须是列表")
            for item in ranges:
                if not isinstance(item, dict):
                    raise ToolInputError("ranges 元素必须是字典")
                requested_pairs.append(
                    _resolve_range_pair(
                        item.get("start"),
                        item.get("end"),
                        item.get("address"),
                        item.get("size"),
                        item.get("length"),
                    )
                )
        if not requested_pairs:
            raise ToolInputError("必须提供 start/end、address+size 或 ranges")

        function = api.getFunctionAt(resolved_entry)
        if function is None:
            entry_point = str(eff_entry)
            raise ToolInputError(f"地址不是函数入口：{entry_point}")

        previous_body = function.getBody()
        previous_ranges = _body_ranges(previous_body)

        requested_set = _address_set(requested_pairs[0][0], requested_pairs[0][1])
        for req_start, req_end in requested_pairs[1:]:
            requested_set = requested_set.union(_address_set(req_start, req_end))

        program = api.getCurrentProgram()
        get_fm = getattr(program, "getFunctionManager", None)
        fm = get_fm() if callable(get_fm) else None
        get_overlapping = getattr(fm, "getFunctionsOverlapping", None) if fm is not None else None

        target_ep_str = str(function.getEntryPoint())
        skipped_overlaps: list[dict[str, object]] = []
        effective_add_set = requested_set

        if callable(get_overlapping):
            for other in get_overlapping(requested_set):
                other_ep = str(other.getEntryPoint())
                if other_ep == target_ep_str:
                    continue
                other_body = other.getBody()
                intersect_fn = getattr(requested_set, "intersect", None)
                if callable(intersect_fn):
                    overlap_set = intersect_fn(other_body)
                    overlap_ranges = _body_ranges(overlap_set)
                else:
                    overlap_ranges = _body_ranges(other_body)
                if overlap_ranges:
                    skipped_overlaps.append(
                        {
                            "owner_function": str(other.getName()),
                            "owner_entry_point": other_ep,
                            "ranges": overlap_ranges,
                        }
                    )
                    if skip_overlapping:
                        subtract_fn = getattr(effective_add_set, "subtract", None)
                        if callable(subtract_fn):
                            effective_add_set = subtract_fn(other_body)

        if not skip_overlapping and skipped_overlaps:
            return {
                "entry_point": target_ep_str,
                "applied": False,
                "conflict": True,
                "conflicts": skipped_overlaps,
                "added_range": None,
                "added_ranges": [],
                "skipped_overlaps": skipped_overlaps,
                "previous_body_ranges": previous_ranges,
                "body_ranges": previous_ranges,
            }

        added_ranges = _body_ranges(effective_add_set)
        if added_ranges:
            new_body = previous_body.union(effective_add_set)

            def _persist_fn_body_add() -> None:
                try:
                    workspace.save(
                        program_id, preserve_search_index=True, preserve_memory_mirror=True
                    )
                except TypeError:
                    workspace.save(program_id)

            with program_transaction(
                program, "Add function body range", persist=_persist_fn_body_add
            ):
                function.setBody(new_body)
            _bump_program_generation(program_id)

        return {
            "entry_point": str(function.getEntryPoint()),
            "added_range": added_ranges[0] if len(added_ranges) == 1 else None,
            "added_ranges": added_ranges,
            "skipped_overlaps": skipped_overlaps,
            "previous_body_ranges": previous_ranges,
            "body_ranges": _body_ranges(function.getBody()),
        }

    def apply_deobfuscation(
        program_id: str,
        edges: list[dict[str, Any]] | None = None,
        indirect_branches: list[dict[str, Any]] | None = None,
        observed_edges: list[dict[str, Any]] | None = None,
        expected_generation: int | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        current_generation = _get_program_generation(program_id)
        if expected_generation is not None and current_generation != int(expected_generation):
            raise ToolInputError("程序代际已变更，请重新规划后再提交")

        ghidra_base = _image_base_offset(program)
        raw_pairs: list[tuple[Any, Any]] = []

        def _resolve_edge_addr(item: dict[str, Any], addr_keys: tuple[str, ...], offset_keys: tuple[str, ...]) -> Any | None:
            for key in addr_keys:
                val = item.get(key)
                if val is not None:
                    parsed = _parse_int_address(val)
                    if parsed is not None:
                        return _offset_to_addr(api, program, parsed)
                    if isinstance(val, str) and val.strip():
                        return _address(api, val.strip())
            for key in offset_keys:
                val = item.get(key)
                if val is not None:
                    parsed = _parse_int_address(val)
                    if parsed is not None:
                        return _offset_to_addr(api, program, ghidra_base + parsed)
            return None

        def _collect_items(items: list[dict[str, Any]] | None) -> None:
            if not items:
                return
            if not isinstance(items, list):
                raise ToolInputError("边定义格式无效，每条边必须包含源地址与目标地址")
            for item in items:
                if not isinstance(item, dict):
                    raise ToolInputError("边定义格式无效，每条边必须包含源地址与目标地址")
                src_addr = _resolve_edge_addr(
                    item,
                    ("br_addr", "src", "from_addr", "from", "source"),
                    ("br_offset", "src_offset"),
                )
                if src_addr is None:
                    raise ToolInputError("边定义格式无效，每条边必须包含源地址与目标地址")

                # Multi-target fields (e.g. indirect_branches.resolved_targets or observed_edges.targets)
                multi_targets = None
                multi_is_offset = False
                for mkey in ("resolved_targets", "targets", "destinations"):
                    if isinstance(item.get(mkey), list):
                        multi_targets = item[mkey]
                        break
                if multi_targets is None and isinstance(item.get("dst_offsets"), list):
                    multi_targets = item["dst_offsets"]
                    multi_is_offset = True

                if multi_targets is not None:
                    for tgt in multi_targets:
                        parsed_t = _parse_int_address(tgt)
                        if parsed_t is not None:
                            t_off = (ghidra_base + parsed_t) if multi_is_offset else parsed_t
                            raw_pairs.append((src_addr, _offset_to_addr(api, program, t_off)))
                        elif isinstance(tgt, str) and tgt.strip():
                            raw_pairs.append((src_addr, _address(api, tgt.strip())))
                    continue

                dst_addr = _resolve_edge_addr(
                    item,
                    ("target_addr", "dst", "dst_addr", "to_addr", "to", "target"),
                    ("dst_offset", "target_offset"),
                )
                if dst_addr is None:
                    raise ToolInputError("边定义格式无效，每条边必须包含源地址与目标地址")
                raw_pairs.append((src_addr, dst_addr))

        _collect_items(edges)
        _collect_items(indirect_branches)
        _collect_items(observed_edges)

        # Deduplicate deterministically by canonical string representation
        seen_keys: set[tuple[str, str]] = set()
        unique_pairs: list[tuple[Any, Any]] = []
        for src_addr, dst_addr in raw_pairs:
            key = (str(src_addr), str(dst_addr))
            if key not in seen_keys:
                seen_keys.add(key)
                unique_pairs.append((src_addr, dst_addr))

        if not unique_pairs:
            raise ToolInputError("至少需要提供一条有效的间接跳转边（edges / indirect_branches / observed_edges）")

        unique_pairs.sort(key=lambda pair: (str(pair[0]), str(pair[1])))
        planned_refs = [
            {
                "from_addr": str(src_addr),
                "to_addr": str(dst_addr),
                "ref_type": "COMPUTED_JUMP",
            }
            for src_addr, dst_addr in unique_pairs
        ]
        plan_hash = PatchJournal.compute_plan_hash("apply_deobfuscation", planned_refs)

        if dry_run:
            return {
                "dry_run": True,
                "planned_refs": planned_refs,
                "plan_hash": plan_hash,
                "current_generation": current_generation,
            }

        journal = get_patch_journal(workspace)
        existing_op = journal.find_applied_by_plan_hash(program_id, plan_hash)
        if existing_op is not None:
            return {
                "ok": True,
                "status": "noop_already_applied",
                "op_id": existing_op["op_id"],
                "plan_hash": plan_hash,
                "generation": current_generation,
            }

        computed_jump = _computed_jump_ref_type()
        user_source = _user_defined_source()
        added_refs: list[dict[str, Any]] = []
        skipped_refs = 0

        def _persist_deobf() -> None:
            try:
                workspace.save(
                    program_id,
                    preserve_search_index=True,
                    preserve_memory_mirror=True,
                )
            except TypeError:
                workspace.save(program_id)
            _invalidate_caches_after_write(workspace, program_id, invalidate_mirror=False)

        ref_mgr = program.getReferenceManager()
        get_refs_from = getattr(ref_mgr, "getReferencesFrom", None)

        with program_transaction(program, "Apply deobfuscation", persist=_persist_deobf):
            with _suppress_program_events(program):
                for src_addr, dst_addr in unique_pairs:
                    dst_str = str(dst_addr)
                    dst_off = _address_offset(dst_addr)
                    already_exists = False
                    if callable(get_refs_from):
                        for existing in get_refs_from(src_addr) or ():
                            get_to = getattr(existing, "getToAddress", None)
                            if not callable(get_to):
                                continue
                            ex_to = get_to()
                            same_dst = str(ex_to) == dst_str or (
                                dst_off is not None and _address_offset(ex_to) == dst_off
                            )
                            if not same_dst:
                                continue
                            get_rt = getattr(existing, "getReferenceType", None)
                            ex_rt = get_rt() if callable(get_rt) else None
                            if ex_rt == computed_jump or "COMPUTED_JUMP" in str(ex_rt or ""):
                                already_exists = True
                                break
                    if already_exists:
                        skipped_refs += 1
                        continue
                    ref_mgr.addMemoryReference(src_addr, dst_addr, computed_jump, user_source, -1)
                    added_refs.append(
                        {
                            "from_addr": str(src_addr),
                            "to_addr": str(dst_addr),
                            "ref_type": "COMPUTED_JUMP",
                        }
                    )

        generation_after = _bump_program_generation(program_id)
        op = journal.record_operation(
            program_id,
            action="apply_deobfuscation",
            plan_hash=plan_hash,
            generation_before=current_generation,
            generation_after=generation_after,
            added_refs=added_refs,
        )
        return {
            "ok": True,
            "op_id": op["op_id"],
            "applied_refs": len(added_refs),
            "skipped_refs": skipped_refs,
            "plan_hash": plan_hash,
            "generation": generation_after,
        }

    def apply_unpack(
        program_id: str,
        segments: list[dict[str, Any]] | None = None,
        dirty_regions: list[dict[str, Any]] | None = None,
        patches: list[dict[str, Any]] | None = None,
        registered_natives: list[dict[str, Any]] | None = None,
        module_base: str | int | None = None,
        expected_generation: int | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        current_generation = _get_program_generation(program_id)
        if expected_generation is not None and current_generation != int(expected_generation):
            raise ToolInputError("程序代际已变更，请重新规划后再提交")

        raw_regions: list[dict[str, Any]] = []
        for group in (dirty_regions, patches):
            if group:
                if not isinstance(group, list):
                    raise ToolInputError("补丁区域格式无效，每个区域必须包含目标地址与字节数据")
                raw_regions.extend(group)
        raw_natives = list(registered_natives or [])
        if not raw_regions and not raw_natives:
            raise ToolInputError("至少需要提供 dirty_regions、patches 或 registered_natives 中的一项")

        memory = program.getMemory()
        listing = program.getListing()
        blocks_meta = _extract_ghidra_blocks_meta(program)
        ghidra_base = _image_base_offset(program)
        module_base_int = _parse_int_address(module_base) if module_base is not None else None

        # Plan and validate all memory patches before touching ProgramDB
        resolved_patches: list[dict[str, Any]] = []
        for region in raw_regions:
            if not isinstance(region, dict):
                raise ToolInputError("补丁区域格式无效，每个区域必须包含目标地址与字节数据")
            is_rel = False
            raw_va: int | None = None
            if region.get("vaddr") is not None:
                raw_va = _parse_int_address(region["vaddr"])
            elif region.get("address") is not None:
                raw_va = _parse_int_address(region["address"])
            elif region.get("offset") is not None:
                raw_va = _parse_int_address(region["offset"])
                is_rel = True
            if raw_va is None:
                raise ToolInputError("补丁区域格式无效，每个区域必须包含目标地址与字节数据")
            data = _decode_patch_bytes(region)
            target_va = _translate_va_to_ghidra(
                raw_va,
                is_relative_offset=is_rel,
                segments=segments,
                module_base_int=module_base_int,
                ghidra_image_base=ghidra_base,
                blocks_meta=blocks_meta,
            )
            start_addr = _offset_to_addr(api, program, target_va)
            end_addr = start_addr.add(len(data) - 1)
            block = memory.getBlock(start_addr)
            if block is None or not block.contains(end_addr):
                raise ToolInputError("目标写入范围未完整落在已映射内存段内")
            resolved_patches.append(
                {
                    "target_va": target_va,
                    "start_addr": start_addr,
                    "end_addr": end_addr,
                    "data": data,
                    "data_b64": base64.b64encode(data).decode("ascii"),
                }
            )

        # Plan all registered_natives
        resolved_natives: list[dict[str, Any]] = []
        is_arm32 = _is_arm32_thumb_target(program)
        for native in raw_natives:
            if not isinstance(native, dict):
                raise ToolInputError("registered_natives 条目必须是对象")
            is_rel = False
            raw_fn: int | None = None
            if native.get("fn_addr") is not None:
                raw_fn = _parse_int_address(native["fn_addr"])
            elif native.get("vaddr") is not None:
                raw_fn = _parse_int_address(native["vaddr"])
            elif native.get("address") is not None:
                raw_fn = _parse_int_address(native["address"])
            elif native.get("fn_offset") is not None:
                raw_fn = _parse_int_address(native["fn_offset"])
                is_rel = True
            if raw_fn is None:
                raise ToolInputError("registered_natives 条目缺少有效函数地址或偏移")
            thumb_bit = bool(is_arm32 and (raw_fn & 1) == 1)
            aligned_raw = (raw_fn & ~1) if thumb_bit else raw_fn
            target_va = _translate_va_to_ghidra(
                aligned_raw,
                is_relative_offset=is_rel,
                segments=segments,
                module_base_int=module_base_int,
                ghidra_image_base=ghidra_base,
                blocks_meta=blocks_meta,
            )
            fn_addr = _offset_to_addr(api, program, target_va)
            cls_name = str(native.get("class") or "")
            method_name = str(native.get("method") or "")
            signature = str(native.get("signature") or "")
            clean_name = _clean_jni_symbol_name(cls_name, method_name)
            plate_comment = f"JNI RegisterNatives: {cls_name}.{method_name}{signature}"
            resolved_natives.append(
                {
                    "target_va": target_va,
                    "fn_addr": fn_addr,
                    "clean_name": clean_name,
                    "plate_comment": plate_comment,
                    "thumb_bit": thumb_bit,
                }
            )

        canonical_plan = {
            "patches": [
                {"address": str(p["start_addr"]), "data_b64": p["data_b64"]}
                for p in resolved_patches
            ],
            "natives": [
                {"address": str(n["fn_addr"]), "name": n["clean_name"], "plate": n["plate_comment"]}
                for n in resolved_natives
            ],
        }
        plan_hash = PatchJournal.compute_plan_hash("apply_unpack", canonical_plan)

        if dry_run:
            return {
                "dry_run": True,
                "planned_patches": [
                    {"address": str(p["start_addr"]), "size": len(p["data"])}
                    for p in resolved_patches
                ],
                "planned_natives": [
                    {"address": str(n["fn_addr"]), "name": n["clean_name"]}
                    for n in resolved_natives
                ],
                "plan_hash": plan_hash,
                "current_generation": current_generation,
            }

        journal = get_patch_journal(workspace)
        existing_op = journal.find_applied_by_plan_hash(program_id, plan_hash)
        if existing_op is not None:
            return {
                "ok": True,
                "status": "noop_already_applied",
                "op_id": existing_op["op_id"],
                "plan_hash": plan_hash,
                "generation": current_generation,
            }

        memory_patches_recorded: list[dict[str, Any]] = []
        renamed_symbols_recorded: list[dict[str, Any]] = []
        total_patched_bytes = 0
        user_source = _user_defined_source()
        plate_type = _comment_type("plate")

        def _persist_unpack() -> None:
            try:
                workspace.save(program_id)
            except TypeError:
                workspace.save(program_id)
            _invalidate_caches_after_write(workspace, program_id, invalidate_mirror=True)

        with program_transaction(program, "Apply unpack", persist=_persist_unpack):
            with _suppress_program_events(program):
                for patch in resolved_patches:
                    start_addr = patch["start_addr"]
                    end_addr = patch["end_addr"]
                    data = patch["data"]
                    block = memory.getBlock(start_addr)
                    is_init_fn = getattr(block, "isInitialized", None)
                    is_initialized = bool(is_init_fn()) if callable(is_init_fn) else True
                    if not is_initialized:
                        orig_bytes = b"\x00" * len(data)
                        convert_fn = getattr(memory, "convertToInitialized", None)
                        if not callable(convert_fn):
                            raise ToolInputError("当前内存管理器不支持初始化未初始化段")
                        convert_fn(block, 0)
                    else:
                        orig_bytes = _read_memory_bytes(api, memory, start_addr, len(data))

                    clear_fn = getattr(listing, "clearCodeUnits", None)
                    if callable(clear_fn):
                        get_cu = getattr(listing, "getCodeUnitContaining", None)
                        first = get_cu(start_addr) if callable(get_cu) else None
                        last = get_cu(end_addr) if callable(get_cu) else None
                        clear_start = first.getMinAddress() if first is not None else start_addr
                        clear_end = last.getMaxAddress() if last is not None else end_addr
                        clear_fn(clear_start, clear_end, False)

                    memory.setBytes(start_addr, data)
                    total_patched_bytes += len(data)
                    memory_patches_recorded.append(
                        {
                            "address": str(start_addr),
                            "original_b64": base64.b64encode(orig_bytes).decode("ascii"),
                            "size": len(data),
                        }
                    )

                for native in resolved_natives:
                    fn_addr = native["fn_addr"]
                    clean_name = native["clean_name"]
                    plate_comment = native["plate_comment"]
                    fn = api.getFunctionAt(fn_addr)
                    created_function = False
                    old_name: str | None = None
                    if fn is None:
                        block = memory.getBlock(fn_addr)
                        if block is None:
                            continue
                        is_init_fn = getattr(block, "isInitialized", None)
                        is_exec_fn = getattr(block, "isExecute", None)
                        is_init = bool(is_init_fn()) if callable(is_init_fn) else True
                        is_exec = bool(is_exec_fn()) if callable(is_exec_fn) else True
                        if not is_init or not is_exec:
                            continue
                        if native["thumb_bit"]:
                            _set_thumb_tmode(program, fn_addr)
                        fn = api.createFunction(fn_addr, clean_name)
                        if fn is None:
                            disassemble = getattr(api, "disassemble", None)
                            if callable(disassemble):
                                disassemble(fn_addr)
                                fn = api.createFunction(fn_addr, clean_name)
                        if fn is None:
                            continue
                        created_function = True
                    else:
                        old_name = str(fn.getName())
                        if old_name != clean_name:
                            fn.setName(clean_name, user_source)

                    set_comment = getattr(listing, "setComment", None)
                    if callable(set_comment):
                        set_comment(fn_addr, plate_type, plate_comment)
                    renamed_symbols_recorded.append(
                        {
                            "address": str(fn_addr),
                            "old_name": old_name,
                            "new_name": clean_name,
                            "created_function": created_function,
                        }
                    )

        generation_after = _bump_program_generation(program_id)
        op = journal.record_operation(
            program_id,
            action="apply_unpack",
            plan_hash=plan_hash,
            generation_before=current_generation,
            generation_after=generation_after,
            memory_patches=memory_patches_recorded,
            renamed_symbols=renamed_symbols_recorded,
        )
        return {
            "ok": True,
            "op_id": op["op_id"],
            "patched_bytes": total_patched_bytes,
            "patched_regions": len(memory_patches_recorded),
            "renamed_natives": len(renamed_symbols_recorded),
            "plan_hash": plan_hash,
            "generation": generation_after,
        }

    def revert_patch(program_id: str, op_id: str) -> dict[str, Any]:
        clean_op_id = op_id.strip() if isinstance(op_id, str) else ""
        if not clean_op_id:
            raise ToolInputError("op_id 不得为空")
        journal = get_patch_journal(workspace)
        op = journal.get_operation(program_id, clean_op_id)
        if op is None:
            raise ToolInputError("未找到对应的补丁日志记录，请确认 op_id 是否正确")
        if op.get("reverted"):
            raise ToolInputError("该补丁记录已回滚，无需重复回滚")

        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        memory = program.getMemory()
        listing = program.getListing()
        ref_mgr = program.getReferenceManager()
        user_source = _user_defined_source()

        reverted_refs = 0
        restored_bytes = 0
        reverted_symbols = 0

        def _persist_revert() -> None:
            try:
                workspace.save(program_id)
            except TypeError:
                workspace.save(program_id)
            _invalidate_caches_after_write(
                workspace,
                program_id,
                invalidate_mirror=bool(op.get("memory_patches")),
            )

        with program_transaction(program, "Revert patch", persist=_persist_revert):
            with _suppress_program_events(program):
                # 1. Remove added references
                get_refs_from = getattr(ref_mgr, "getReferencesFrom", None)
                delete_ref = getattr(ref_mgr, "delete", None)
                for ref_rec in reversed(op.get("added_refs") or []):
                    src_addr = _address(api, str(ref_rec["from_addr"]))
                    dst_addr = _address(api, str(ref_rec["to_addr"]))
                    dst_str = str(dst_addr)
                    dst_off = _address_offset(dst_addr)
                    if callable(get_refs_from) and callable(delete_ref):
                        for existing in list(get_refs_from(src_addr) or ()):
                            get_to = getattr(existing, "getToAddress", None)
                            if not callable(get_to):
                                continue
                            ex_to = get_to()
                            if str(ex_to) == dst_str or (
                                dst_off is not None and _address_offset(ex_to) == dst_off
                            ):
                                delete_ref(existing)
                                reverted_refs += 1
                                break

                # 2. Restore original memory bytes (reverse order for overlapping patches)
                clear_fn = getattr(listing, "clearCodeUnits", None)
                get_cu = getattr(listing, "getCodeUnitContaining", None)
                for patch_rec in reversed(op.get("memory_patches") or []):
                    orig_bytes = base64.b64decode(str(patch_rec["original_b64"]))
                    start_addr = _address(api, str(patch_rec["address"]))
                    end_addr = start_addr.add(len(orig_bytes) - 1)
                    if callable(clear_fn):
                        first = get_cu(start_addr) if callable(get_cu) else None
                        last = get_cu(end_addr) if callable(get_cu) else None
                        clear_start = first.getMinAddress() if first is not None else start_addr
                        clear_end = last.getMaxAddress() if last is not None else end_addr
                        clear_fn(clear_start, clear_end, False)
                    memory.setBytes(start_addr, orig_bytes)
                    restored_bytes += len(orig_bytes)

                # 3. Restore renamed/created symbols
                for sym_rec in reversed(op.get("renamed_symbols") or []):
                    sym_addr = _address(api, str(sym_rec["address"]))
                    if sym_rec.get("created_function"):
                        fn = api.getFunctionAt(sym_addr)
                        if fn is not None:
                            api.removeFunction(fn)
                            reverted_symbols += 1
                    else:
                        old_name = sym_rec.get("old_name")
                        if isinstance(old_name, str) and old_name:
                            fn = api.getFunctionAt(sym_addr)
                            if fn is not None:
                                fn.setName(old_name, user_source)
                                reverted_symbols += 1
                            else:
                                get_sym_tab = getattr(program, "getSymbolTable", None)
                                if callable(get_sym_tab):
                                    sym = get_sym_tab().getPrimarySymbol(sym_addr)
                                    if sym is not None:
                                        sym.setName(old_name, user_source)
                                        reverted_symbols += 1

        generation_after = _bump_program_generation(program_id)
        journal.mark_reverted(program_id, clean_op_id)
        return {
            "ok": True,
            "op_id": clean_op_id,
            "reverted_refs": reverted_refs,
            "restored_bytes": restored_bytes,
            "reverted_symbols": reverted_symbols,
            "generation": generation_after,
        }

    definitions = (
        ToolDefinition(
            "function_rename",
            """重命名包含指定地址的函数。

输入输出与副作用：输入程序会话、函数内地址和新名称；返回入口与新旧名称；在单个 Ghidra 事务中修改并在失败时回滚。

何时使用：已确认函数语义后赋予稳定名称；只需改非函数标签时改用 symbol_rename。
""",
            function_rename,
        ),
        ToolDefinition(
            "symbol_rename",
            """重命名指定地址的主符号。

输入输出与副作用：输入程序会话、符号地址和新名称；返回地址与新旧名称；在单个事务中修改并在失败时回滚。

何时使用：修改标签、数据或外部符号名称；目标是函数语义名称时优先使用 function_rename。
""",
            symbol_rename,
        ),
        ToolDefinition(
            "comment_set",
            """设置或删除指定地址的一类注释。

输入输出与副作用：输入程序会话、地址、注释类型和文本；返回写入内容，text 为 null 时删除；事务失败自动回滚。

何时使用：保存可验证分析结论；重命名实体时改用 function_rename 或 symbol_rename。
""",
            comment_set,
        ),
        ToolDefinition(
            "function_create",
            """在尚无函数的入口地址创建函数（name 可选，留空时自动生成 FUN_<addr>）。

输入输出与副作用：输入程序会话、入口地址和可选名称；返回新函数名称与入口；事务失败自动回滚。

何时使用：分析遗漏但已确认代码入口时调用；入口已有函数时改用 function_rename。
""",
            function_create,
        ),
        ToolDefinition(
            "function_delete",
            """删除入口地址精确匹配的函数定义。

输入输出与副作用：输入程序会话和函数入口；返回删除的入口；事务失败自动回滚，不删除底层字节。

何时使用：确认函数定义错误或误识别时调用；仅需改名时不要删除，改用 function_rename。
""",
            function_delete,
        ),
        ToolDefinition(
            "function_body_add",
            """向入口地址精确匹配的函数体添加一个已确认的地址范围。

输入输出与副作用：输入程序会话、函数入口和闭区间起止地址；返回新增范围及修改前后的完整函数体范围；在单个事务中修改并保存，范围与其他函数重叠时由 Ghidra 拒绝并回滚。

何时使用：已用控制流证据确认 detached continuation 属于目标函数时调用；归属尚不确定时先用 function_get，不得凭邻近地址猜测。
""",
            function_body_add,
        ),
        ToolDefinition(
            "apply_deobfuscation",
            """将静态或动态恢复的间接跳转目标边并发安全写回 Ghidra 数据库（支持 CAS 代际校验、幂等去重与可逆回滚日志）。

输入输出与副作用：输入程序会话、edges/indirect_branches/observed_edges、可选 expected_generation 与 dry_run；在短写事务内通过 ReferenceManager.addMemoryReference 写入 COMPUTED_JUMP 用户引用，记录 op_id 回滚日志并递增代际；dry_run=True 只读预览。

何时使用：已通过 inspect(kind='deobfuscate') 或 emulate(action='resolve_indirect') 拿到高置信间接跳转边、希望反编译器恢复清晰 CFG 时调用。
""",
            apply_deobfuscation,
        ),
        ToolDefinition(
            "apply_unpack",
            """按段映射将动态脱壳脏页与 RegisterNatives 符号并发安全写回 Ghidra 数据库（支持 CAS、幂等与可逆回滚日志）。

输入输出与副作用：输入程序会话、segments、dirty_regions/patches、registered_natives、可选 module_base/expected_generation/dry_run；写入前自动快照原始字节（含 .bss convertToInitialized），清空阻塞代码单元后原地写入 ram:，并为可执行入口建函数/命名与写 JNI 签名注释，记录 op_id 回滚日志。

何时使用：已通过 emulate(action='unpack') 获取运行时解密后的脏页或动态注册的 JNI 函数表，需要永久回写到 Ghidra 数据库时调用。
""",
            apply_unpack,
        ),
        ToolDefinition(
            "revert_patch",
            """按 op_id 精确回滚 apply_deobfuscation 或 apply_unpack 写入的引用、内存字节与符号变更。

输入输出与副作用：输入程序会话与 op_id；从持久化 PatchJournal 读取原始快照，在单个写事务内删除新增引用、恢复原始内存字节并还原符号名/移除新建函数，标记日志已回滚并递增代际。

何时使用：确认某次去混淆或脱壳写回不符合预期需要精确撤销时调用。
""",
            revert_patch,
        ),
    )
    for definition in definitions:
        registry.register(definition)
