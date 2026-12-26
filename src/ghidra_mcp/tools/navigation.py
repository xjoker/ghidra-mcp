"""内存与函数的只读导航工具。"""

from bisect import bisect_right
from collections import deque
from itertools import islice
from pathlib import Path, PurePosixPath
import re
import struct
import sys
import threading
from time import monotonic
from typing import Any

from mcp.types import ToolAnnotations

from ghidra_mcp.tools._address import (
    ToolInputError,
    classify_memory_address,
    parse_address as _address,
)

from .. import memory_cache
from ..analysis_jobs import ProgramBusyError
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from ..search_index import ensure_search_index, existing_ready_index, query_functions


def unsigned_bytes(data: Any) -> bytes:
    """把 Java byte[]（支持 buffer protocol）或整数序列零循环转为无符号 bytes。"""
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    try:
        return memoryview(data).cast("B").tobytes()
    except TypeError:
        return bytes((int(v) & 0xFF) for v in data)

def _call(obj: Any, method: str, *args: Any, default: Any = None) -> Any:
    fn = getattr(obj, method, None)
    if not callable(fn):
        return default
    try:
        return fn(*args)
    except Exception:
        return default

def _safe_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except Exception:
        return None

def _safe_list(value: Any) -> list[Any]:
    try:
        return list(value) if value is not None else []
    except Exception:
        return []

def _in_int_range(value: Any, lo: int, hi: int) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and lo <= value <= hi

def _parse_addr_offset(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if (off := _safe_int(_call(value, "getOffset"))) is not None:
        return off if off >= 0 else None
    text = str(value).strip()
    if "::" in text:
        text = text.rsplit("::", 1)[-1].strip()
    elif ":" in text:
        text = text.rsplit(":", 1)[-1].strip()
    if text.lower().startswith("0x"):
        text = text[2:]
    try:
        off = int(text, 16) if text else -1
        return off if off >= 0 else None
    except ValueError:
        return None

def _addr_span(end_obj: Any, start_obj: Any) -> int | None:
    if (span := _safe_int(_call(end_obj, "subtract", start_obj))) is not None:
        return span
    e_off, s_off = _parse_addr_offset(end_obj), _parse_addr_offset(start_obj)
    return (e_off - s_off) if (e_off is not None and s_off is not None) else None

def _flat_file_offset(addr_off: int, image_base_off: int | None, size: int | None) -> int | None:
    if image_base_off is not None and addr_off >= image_base_off and (size is None or (addr_off - image_base_off) < size):
        return addr_off - image_base_off
    return addr_off if (addr_off >= 0 and (size is None or addr_off < size)) else None

def _is_memory_access_error(exc: BaseException) -> bool:
    return any("MemoryAccessException" in cls.__name__ for cls in type(exc).__mro__)

def _is_program_busy(workspace: Any, program_id: str) -> bool:
    return any(callable(fn := getattr(workspace, a, None)) and fn(program_id) for a in ("is_analyzing", "is_program_busy"))

def _assert_not_busy_for_fallback(workspace: Any, program_id: str) -> None:
    from ..server import in_busy_bypass

    if callable(ensure_idle := getattr(workspace, "ensure_idle", None)):
        ensure_idle(program_id)
    if in_busy_bypass() or _is_program_busy(workspace, program_id):
        raise ProgramBusyError("program_busy：程序正在分析中，所请求内存范围不在 mmap 镜像内，禁止无锁回退到 Ghidra")

def _sandbox_budget_state() -> tuple[float | None, bool]:
    mod = sys.modules.get("ghidra_mcp.code_sandbox")
    if mod is None:
        return None, False
    dl: float | None = None
    if callable(get_dl := getattr(mod, "current_sandbox_deadline", None)):
        try:
            raw = get_dl()
            if isinstance(raw, (int, float)) and not isinstance(raw, bool):
                dl = float(raw)
        except Exception:
            pass
    cancelled = False
    if callable(is_cancel := getattr(mod, "is_sandbox_cancelled", None)):
        try:
            cancelled = bool(is_cancel())
        except Exception:
            pass
    return dl, cancelled


def _new_pseudo_disassembler(program: Any) -> Any:
    from ghidra.app.util import PseudoDisassembler

    return PseudoDisassembler(program)

def _existing_file(raw_path: Any) -> Path | None:
    try:
        return p if (raw_path and (p := Path(str(raw_path))).is_file()) else None
    except Exception:
        return None

def _resolve_raw_program_file(workspace: Any, program_id: str, program: Any) -> Path | None:
    source = _call(workspace, "source_of", program_id)
    store = getattr(workspace, "file_store", None) or getattr(workspace, "_file_store", None)
    if isinstance(source, dict) and source.get("file_id") and store is not None:
        fid = str(source["file_id"])
        member = source["member"].strip() if isinstance(source.get("member"), str) else ""
        if not member:
            if hit := _existing_file(_call(store, "blob_path", fid)):
                return hit
        else:
            # Archive member (IPA/APK/ZIP): never return parent archive container bytes.
            ext_fid = getattr(_call(store, "find_extracted", fid, member), "file_id", None)
            if ext_fid and (hit := _existing_file(_call(store, "blob_path", str(ext_fid)))):
                return hit
    return _existing_file(_call(program, "getExecutablePath"))

def _read_from_ghidra_file_bytes(
    file_bytes_obj: Any, file_offset: int, length: int, *, prefer_original: bool = False
) -> bytes | None:
    fb = file_bytes_obj
    if fb is None or file_offset < 0 or length <= 0:
        return None
    if callable(getattr(fb, "isPresent", None)):
        fb = _call(fb, "get") if _call(fb, "isPresent", default=False) else None
    if fb is None:
        return None
    wanted = length
    if (fb_size := _safe_int(_call(fb, "getSize"))) is not None:
        if fb_size <= 0 or file_offset >= fb_size:
            return None
        wanted = min(length, fb_size - file_offset)
    jpype_mod = sys.modules.get("jpype")
    try:
        use_jarray = bool(jpype_mod and jpype_mod.isJVMStarted() and isinstance(fb, jpype_mod.JObject))
    except Exception:
        use_jarray = False
    for name in (("getOriginalBytes", "getModifiedBytes") if prefer_original else ("getModifiedBytes", "getOriginalBytes")):
        if not callable(reader := getattr(fb, name, None)):
            continue
        try:
            if use_jarray:
                jbuf = jpype_mod.JArray(jpype_mod.JByte)(wanted)  # type: ignore[union-attr]
                if (count := int(reader(file_offset, jbuf))) > 0:
                    return unsigned_bytes(jbuf)[:count]
            else:
                buf = bytearray(wanted)
                count = reader(file_offset, buf)
                if isinstance(count, (bytes, bytearray)) and (raw := bytes(count[:wanted])):
                    return raw
                if isinstance(count, int) and count > 0:
                    return bytes(buf[:count])
        except Exception:
            continue
    return None

def _ordered_ghidra_file_bytes(memory: Any, member_name: str) -> list[Any]:
    all_fb = _safe_list(_call(memory, "getAllFileBytes"))
    if len(all_fb) <= 1 or not member_name:
        return all_fb
    m_norm = member_name.strip().lstrip("/")
    m_base = PurePosixPath(m_norm).name
    pref, rest = [], []
    for fb in all_fb:
        fn = str(_call(fb, "getFilename", default="") or "").strip().lstrip("/")
        hit = bool(fn) and (fn == m_norm or fn.endswith(f"/{m_norm}") or PurePosixPath(fn).name == m_base)
        (pref if hit else rest).append(fb)
    return pref + rest

def _map_va_in_container_file_bytes(fb: Any, program: Any, addr_off: int) -> int | None:
    """Map virtual address ``addr_off`` to raw file offset via Mach-O / ELF headers in ``fb``."""
    head = _read_from_ghidra_file_bytes(fb, 0, 16384, prefer_original=True)
    if not head or len(head) < 32:
        return None
    img_base = _parse_addr_offset(_call(program, "getImageBase"))
    magic_le = struct.unpack_from("<I", head, 0)[0]

    if magic_le in (0xFEEDFACF, 0xFEEDFACE, 0xCFFAEDFE, 0xCEFAEDFE):
        is_64 = magic_le in (0xFEEDFACF, 0xCFFAEDFE)
        endian = "<" if magic_le in (0xFEEDFACF, 0xFEEDFACE) else ">"
        hdr_sz = 32 if is_64 else 28
        ncmds, sizeofcmds = struct.unpack_from(f"{endian}II", head, 16)
        need = hdr_sz + int(sizeofcmds)
        if len(head) < need <= 262_144 and (full := _read_from_ghidra_file_bytes(fb, 0, need, prefer_original=True)) and len(full) >= hdr_sz:
            head = full
        lc_seg, min_sz, seg_fmt = (0x19, 56, f"{endian}QQQQ") if is_64 else (0x1, 40, f"{endian}IIII")
        segs, text_va, pos = [], None, hdr_sz
        for _ in range(min(int(ncmds), 512)):
            if pos + 8 > len(head):
                break
            cmd, csz = struct.unpack_from(f"{endian}II", head, pos)
            if csz < 8 or pos + csz > len(head):
                break
            if (cmd & 0xFFFFFFFF) == lc_seg and csz >= min_sz:
                name = head[pos + 8 : pos + 24].split(b"\x00", 1)[0].decode("latin1")
                va, _, fo, fsz = struct.unpack_from(seg_fmt, head, pos + 24)
                segs.append((name, int(va), int(fo), int(fsz)))
                if text_va is None and name == "__TEXT":
                    text_va = int(va)
            pos += csz
        slide = (img_base - text_va) if (img_base is not None and text_va is not None) else 0
        for name, va, fo, fsz in segs:
            eff_va = va if name == "__PAGEZERO" else (va + slide)
            if fsz > 0 and eff_va <= addr_off < eff_va + fsz:
                return fo + (addr_off - eff_va)
        return None

    if head[:4] == b"\x7fELF" and len(head) >= 52 and head[4] in (1, 2) and head[5] in (1, 2):
        endian, is_64 = ("<" if head[5] == 1 else ">"), head[4] == 2
        if is_64 and len(head) < 64:
            return None
        e_type = struct.unpack_from(f"{endian}H", head, 16)[0]
        e_phoff = struct.unpack_from(f"{endian}{'Q' if is_64 else 'I'}", head, 32 if is_64 else 28)[0]
        e_phent, e_phnum = struct.unpack_from(f"{endian}HH", head, 54 if is_64 else 42)
        if e_phnum == 0 or e_phent < (56 if is_64 else 32):
            return None
        n_ph = min(int(e_phnum), 256)
        ph_end = int(e_phoff) + int(e_phent) * n_ph
        ph_buf = head if ph_end <= len(head) else (_read_from_ghidra_file_bytes(fb, 0, ph_end, prefer_original=True) if ph_end <= 262_144 else None)
        if not ph_buf or len(ph_buf) < ph_end:
            return None
        ph_fmt, ph_skip = (f"{endian}QQQQ", 8) if is_64 else (f"{endian}IIII", 4)
        loads = []
        for idx in range(n_ph):
            off = int(e_phoff) + idx * int(e_phent)
            if struct.unpack_from(f"{endian}I", ph_buf, off)[0] == 1:  # PT_LOAD
                p_off, p_va, _, p_fsz = struct.unpack_from(ph_fmt, ph_buf, off + ph_skip)
                loads.append((int(p_va), int(p_off), int(p_fsz)))
        if loads:
            min_va = min(v for v, _, _ in loads)
            slide = (img_base - min_va) if (img_base is not None and e_type == 3 and img_base >= min_va) else 0
            for p_va, p_off, p_fsz in loads:
                if p_fsz > 0 and (eff_va := p_va + slide) <= addr_off < eff_va + p_fsz:
                    return p_off + (addr_off - eff_va)
    return None

_STRUCTURED_FORMAT_MARKERS = ("mach-o", "macho", "elf", "portable executable", "(pe)", "coff", "dyld")

def _is_structured_container_format(program: Any) -> bool:
    fmt = str(_call(program, "getExecutableFormat", default="") or "").strip().lower()
    return bool(fmt) and (fmt == "pe" or any(m in f" {fmt} " for m in _STRUCTURED_FORMAT_MARKERS))

_FIXUP_CTX_CACHE_LOCK = threading.Lock()
_FIXUP_CTX_CACHE: dict[tuple[int, str, int], Any] = {}
_FIXUP_CTX_CACHE_MAX = 32
_FIXUP_MAX_SLOTS = 512

def _chained_fixup_context(workspace: Any, program_id: str, api: Any, program: Any, mirror: Any) -> Any:
    from .. import objc_chained, search_index

    try:
        gen = int(search_index.get_program_generation(program_id))
    except Exception:
        gen = 0
    key = (id(workspace), program_id, gen)
    with _FIXUP_CTX_CACHE_LOCK:
        if (cached := _FIXUP_CTX_CACHE.get(key)) is not None:
            return cached
    try:
        ctx = objc_chained.build_context_from_program(program, api=api, mirror=mirror)
    except Exception:
        return None
    if ctx is not None:
        with _FIXUP_CTX_CACHE_LOCK:
            if key not in _FIXUP_CTX_CACHE and len(_FIXUP_CTX_CACHE) >= _FIXUP_CTX_CACHE_MAX:
                _FIXUP_CTX_CACHE.pop(next(iter(_FIXUP_CTX_CACHE)), None)
            _FIXUP_CTX_CACHE[key] = ctx
    return ctx

def _annotate_chained_fixups(ctx: Any, start_va: int, data: bytes) -> dict[str, object]:
    """Decode 8-byte aligned pointer slots in ``data`` as Mach-O chained fixups (raw bytes untouched)."""
    from .. import objc_chained

    if ctx is None or (getattr(ctx, "pointer_format", None) is None and not getattr(ctx, "segment_formats", ())):
        return {"fixup_format": None, "resolved_fixups": []}
    fixups: list[dict[str, object]] = []
    endian = "big" if getattr(ctx, "big_endian", False) else "little"
    image_base, slide = int(getattr(ctx, "image_base", 0) or 0), int(getattr(ctx, "slide", 0) or 0)
    mapped_ranges = getattr(ctx, "mapped_ranges", ()) or ()
    truncated, formats_seen = False, set()
    for off in range((-start_va) % 8, len(data) - 7, 8):
        if len(fixups) >= _FIXUP_MAX_SLOTS:
            truncated = True
            break
        raw = int.from_bytes(data[off : off + 8], endian)
        slot_va = start_va + off
        if raw == 0 or (fmt := ctx.pointer_format_for(slot_va)) is None:
            continue
        formats_seen.add(int(fmt))
        entry: dict[str, object] = {"slot": f"0x{slot_va:x}", "offset": off, "raw": f"0x{raw:016x}"}
        is_arm64e = fmt in objc_chained._ARM64E_FORMATS
        if ((raw >> (62 if is_arm64e else 63)) & 1) and (raw >> 48) != 0:
            mask = 0xFFFF if is_arm64e and fmt != objc_chained.DYLD_CHAINED_PTR_ARM64E_USERLAND24 else 0xFFFFFF
            fixups.append({**entry, "kind": "bind", "ordinal": int(raw & mask)})
            continue
        target = objc_chained.decode_chained_pointer(
            raw, image_base=image_base, slide=slide, mapped_ranges=mapped_ranges, pointer_format=fmt
        )
        if target is not None:
            kind = "auth_rebase" if is_arm64e and (raw >> 63) & 1 else "rebase"
            fixups.append({**entry, "kind": kind, "target": f"0x{target:x}"})
    fmts = sorted(formats_seen)
    return {
        "fixup_format": fmts[0] if len(fmts) == 1 else fmts or None,
        "resolved_fixups": fixups,
        **({"resolved_fixups_truncated": True} if truncated else {}),
    }

def _source_info_file_offset(info: Any, resolved: Any, addr_off: int | None, blk_start: int | None) -> int | None:
    min_off, max_off = _parse_addr_offset(_call(info, "getMinAddress")), _parse_addr_offset(_call(info, "getMaxAddress"))
    if addr_off is not None and min_off is not None and max_off is not None and not (min_off <= addr_off <= max_off):
        return None
    if not callable(get_fo := getattr(info, "getFileBytesOffset", None)):
        return None
    try:
        return fo if (fo := int(get_fo(resolved))) >= 0 else None
    except TypeError:
        try:
            base_fo, base_addr = int(get_fo()), (min_off if min_off is not None else blk_start)
            if base_fo >= 0 and addr_off is not None and base_addr is not None and addr_off >= base_addr:
                return base_fo + (addr_off - base_addr)
        except Exception:
            pass
    except Exception:
        pass
    return None

def _try_raw_file_fallback(
    workspace: Any, program_id: str, api: Any, resolved: Any, length: int, *, prefer_original: bool = False
) -> bytes | None:
    program = _call(api, "getCurrentProgram")
    addr_off, resolved_fo = _parse_addr_offset(resolved), None
    if program is not None:
        memory = _call(program, "getMemory")
        if (block := _call(memory, "getBlock", resolved)) is not None:
            blk_start = _parse_addr_offset(_call(block, "getStart"))
            for info in _safe_list(_call(block, "getSourceInfos")):
                if (file_off := _source_info_file_offset(info, resolved, addr_off, blk_start)) is None:
                    continue
                if fb_data := _read_from_ghidra_file_bytes(_call(info, "getFileBytes"), file_off, length, prefer_original=prefer_original):
                    return fb_data
                resolved_fo = file_off
                break
            if resolved_fo is None and isinstance(raw_fo := getattr(block, "file_offset", None), int) and raw_fo >= 0:
                if addr_off is not None and blk_start is not None and addr_off >= blk_start:
                    resolved_fo = raw_fo + (addr_off - blk_start)
        src = _call(workspace, "source_of", program_id)
        member = src["member"].strip() if isinstance(src, dict) and isinstance(src.get("member"), str) else ""
        if all_fb := _ordered_ghidra_file_bytes(memory, member):
            is_struct = _is_structured_container_format(program)
            img_base = None if is_struct else _parse_addr_offset(_call(program, "getImageBase"))
            for fb in all_fb:
                if resolved_fo is not None and resolved_fo >= 0:
                    cand: int | None = resolved_fo
                elif addr_off is None:
                    break
                else:
                    cand = (
                        _map_va_in_container_file_bytes(fb, program, addr_off) if is_struct
                        else _flat_file_offset(addr_off, img_base, _safe_int(_call(fb, "getSize")))
                    )
                if cand is not None and cand >= 0 and (data := _read_from_ghidra_file_bytes(fb, cand, length, prefer_original=prefer_original)):
                    return data

    if (file_path := _resolve_raw_program_file(workspace, program_id, program)) is None:
        return None
    try:
        file_size = file_path.stat().st_size
        if resolved_fo is None and addr_off is not None and not _is_structured_container_format(program):
            resolved_fo = _flat_file_offset(addr_off, _parse_addr_offset(_call(program, "getImageBase")), file_size)
        if resolved_fo is None or not 0 <= resolved_fo < file_size:
            return None
        with file_path.open("rb") as handle:
            handle.seek(resolved_fo)
            return handle.read(length) or None
    except OSError:
        return None

def _block_info(blk: Any, addr: Any) -> tuple[bool, int | None] | None:
    if not callable(is_init := getattr(blk, "isInitialized", None)):
        return None
    try:
        init = bool(is_init())
    except Exception:
        return None
    span = _addr_span(_call(blk, "getEnd"), addr)
    return init, (span + 1) if span is not None else None

def _try_cross_block_stitch_read(
    api: Any, mirror: Any, resolved: Any, length: int
) -> tuple[bytes, dict[str, object]] | None:
    memory = _call(_call(api, "getCurrentProgram"), "getMemory")
    if not callable(getattr(memory, "getBlock", None)):
        return None
    start_space, cur_addr, remaining = _call(resolved, "getAddressSpace"), resolved, length
    chunks, uninit_names = [], []
    init_bytes = zero_bytes = 0
    saw_init = saw_uninit = truncated = False

    while remaining > 0:
        if (blk := _call(memory, "getBlock", cur_addr)) is None:
            if saw_init and saw_uninit:
                truncated = True
                break
            return None
        if start_space is not None and (bs := _call(_call(blk, "getStart"), "getAddressSpace")) is not None and bs != start_space:
            return None
        if (info := _block_info(blk, cur_addr)) is None or info[1] is None or info[1] <= 0:
            return None
        blk_init, avail = info
        step = min(remaining, avail)
        if blk_init:
            mir = memory_cache.read_bytes_from_mirror(mirror, str(cur_addr), step) if mirror is not None else None
            piece = mir[1] if mir is not None else None
            if piece is None:
                try:
                    piece = unsigned_bytes(api.getBytes(cur_addr, step))
                except Exception:
                    return None
            if len(piece) != step:
                return None
            chunks.append(piece)
            saw_init, init_bytes = True, init_bytes + step
        else:
            chunks.append(bytes(step))
            saw_uninit, zero_bytes = True, zero_bytes + step
            if (bname := str(_call(blk, "getName", default="") or "")) and bname not in uninit_names:
                uninit_names.append(bname)
        remaining -= step
        if remaining > 0:
            next_addr = _call(cur_addr, "add", step)
            if next_addr is None and (c_off := _parse_addr_offset(cur_addr)) is not None:
                try:
                    next_addr = _address(api, f"0x{c_off + step:x}")
                except Exception:
                    next_addr = None
            if next_addr is None or _parse_addr_offset(next_addr) == _parse_addr_offset(cur_addr):
                if saw_init and saw_uninit:
                    truncated = True
                    break
                return None
            cur_addr = next_addr

    if not (saw_init and saw_uninit):
        return None
    return b"".join(chunks), {
        "zero_filled": True, "partial_zero_fill": True,
        "initialized_bytes": init_bytes, "zero_filled_bytes": zero_bytes,
        "block_name": uninit_names[0] if len(uninit_names) == 1 else (uninit_names or None),
        "note": "Read spans initialized memory and mapped uninitialized section (.bss); uninitialized bytes are zero-filled and runtime memory may differ.",
        **({"truncated_at_block_end": True} if truncated else {}),
    }

def _uninitialized_block_at(api: Any, address: Any) -> tuple[Any, int | None] | None:
    blk = _call(_call(_call(api, "getCurrentProgram"), "getMemory"), "getBlock", address)
    if blk is None or (info := _block_info(blk, address)) is None:
        return None
    init, remaining = info
    return None if (init or (remaining is not None and remaining <= 0)) else (blk, remaining)

_DISASM_UNFILTERED_MAX_LENGTH = 65_536
_DISASM_FILTERED_MAX_LENGTH = 131_072
_DISASM_LEGACY_MAX_LENGTH = 16_384
_DISASM_CHUNK_BYTES = 16_384
_DISASM_LARGE_DEFAULT_MAX_INSTRUCTIONS = 2_000
_DISASM_HINT_THRESHOLD = 200
_DISASM_EXTRACT_MAX_MNEMONICS = 64
_DISASM_EXTRACT_MAX_MATCHES = 1_000
_MNEMONIC_RE = re.compile(r"^[a-z0-9_.]{1,24}$")

def _normalize_extract(extract: Any) -> tuple[frozenset[str], int, int] | None:
    if extract is None:
        return None
    if not isinstance(extract, dict):
        raise ToolInputError('extract 必须是对象，例如 {"mnemonics": ["bl"], "window": 2}')
    if set(extract) - {"mnemonics", "window", "max_matches"}:
        raise ToolInputError("extract 仅支持 mnemonics、window、max_matches 字段")
    raw = [extract["mnemonics"]] if isinstance(extract.get("mnemonics"), str) else extract.get("mnemonics")
    if not isinstance(raw, list) or not 1 <= len(raw) <= _DISASM_EXTRACT_MAX_MNEMONICS:
        raise ToolInputError("extract.mnemonics 必须是 1 到 64 个助记符字符串")
    mnemonics: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            raise ToolInputError("extract.mnemonics 只能包含字符串")
        token = item.strip().lower()
        if not _MNEMONIC_RE.match(token):
            raise ToolInputError("extract.mnemonics 中的助记符格式无效（仅允许字母、数字、_ 与 .，最长 24 字符）")
        mnemonics.add(token)
    window, max_matches = extract.get("window", 2), extract.get("max_matches", 200)
    if not _in_int_range(window, 0, 10):
        raise ToolInputError("extract.window 必须在 0 到 10 之间")
    if not _in_int_range(max_matches, 1, _DISASM_EXTRACT_MAX_MATCHES):
        raise ToolInputError("extract.max_matches 必须在 1 到 1000 之间")
    return frozenset(mnemonics), window, max_matches

_OBJC_METHOD_NAME_RE = re.compile(r"^[+-]\[[^\]]+\s+[^\]]+\]$")
_AUTO_FUNC_PREFIXES = ("FUN_", "THUNK_FUN_", "sub_", "LAB_", "DAT_", "EXT_FUN_")
_CALL_MNEMONICS = frozenset(
    {
        "call",
        "callq",
        "calll",
        "bl",
        "blr",
        "blx",
        "blraa",
        "blrab",
        "blraaz",
        "blrabz",
        "jal",
        "jalr",
        "bal",
        "bctrl",
        "blrl",
    }
)
_EXPORT_INDEX_MAX_ENTRIES = 50_000


def _detect_symbol_source(program: Any, fn: Any) -> str:
    fn_name = str(_call(fn, "getName", default="") or "")
    entry = _call(fn, "getEntryPoint")
    sym_table = _call(program, "getSymbolTable")
    is_exported = (
        bool(_call(sym_table, "isExternalEntryPoint", entry, default=False))
        if (sym_table is not None and entry is not None)
        else False
    )
    sym = _call(fn, "getSymbol")
    if sym is None and sym_table is not None and entry is not None:
        sym = _call(sym_table, "getPrimarySymbol", entry)
    src_str = ""
    if sym is not None:
        is_exported = is_exported or bool(_call(sym, "isExternalEntryPoint", default=False))
        src_str = str(_call(sym, "getSource", default="") or "").upper()
    if is_exported:
        return "exported"
    if _OBJC_METHOD_NAME_RE.match(fn_name):
        return "objc_metadata"
    if src_str == "DEFAULT" or (
        src_str != "USER_DEFINED" and fn_name.startswith(_AUTO_FUNC_PREFIXES)
    ):
        return "auto_generated"
    return "symbol_table"


def _build_sorted_exports(program: Any) -> list[tuple[int, str, str, str]]:
    sym_table = _call(program, "getSymbolTable")
    if sym_table is None:
        return []
    exp_iter = _call(sym_table, "getExternalEntryPointIterator")
    if exp_iter is None:
        return []
    fm = _call(program, "getFunctionManager")
    entries: list[tuple[int, str, str, str]] = []
    try:
        iterator = iter(exp_iter)
    except TypeError:
        return []
    for _ in range(_EXPORT_INDEX_MAX_ENTRIES):
        exp_addr = next(iterator, None)
        if exp_addr is None:
            break
        if callable(getattr(exp_addr, "isMemoryAddress", None)) and not _call(
            exp_addr, "isMemoryAddress", default=True
        ):
            continue
        addr_str = str(exp_addr)
        if addr_str.upper().startswith("EXTERNAL:"):
            continue
        exp_off = _parse_addr_offset(exp_addr)
        if exp_off is None:
            continue
        space_obj = _call(exp_addr, "getAddressSpace")
        space_low = str(_call(space_obj, "getName", default="") or "").lower()
        name = ""
        if (sym := _call(sym_table, "getPrimarySymbol", exp_addr)) is not None:
            name = str(_call(sym, "getName", default="") or "")
        if not name and fm is not None and (fn_at := _call(fm, "getFunctionAt", exp_addr)) is not None:
            name = str(_call(fn_at, "getName", default="") or "")
        if not name or name.startswith(_AUTO_FUNC_PREFIXES):
            continue
        entries.append((exp_off, space_low, addr_str, name))
    entries.sort(key=lambda item: (item[0], item[1], item[3]))
    return entries


def _nearest_preceding_export(
    workspace: Any, program_id: str, program: Any, req_off: int | None, space_name: str | None
) -> dict[str, object] | None:
    if req_off is None:
        return None
    mod_num = _safe_int(_call(program, "getModificationNumber")) or 0
    cached_loader = getattr(workspace, "cached_artifact", None)
    if callable(cached_loader):
        env = cached_loader(
            program_id,
            "exported_symbols_sorted",
            lambda: {"mod": mod_num, "entries": _build_sorted_exports(program)},
        )
        if not isinstance(env, dict) or env.get("mod") != mod_num:
            fresh = {"mod": mod_num, "entries": _build_sorted_exports(program)}
            if isinstance(env, dict):
                env.clear()
                env.update(fresh)
            entries = fresh["entries"]
        else:
            entries = env.get("entries") or []
    else:
        entries = _build_sorted_exports(program)
    if not entries:
        return None
    offsets = [item[0] for item in entries]
    idx = bisect_right(offsets, req_off) - 1
    while idx >= 0:
        exp_off, exp_space, exp_addr_str, exp_name = entries[idx]
        if space_name is None or not exp_space or exp_space == space_name:
            return {
                "name": exp_name,
                "address": exp_addr_str,
                "distance": req_off - exp_off,
            }
        idx -= 1
    return None


def _prev_instruction_context(
    program: Any, resolved: Any, req_off: int | None, offset_from_entry: int | None
) -> tuple[dict[str, object] | None, bool]:
    if offset_from_entry == 0:
        return None, False
    listing = _call(program, "getListing")
    if listing is None:
        return None, False
    ins = _call(listing, "getInstructionAt", resolved)
    prev = _call(ins, "getPrevious") if ins is not None else None
    if prev is None:
        prev = _call(listing, "getInstructionBefore", resolved)
    if prev is None:
        return None, False
    prev_addr = _call(prev, "getAddress")
    prev_off = _parse_addr_offset(prev_addr)
    prev_len = _safe_int(_call(prev, "getLength"))
    if req_off is not None and prev_off is not None:
        if prev_off >= req_off:
            return None, False
        if prev_len is not None and prev_len > 0 and prev_off + prev_len != req_off:
            return None, False
    flow = _call(prev, "getFlowType")
    is_call = bool(_call(flow, "isCall", default=False)) if flow is not None else False
    mnem_raw = str(_call(prev, "getMnemonicString", default="") or "").strip()
    text = str(prev)
    mnem_low = (mnem_raw or (text.strip().split(None, 1)[0] if text.strip() else "")).lower()
    if not is_call:
        is_call = mnem_low in _CALL_MNEMONICS or mnem_low.startswith("call")
    return (
        {
            "address": str(prev_addr or ""),
            "mnemonic": mnem_raw or mnem_low,
            "text": text,
            "flow_type": str(flow or ""),
        },
        is_call,
    )


def _function_json(fn: Any) -> dict[str, object]:
    return {
        "name": str(fn.getName()), "entry_point": str(fn.getEntryPoint()),
        "signature": str(fn.getSignature()), "external": bool(fn.isExternal()), "thunk": bool(fn.isThunk()),
    }

def _seed_catalog_response(items: list[Any], total: int) -> dict[str, object]:
    return {
        "functions": [
            {
                "name": fn.name or f"sub_{fn.entry:x}", "address": f"0x{fn.entry:x}",
                "size": (fn.end - fn.entry) if fn.end is not None else None,
                "signature": "", "source": fn.source,
            }
            for fn in items
        ],
        "total": total, "source": "seed_catalog", "approximate": True,
    }

def _fn_intersects_range(fn: Any, start_int: int | None, end_int: int | None) -> bool:
    if (body := _call(fn, "getBody")) is not None:
        lo, hi = _parse_addr_offset(_call(body, "getMinAddress")), _parse_addr_offset(_call(body, "getMaxAddress"))
        if lo is not None and hi is not None:
            return (end_int is None or lo <= end_int) and (start_int is None or hi >= start_int)
    ep = _parse_addr_offset(fn.getEntryPoint())
    return ep is not None and (start_int is None or ep >= start_int) and (end_int is None or ep <= end_int)


def register_navigation_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def memory_blocks_list(program_id: str) -> list[dict[str, object]]:
        return [
            {
                "name": str(b.getName()), "start": str(b.getStart()), "end": str(b.getEnd()),
                "size": int(b.getSize()), "read": bool(b.isRead()), "write": bool(b.isWrite()),
                "execute": bool(b.isExecute()), "initialized": bool(b.isInitialized()),
            }
            for b in workspace.get(program_id).getCurrentProgram().getMemory().getBlocks()
        ]

    def memory_read(
        program_id: str, address: str, length: int = 64, interpret: bool = False, unit_size: int = 8,
        byte_order: str = "little", file_fallback: bool = False, resolve_fixups: bool = False,
        relocation_overlay: list[dict] | dict | None = None, evidence_run_id: str | None = None,
    ) -> dict[str, object]:
        if not 1 <= length <= 1_048_576:
            raise ToolInputError("length 必须在 1 到 1048576 之间")
        if unit_size not in {1, 2, 4, 8}:
            raise ToolInputError("unit_size 必须是 1、2、4 或 8")
        if byte_order not in {"little", "big"}:
            raise ToolInputError("byte_order 必须是 little 或 big")
        if interpret and length > 4096:
            raise ToolInputError("解释型 memory_read 的 length 不得超过 4096")

        mirror_fn = getattr(workspace, "get_existing_memory_mirror", None)
        mirror = mirror_fn(program_id) if callable(mirror_fn) else None
        mirrored = memory_cache.read_bytes_from_mirror(mirror, address, length) if mirror is not None else None
        used_fallback, uninit_meta = False, None

        if mirrored is not None:
            resolved_text, data = mirrored
        else:
            _assert_not_busy_for_fallback(workspace, program_id)
            api = workspace.get(program_id)
            resolved = _address(api, address)
            resolved_text = str(resolved)
            try:
                data = unsigned_bytes(api.getBytes(resolved, length))
            except Exception as exc:
                if not _is_memory_access_error(exc):
                    raise
                if (stitched := _try_cross_block_stitch_read(api, mirror, resolved, length)) is not None:
                    data, uninit_meta = stitched
                elif (uninit := _uninitialized_block_at(api, resolved)) is not None:
                    block, remaining = uninit
                    fill_len = length if remaining is None else min(length, remaining)
                    data, bname = bytes(fill_len), _call(block, "getName")
                    uninit_meta = {
                        "initialized": False, "zero_filled": True,
                        "block_name": str(bname) if bname is not None else None,
                        "note": "Mapped uninitialized section (.bss); runtime memory may differ.",
                        **({"truncated_at_block_end": True} if fill_len < length else {}),
                    }
                elif file_fallback:
                    if (fb := _try_raw_file_fallback(workspace, program_id, api, resolved, length)) is None:
                        raise ToolInputError(f"无法读取内存：地址 {address} 超出已初始化内存范围或不可访问，且原始文件回退不可用") from exc
                    data, used_fallback = fb, True
                else:
                    raise ToolInputError(f"无法读取内存：地址 {address} 超出已初始化内存范围或不可访问") from exc

        result: dict[str, object] = {"address": resolved_text, "length": len(data), "hex": data.hex(), **(uninit_meta or {})}
        if resolve_fixups and (start_va := _parse_addr_offset(resolved_text)) is not None:
            from ..server import in_busy_bypass

            if in_busy_bypass():
                raise ProgramBusyError("program_busy：resolve_fixups=True 需要访问 Ghidra 程序对象，禁止在免锁通道中执行")
            try:
                fx_api = workspace.get(program_id)
                fx_ctx = _chained_fixup_context(workspace, program_id, fx_api, fx_api.getCurrentProgram(), mirror)
                try:
                    fx_res = _address(fx_api, resolved_text)
                except Exception:
                    fx_res = None
                raw_fb = _try_raw_file_fallback(workspace, program_id, fx_api, fx_res, len(data), prefer_original=True) if fx_res is not None else None
                ann = _annotate_chained_fixups(fx_ctx, start_va, (raw_fb[: len(data)] + data[len(raw_fb) :]) if raw_fb else data)
                result.update({**ann, **({"fixup_source": "raw_file_bytes"} if raw_fb else {})})
            except Exception:
                result.update({"fixup_format": None, "resolved_fixups": []})
        if relocation_overlay is not None or evidence_run_id:
            from .. import evidence_store

            slots: list[dict[str, Any]] = []
            if (ov_start := _parse_addr_offset(resolved_text)) is not None:
                if relocation_overlay is not None:
                    slots = evidence_store.overlay_slots_in_range(
                        evidence_store.normalize_overlay(relocation_overlay), ov_start, len(data), evidence_level="observed_partial"
                    )
                if evidence_run_id:
                    if (run := evidence_store.get_evidence_run(program_id, evidence_run_id)) is None:
                        result["overlay_warning"] = "未找到 evidence_run_id 对应的证据记录"
                    else:
                        seen = {s["slot_va"] for s in slots}
                        slots.extend(
                            s for s in evidence_store.overlay_slots_in_range(
                                run.relocation_overlay, ov_start, len(data), evidence_level=run.evidence_level
                            ) if s["slot_va"] not in seen
                        )
                        slots.sort(key=lambda s: s["slot_va"])
            result["overlay_slots"] = slots
        if used_fallback:
            result.update({
                "source": "raw_file_fallback",
                "warning": "Ghidra 内存读取失败（未初始化或不可访问），已从程序原始文件偏移回退读取字节，可能与运行时或重定位后内存内容存在差异",
            })
        if interpret:
            comp = len(data) - (len(data) % unit_size)
            result.update({
                "ascii": "".join(chr(v) if 32 <= v < 127 else "." for v in data),
                "unit_size": unit_size, "byte_order": byte_order,
                "unsigned_values": [int.from_bytes(data[o : o + unit_size], byte_order) for o in range(0, comp, unit_size)],
                "trailing_hex": data[comp:].hex(),
            })
        return result

    def _memory_read_can_bypass_busy(bound_args: dict[str, Any]) -> bool:
        if bool(bound_args.get("resolve_fixups", False)):
            return False
        pid = bound_args.get("program_id")
        if not (isinstance(pid, str) and callable(chk := getattr(workspace, "has_existing_memory_mirror", None)) and bool(chk(pid))):
            return False
        if not callable(get_mir := getattr(workspace, "get_existing_memory_mirror", None)):
            return False
        if bound_args.get("unit_size", 8) not in {1, 2, 4, 8} or bound_args.get("byte_order", "little") not in {"little", "big"}:
            return False
        addr, length = bound_args.get("address"), bound_args.get("length", 64)
        max_len = 4096 if bool(bound_args.get("interpret", False)) else 1_048_576
        return (
            (mir := get_mir(pid)) is not None
            and isinstance(addr, str)
            and not isinstance(length, bool)
            and isinstance(length, int)
            and 1 <= length <= max_len
            and memory_cache.read_bytes_from_mirror(mir, addr, length) is not None
        )

    memory_read._can_bypass_program_busy = _memory_read_can_bypass_busy  # type: ignore[attr-defined]

    def functions_list(
        program_id: str, offset: int = 0, limit: int = 100, contains: str | None = None,
        start_address: str | None = None, end_address: str | None = None,
        start: str | None = None, end: str | None = None,
    ) -> list[dict[str, object]] | dict[str, object]:
        if offset < 0:
            raise ToolInputError("offset 不得小于 0")
        if not 1 <= limit <= 1000:
            raise ToolInputError("limit 必须在 1 到 1000 之间")
        eff_start = start_address if start_address is not None else start
        eff_end = end_address if end_address is not None else end
        start_int = _parse_addr_offset(eff_start) if eff_start is not None else None
        if eff_start is not None and start_int is None:
            value = eff_start
            raise ToolInputError(f"无法解析起始地址：{value}")
        end_int = _parse_addr_offset(eff_end) if eff_end is not None else None
        if eff_end is not None and end_int is None:
            value = eff_end
            raise ToolInputError(f"无法解析结束地址：{value}")
        if start_int is not None and end_int is not None and start_int > end_int:
            raise ToolInputError("start_address 不得大于 end_address")

        from ..server import in_busy_bypass

        if start_int is not None or end_int is not None:
            if in_busy_bypass() or _is_program_busy(workspace, program_id):
                if (cat := _call(workspace, "load_seed_catalog", program_id)) is not None:
                    raw_items, _ = cat.query(pattern=contains, offset=0, limit=1_000_000)
                    filt = [
                        fn for fn in raw_items
                        if (end_int is None or fn.entry <= end_int)
                        and (start_int is None or (fn.end if fn.end is not None else fn.entry) >= start_int)
                    ]
                    return _seed_catalog_response(filt[offset : offset + limit], len(filt))
                if (db_busy := existing_ready_index(workspace, program_id, domain="functions")) is not None:
                    return [
                        r for r in query_functions(db_busy, offset=0, limit=100_000, contains=contains)
                        if (ep := _parse_addr_offset(r.get("entry_point"))) is not None
                        and (start_int is None or ep >= start_int) and (end_int is None or ep <= end_int)
                    ][offset : offset + limit]
                return []

            api = workspace.get(program_id)
            fm = api.getCurrentProgram().getFunctionManager()

            def _iter_range():
                seen: set[str] = set()
                if (s_addr := _address(api, eff_start) if eff_start is not None else None) is not None:
                    if (c := _call(api, "getFunctionContaining", s_addr)) is not None and _fn_intersects_range(c, start_int, end_int):
                        seen.add(str(c.getEntryPoint()))
                        yield c
                    try:
                        it = fm.getFunctions(s_addr, True)
                    except TypeError:
                        it = fm.getFunctions(True)
                else:
                    it = fm.getFunctions(True)
                for fn in it:
                    if (ep := str(fn.getEntryPoint())) in seen:
                        continue
                    if end_int is not None and (ev := _parse_addr_offset(fn.getEntryPoint())) is not None and ev > end_int and not _fn_intersects_range(fn, start_int, end_int):
                        break
                    if _fn_intersects_range(fn, start_int, end_int):
                        seen.add(ep)
                        yield fn

            matched = (fn for fn in _iter_range() if contains is None or contains in str(fn.getName()))
            return [_function_json(fn) for fn in islice(matched, offset, offset + limit)]

        db_path = existing_ready_index(workspace, program_id, domain="functions")
        if db_path is None:
            if in_busy_bypass() or _is_program_busy(workspace, program_id):
                if (cat := _call(workspace, "load_seed_catalog", program_id)) is not None:
                    return _seed_catalog_response(*cat.query(pattern=contains, offset=offset, limit=limit))
                return []
            db_path = ensure_search_index(workspace, program_id, domain="functions")
        if db_path is not None:
            rows = query_functions(db_path, offset=offset, limit=limit, contains=contains)
            if missing := [r for r in rows if not r.get("signature")]:
                if in_busy_bypass():
                    for r in missing:
                        r["signature"] = ""
                else:
                    try:
                        api = workspace.get(program_id)
                        fm = api.getCurrentProgram().getFunctionManager()
                        for r in missing:
                            addr = api.toAddr(str(r["entry_point"]))
                            fn = fm.getFunctionAt(addr) if addr is not None else None
                            r["signature"] = str(fn.getSignature()) if fn is not None else f"undefined {r['name']}()"
                    except Exception:
                        for r in missing:
                            r["signature"] = f"undefined {r['name']}()"
            return rows

        if callable(loader := getattr(workspace, "cached_artifact", None)):
            entries = loader(
                program_id, "functions_index",
                lambda: tuple((str((r := _function_json(fn))["name"]), r) for fn in workspace.get(program_id).getCurrentProgram().getFunctionManager().getFunctions(True)),
            )
            return [r for _, r in entries[offset : offset + limit]] if contains is None else list(islice((r for n, r in entries if contains in n), offset, offset + limit))

        fns = workspace.get(program_id).getCurrentProgram().getFunctionManager().getFunctions(True)
        return [_function_json(fn) for fn in islice((fn for fn in fns if contains is None or contains in str(fn.getName())), offset, offset + limit)]

    functions_list._can_bypass_program_busy = lambda args: isinstance(pid := args.get("program_id"), str) and (  # type: ignore[attr-defined]
        existing_ready_index(workspace, pid, domain="functions") is not None or _call(workspace, "load_seed_catalog", pid) is not None
    )

    def _lookup_enclosing_unassigned_context(
        program_id: str, program: Any, api: Any, resolved: Any
    ) -> dict[str, object]:
        addr_int = _parse_addr_offset(resolved)
        if addr_int is None:
            return {}
        extra: dict[str, object] = {}
        seed_entry_int: int | None = None
        seed_end_int: int | None = None
        if (catalog := _call(workspace, "load_seed_catalog", program_id)) is not None:
            if (seed := _call(catalog, "lookup_enclosing", addr_int)) is not None:
                seed_entry_int = int(seed.entry)
                raw_end = getattr(seed, "end", None)
                seed_end_int = int(raw_end) if raw_end is not None else None
                extra["enclosing_seed"] = {
                    "name": str(getattr(seed, "name", "") or f"FUN_{seed_entry_int:x}"),
                    "entry_point": f"0x{seed_entry_int:x}",
                    "end": f"0x{seed_end_int:x}" if seed_end_int is not None else None,
                    "source": str(getattr(seed, "source", "") or "seed_catalog"),
                    "offset_from_entry": addr_int - seed_entry_int,
                }
        if (fm := _call(program, "getFunctionManager")) is not None:
            cand_fn = None
            if (rev_it := _call(fm, "getFunctions", resolved, False)) is not None:
                try:
                    cand_fn = next(islice(rev_it, 1), None)
                except TypeError:
                    cand_fn = None
            elif (fwd_it := _call(fm, "getFunctions", True)) is not None:
                try:
                    bounded_fwd = list(islice(fwd_it, 4096))
                except TypeError:
                    bounded_fwd = []
                for item in bounded_fwd:
                    ep_off = _parse_addr_offset(_call(item, "getEntryPoint"))
                    if ep_off is not None and ep_off <= addr_int:
                        cand_fn = item
                    elif ep_off is not None and ep_off > addr_int:
                        break
            if cand_fn is not None:
                body = _call(cand_fn, "getBody")
                entry_off = _parse_addr_offset(_call(cand_fn, "getEntryPoint"))
                min_off = _parse_addr_offset(_call(body, "getMinAddress")) if body is not None else None
                if min_off is None:
                    min_off = entry_off
                max_off = _parse_addr_offset(_call(body, "getMaxAddress")) if body is not None else None
                if min_off is not None and max_off is not None and min_off <= addr_int <= max_off:
                    base_off = entry_off if entry_off is not None else min_off
                    extra["enclosing_function_span"] = {
                        **_function_json(cand_fn),
                        "min_address": f"0x{min_off:x}",
                        "max_address": f"0x{max_off:x}",
                        "offset_from_entry": addr_int - base_off,
                        "span_source": "ghidra_body_minmax",
                    }
            if "enclosing_function_span" not in extra and seed_entry_int is not None:
                seed_addr = _call(api, "toAddr", f"0x{seed_entry_int:x}") or _call(api, "toAddr", f"{seed_entry_int:x}")
                seed_fn = (
                    (_call(fm, "getFunctionAt", seed_addr) or _call(fm, "getFunctionContaining", seed_addr))
                    if seed_addr is not None
                    else None
                )
                if seed_fn is not None:
                    eff_max = (
                        (seed_end_int - 1)
                        if (seed_end_int is not None and seed_end_int > seed_entry_int)
                        else addr_int
                    )
                    extra["enclosing_function_span"] = {
                        **_function_json(seed_fn),
                        "min_address": f"0x{seed_entry_int:x}",
                        "max_address": f"0x{eff_max:x}",
                        "offset_from_entry": addr_int - seed_entry_int,
                        "span_source": "seed_catalog",
                    }
        return extra

    def function_get(program_id: str, address: str) -> dict[str, object]:
        api = workspace.get(program_id)
        program = _call(api, "getCurrentProgram")
        resolved = _address(api, address)
        fn = api.getFunctionContaining(resolved)
        if fn is None:
            mem_info = classify_memory_address(program, resolved)
            cls = mem_info.get("classification") if isinstance(mem_info, dict) else None
            if cls == "unmapped_address":
                res_kind, reason = "unmapped", "unmapped_address"
            elif cls == "uninitialized_block":
                res_kind, reason = "uninitialized", "uninitialized_memory_block"
            elif cls == "non_executable_block":
                res_kind, reason = "non_executable", "non_executable_memory_block"
            else:
                res_kind, reason = "unassigned", "address_not_in_ghidra_function_body"
            payload: dict[str, object] = {
                "requested_address": str(resolved),
                "resolution": res_kind,
                "function": None,
                "reason": reason,
            }
            if mem_info is not None:
                payload["memory"] = mem_info
            if res_kind == "unassigned":
                payload.update(_lookup_enclosing_unassigned_context(program_id, program, api, resolved))
            return payload

        req_off = _parse_addr_offset(resolved)
        entry_obj = _call(fn, "getEntryPoint")
        entry_off = _parse_addr_offset(entry_obj)
        if req_off is not None and entry_off is not None and req_off >= entry_off:
            offset_from_entry: int | None = req_off - entry_off
        else:
            span = _addr_span(resolved, entry_obj) if entry_obj is not None else None
            offset_from_entry = span if (span is not None and span >= 0) else None
        symbol_source = _detect_symbol_source(program, fn)
        prev_ins, is_call_ret = _prev_instruction_context(
            program, resolved, req_off, offset_from_entry
        )
        result: dict[str, object] = {
            "requested_address": str(resolved),
            "resolution": "contained",
            "function": _function_json(fn),
            "reason": None,
            "offset_from_entry": offset_from_entry,
            "symbol_source": symbol_source,
            "prev_instruction": prev_ins,
            "is_call_return_site": is_call_ret,
        }
        if symbol_source == "auto_generated":
            space_obj = _call(resolved, "getAddressSpace")
            space_name = str(_call(space_obj, "getName", default="") or "").lower() or None
            result["nearest_preceding_export"] = _nearest_preceding_export(
                workspace, program_id, program, req_off, space_name
            )
        return result

    def disassemble_range(
        program_id: str,
        address: str | int | None = None,
        length: int | str | None = None,
        max_instructions: int | None = None,
        start: str | int | None = None,
        end: str | int | None = None,
        length_bytes: int | None = None,
        filter_pattern: str | None = None,
        context_lines: int = 2,
        extract: dict | None = None,
        start_address: str | int | None = None,
        end_address: str | int | None = None,
        count: int | None = None,
        timeout_seconds: float | None = None,
    ) -> dict[str, object]:
        if timeout_seconds is not None and (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not (0.0 < float(timeout_seconds) <= 300.0)
        ):
            raise ToolInputError("timeout_seconds 必须是 (0, 300] 之间的数值")
        extract_spec = _normalize_extract(extract)
        has_filter = filter_pattern is not None and bool(str(filter_pattern).strip())
        selective = has_filter or extract_spec is not None
        max_len = _DISASM_FILTERED_MAX_LENGTH if selective else _DISASM_UNFILTERED_MAX_LENGTH

        start_vals = [v for v in (address, start, start_address) if v is not None]
        if not start_vals:
            raise ToolInputError("必须提供 address、start 或 start_address")
        target = start_vals[0]
        if isinstance(target, str) and not target.strip():
            raise ToolInputError("必须提供 address、start 或 start_address")

        if end is not None and end_address is not None and str(end).strip() != str(end_address).strip():
            raise ToolInputError("end 与 end_address 不能同时提供且值不同")
        eff_end = end if end is not None else end_address

        if max_instructions is not None and count is not None and max_instructions != count:
            raise ToolInputError("max_instructions 与 count 不能同时提供且值不同")
        eff_req_max = max_instructions if max_instructions is not None else count
        if eff_req_max is not None and not _in_int_range(eff_req_max, 1, 4096):
            raise ToolInputError("max_instructions 必须在 1 到 4096 之间")

        if not _in_int_range(context_lines, 0, 10):
            raise ToolInputError("context_lines 必须在 0 到 10 之间")
        if isinstance(length, int) and not isinstance(length, bool) and length_bytes is not None and length != length_bytes:
            raise ToolInputError("length 与 length_bytes 不能同时提供且值不同")

        api = workspace.get(program_id)
        resolved = _address(api, target)
        start_off = _parse_addr_offset(resolved)
        resolved_length: Any = length

        def _count_budget(n: int) -> int:
            return min(max_len, max(64, n * 16))

        if isinstance(length, str):
            raw_len = length.strip()
            if raw_len.lower().startswith("0x"):
                try:
                    parsed_hex = int(raw_len, 16)
                except ValueError as exc:
                    raise ToolInputError("length 必须为正整数或有效的十六进制结束地址") from exc
                if eff_end is None and start_off is not None:
                    if parsed_hex > start_off:
                        resolved_length = parsed_hex - start_off
                    elif parsed_hex == start_off:
                        if eff_req_max is not None:
                            resolved_length = _count_budget(eff_req_max)
                        else:
                            raise ToolInputError("end 必须大于 start")
                    else:
                        resolved_length = parsed_hex
                else:
                    resolved_length = parsed_hex
            elif raw_len.isdigit():
                resolved_length = int(raw_len)
            elif eff_end is None and raw_len:
                try:
                    end_obj = _address(api, raw_len)
                except ToolInputError:
                    end_obj = None
                if end_obj is not None and (span := _addr_span(end_obj, resolved)) is not None:
                    if span > 0:
                        resolved_length = span
                    elif span == 0 and eff_req_max is not None:
                        resolved_length = _count_budget(eff_req_max)
                    elif span == 0:
                        raise ToolInputError("end 必须大于 start")

        if isinstance(resolved_length, int) and not isinstance(resolved_length, bool):
            if eff_end is None and length_bytes is None and start_off is not None:
                if resolved_length == start_off and resolved_length > max_len:
                    if eff_req_max is not None:
                        resolved_length = _count_budget(eff_req_max)
                    else:
                        raise ToolInputError("end 必须大于 start")
                elif (
                    resolved_length > start_off
                    and 0 < (resolved_length - start_off) <= max_len
                    and (
                        start_off > max_len
                        or (isinstance(target, int) and not isinstance(target, bool) and start_off >= 0x1000)
                    )
                ):
                    resolved_length = resolved_length - start_off

        if resolved_length is not None and length_bytes is not None and resolved_length != length_bytes:
            raise ToolInputError("length 与 length_bytes 不能同时提供且值不同")
        if resolved_length is not None or length_bytes is not None:
            eff_len = resolved_length if resolved_length is not None else length_bytes
        elif eff_end is not None:
            span = _addr_span(_address(api, eff_end), resolved)
            if span == 0 and eff_req_max is not None:
                eff_len = _count_budget(eff_req_max)
            elif span is None or span <= 0:
                raise ToolInputError("end 必须大于 start")
            else:
                eff_len = span
        elif eff_req_max is not None:
            eff_len = _count_budget(eff_req_max)
        else:
            eff_len = 64

        if not _in_int_range(eff_len, 1, max_len):
            if selective:
                raise ToolInputError("length 必须在 1 到 131072 之间（已提供 filter_pattern/extract）")
            raise ToolInputError("length 必须在 1 到 65536 之间（未过滤）；提供 filter_pattern 或 extract 时最大 131072")
        if eff_req_max is None:
            eff_max = max(64, min(4096, eff_len)) if eff_len <= _DISASM_LEGACY_MAX_LENGTH else _DISASM_LARGE_DEFAULT_MAX_INSTRUCTIONS
        else:
            eff_max = eff_req_max

        program = api.getCurrentProgram()
        listing = _call(program, "getListing")
        get_ins_at = getattr(listing, "getInstructionAt", None)
        mem_info = classify_memory_address(program, resolved)
        mem_cls = mem_info.get("classification") if isinstance(mem_info, dict) else None
        if mem_cls in {"unmapped_address", "uninitialized_block"} and (
            not callable(get_ins_at) or _call(listing, "getInstructionAt", resolved) is None
        ):
            early_stop = "unmapped_address" if mem_cls == "unmapped_address" else "uninitialized_memory"
            if mem_cls == "unmapped_address":
                early_hint = str(
                    mem_info.get("hint")
                    or "起始地址位于未映射内存区域，无法反汇编；请核对程序有效内存段范围。"
                )
            else:
                bname = mem_info.get("block_name") or "uninitialized"
                early_hint = f"起始地址位于未初始化或不可访问内存段（{bname}），无法反汇编。"
            return {
                "requested_address": str(resolved),
                "length": eff_len,
                "length_bytes": eff_len,
                "max_instructions": eff_max,
                "bytes_disassembled": 0,
                "count": 0,
                "instruction_count": 0,
                "complete": False,
                "truncated": False,
                "stop_reason": early_stop,
                "stopped_reason": early_stop,
                "next_address": None,
                "chunks": 0,
                "memory": mem_info,
                "hint": early_hint,
                "instructions": [],
            }
        start_block = _call(_call(program, "getMemory"), "getBlock", resolved)
        block_start_off = _parse_addr_offset(_call(start_block, "getStart")) if start_block is not None else None
        block_end_off = _parse_addr_offset(_call(start_block, "getEnd")) if start_block is not None else None
        fast_block_bounds = (
            start_block is not None
            and start_off is not None
            and block_start_off is not None
            and block_end_off is not None
        )
        has_cursor_add = callable(getattr(resolved, "add", None))
        cursor_cache: list[Any] = [resolved, 0]  # [last_addr_obj, last_consumed]

        def _cursor_at_consumed(byte_off: int) -> Any | None:
            if byte_off == 0:
                return resolved
            if byte_off == cursor_cache[1]:
                return cursor_cache[0]
            if not has_cursor_add:
                return None
            base_obj, base_off = cursor_cache[0], cursor_cache[1]
            delta = byte_off - base_off
            if delta >= 0 and callable(step_add := getattr(base_obj, "add", None)):
                try:
                    nxt = step_add(delta)
                    cursor_cache[0], cursor_cache[1] = nxt, byte_off
                    return nxt
                except Exception:
                    return None
            try:
                return resolved.add(byte_off)
            except Exception:
                return None

        local_dl = (monotonic() + float(timeout_seconds)) if timeout_seconds is not None else None
        sb_dl, sb_cancelled = _sandbox_budget_state()
        deadlines = [d for d in (local_dl, sb_dl) if d is not None]
        deadline = min(deadlines) if deadlines else None

        regex: re.Pattern[str] | None = None
        if has_filter:
            pat = str(filter_pattern)
            try:
                regex = re.compile(pat, re.IGNORECASE)
            except re.error:
                regex = re.compile(re.escape(pat), re.IGNORECASE)

        ins_iter: Any = None
        used_listing_iter = False
        peek_ins: Any = None
        peek_off: int | None = None
        if listing is not None and start_off is not None and callable(get_ins_iter := getattr(listing, "getInstructions", None)):
            try:
                raw_iter = get_ins_iter(resolved, True)
                if raw_iter is not None:
                    ins_iter = iter(raw_iter)
                    used_listing_iter = True
            except Exception:
                ins_iter = None
                used_listing_iter = False

        pseudo: Any = None
        consumed, total_scanned, stop_reason = 0, 0, None
        timed_out = False
        scan_limit = eff_len if selective else eff_max
        instructions: list[dict[str, object]] = []

        ext_wanted, ext_window, ext_max = extract_spec if extract_spec is not None else (frozenset(), 0, 0)
        ctx_radius = max(ext_window if extract_spec is not None else 0, context_lines if has_filter else 0)
        recent: deque[tuple[int, tuple[Any, str, int, int, str | None, str | None]]] = deque(maxlen=ctx_radius + 1)
        kept_raw: dict[int, tuple[Any, str, int, int, str | None, str | None]] = {}
        ext_match_idx: list[int] = []
        ext_capped = False
        ext_keep: set[int] = set()
        filter_matched_count = 0
        filter_keep: set[int] = set()
        filter_overflowed = False
        pending_ext_until = -1
        pending_flt_until = -1

        def _serialize_raw(entry: tuple[Any, str, int, int, str | None, str | None]) -> dict[str, object]:
            ins_obj, src, ins_len_v, end_c, mn_v, txt_v = entry
            ra = _call(ins_obj, "getAddress")
            addr_s = str(ra) if ra is not None else str(_cursor_at_consumed(end_c - ins_len_v) or resolved)
            rb = _call(ins_obj, "getBytes")
            return {
                "address": addr_s,
                "length": ins_len_v,
                "bytes": unsigned_bytes(rb).hex() if rb is not None else "",
                "mnemonic": mn_v if mn_v is not None else str(_call(ins_obj, "getMnemonicString", default="") or ""),
                "text": txt_v if txt_v is not None else str(ins_obj),
                "flow_type": str(_call(ins_obj, "getFlowType", default="") or ""),
                "source": src,
            }

        if sb_cancelled:
            stop_reason = "timeout" if (deadline is not None and monotonic() >= deadline) else "cancelled"
            timed_out = True

        while not timed_out and consumed < eff_len and total_scanned < scan_limit:
            if (total_scanned & 63) == 0 and total_scanned > 0:
                _, cur_cancelled = _sandbox_budget_state()
                if cur_cancelled or (deadline is not None and monotonic() >= deadline):
                    stop_reason = "timeout" if (deadline is not None and monotonic() >= deadline) else "cancelled"
                    timed_out = True
                    break
            cur_off = (start_off + consumed) if start_off is not None else None
            if fast_block_bounds and cur_off is not None:
                if cur_off < block_start_off or cur_off > block_end_off:
                    stop_reason = "end_of_block"
                    break
            elif start_block is not None:
                cur_obj = _cursor_at_consumed(consumed)
                if cur_obj is None or not _call(start_block, "contains", cur_obj, default=True):
                    stop_reason = "end_of_block"
                    break

            ins: Any = None
            source = "listing"
            if used_listing_iter and cur_off is not None:
                while peek_ins is None and ins_iter is not None:
                    nxt_ins = next(ins_iter, None)
                    if nxt_ins is None:
                        ins_iter = None
                        break
                    nxt_off = _parse_addr_offset(_call(nxt_ins, "getAddress"))
                    if nxt_off is None or nxt_off < cur_off:
                        continue
                    peek_ins, peek_off = nxt_ins, nxt_off
                if peek_ins is not None and peek_off == cur_off:
                    ins, peek_ins, peek_off = peek_ins, None, None
            elif callable(get_ins_at):
                cur_obj = _cursor_at_consumed(consumed)
                ins = get_ins_at(cur_obj) if cur_obj is not None else None

            if ins is None:
                if pseudo is None:
                    try:
                        pseudo = _new_pseudo_disassembler(program)
                    except Exception:
                        stop_reason = "decode_failed"
                        break
                cur_obj = _cursor_at_consumed(consumed)
                ins, source = (_call(pseudo, "disassemble", cur_obj) if cur_obj is not None else None), "pseudo_disassembly"
            if ins is None:
                stop_reason = "decode_failed"
                break

            ins_len = max(1, int(rl)) if (rl := _call(ins, "getLength")) is not None else 1
            end_consumed = consumed + ins_len

            if not selective:
                instructions.append(_serialize_raw((ins, source, ins_len, end_consumed, None, None)))
            else:
                idx = total_scanned
                mn_val: str | None = None
                txt_val: str | None = None
                matched_ext = False
                if extract_spec is not None:
                    mn_val = str(_call(ins, "getMnemonicString", default="") or "")
                    if mn_val.strip().lower() in ext_wanted:
                        if len(ext_match_idx) >= ext_max:
                            ext_capped = True
                        else:
                            ext_match_idx.append(idx)
                            matched_ext = True
                matched_flt = False
                if has_filter and regex is not None:
                    txt_val = str(ins)
                    haystack = f"{txt_val} {mn_val}" if mn_val is not None else txt_val
                    if regex.search(haystack):
                        matched_flt = True
                        filter_matched_count += 1
                    elif mn_val is None and not txt_val:
                        mn_val = str(_call(ins, "getMnemonicString", default="") or "")
                        if regex.search(mn_val):
                            matched_flt = True
                            filter_matched_count += 1
                raw_entry = (ins, source, ins_len, end_consumed, mn_val, txt_val)
                recent.append((idx, raw_entry))
                if idx <= pending_ext_until:
                    kept_raw[idx] = raw_entry
                    ext_keep.add(idx)
                if idx <= pending_flt_until:
                    if len(filter_keep) <= eff_max:
                        kept_raw[idx] = raw_entry
                        filter_keep.add(idx)
                    else:
                        filter_overflowed = True
                if matched_ext:
                    lo = idx - ext_window
                    for j, ent in recent:
                        if j >= lo:
                            kept_raw[j] = ent
                            ext_keep.add(j)
                    pending_ext_until = max(pending_ext_until, idx + ext_window)
                if matched_flt:
                    if len(filter_keep) <= eff_max:
                        lo = idx - context_lines
                        for j, ent in recent:
                            if j >= lo:
                                kept_raw[j] = ent
                                filter_keep.add(j)
                        pending_flt_until = max(pending_flt_until, idx + context_lines)
                    else:
                        filter_overflowed = True

            consumed = end_consumed
            total_scanned += 1
            if not has_cursor_add:
                if consumed < eff_len:
                    stop_reason = "end_of_block"
                break
            if not used_listing_iter or not fast_block_bounds:
                if _cursor_at_consumed(consumed) is None:
                    stop_reason = "end_of_block"
                    break

        stop_reason = stop_reason or ("length_reached" if consumed >= eff_len else ("max_instructions" if total_scanned >= scan_limit else "end_of_block"))
        complete = stop_reason == "length_reached"
        truncated = timed_out or stop_reason == "max_instructions" or (consumed < eff_len and total_scanned >= scan_limit)
        end_cursor = _cursor_at_consumed(consumed) if (truncated or not complete) else None
        next_address = str(end_cursor) if end_cursor is not None else None
        filter_meta: dict[str, object] = {}
        extract_meta: dict[str, object] = {}

        if selective:
            materialized: dict[int, dict[str, object]] = {}

            def _mat(i: int) -> dict[str, object]:
                if (row := materialized.get(i)) is None:
                    row = _serialize_raw(kept_raw[i])
                    materialized[i] = row
                return row

            if extract_spec is not None:
                matches = []
                for idx in ext_match_idx:
                    win = range(max(0, idx - ext_window), min(total_scanned - 1, idx + ext_window) + 1)
                    it = _mat(idx)
                    matches.append({
                        "address": it.get("address"),
                        "mnemonic": it.get("mnemonic"),
                        "text": it.get("text"),
                        "context": [f"{_mat(i).get('address')}: {_mat(i).get('text')}" for i in win if i in kept_raw],
                    })
                extract_meta = {
                    "extract": {"mnemonics": sorted(ext_wanted), "window": ext_window, "max_matches": ext_max},
                    "matches": matches,
                    "match_count": len(matches),
                    "matches_truncated": ext_capped,
                    "total_instructions_scanned": total_scanned,
                }

            if has_filter:
                filter_meta = {
                    "filtered": True,
                    "filter_pattern": str(filter_pattern),
                    "context_lines": context_lines,
                    "matched_count": filter_matched_count,
                    "total_instructions_scanned": total_scanned,
                }
                sorted_idx = sorted(filter_keep)
                rows_truncated = filter_overflowed or len(sorted_idx) > eff_max
            else:
                sorted_idx = sorted(ext_keep)
                rows_truncated = len(sorted_idx) > eff_max

            if rows_truncated:
                truncated = True
                selected_idx = sorted_idx[:eff_max]
                if selected_idx:
                    last_end_c = kept_raw[selected_idx[-1]][3]
                    if (nxt_obj := _cursor_at_consumed(last_end_c)) is not None:
                        next_address = str(nxt_obj)
            else:
                selected_idx = sorted_idx
            instructions = [_mat(i) for i in selected_idx]
        else:
            rows_truncated = False

        hint = (
            "扫描达到时间预算或已被取消；已返回部分结果，可从 next_address 继续或缩小扫描范围。" if timed_out
            else ("返回行数已达 max_instructions 上限；收窄 filter_pattern/extract.mnemonics，或从 next_address 继续。" if rows_truncated
            else ('大范围反汇编建议使用 filter_pattern 或 extract={"mnemonics": ["bl", "blr"]}（最大 131072 字节），或使用 inspect(kind=\'call_sites\') 获取调用点。'
                  if not selective and (len(instructions) > _DISASM_HINT_THRESHOLD or truncated) else None))
        )
        return {
            "requested_address": str(resolved), "length": eff_len, "length_bytes": eff_len,
            "max_instructions": eff_max, "bytes_disassembled": consumed,
            "count": len(instructions), "instruction_count": len(instructions),
            "complete": complete, "truncated": truncated, "stop_reason": stop_reason,
            "stopped_reason": None if complete else stop_reason, "next_address": next_address,
            "chunks": max(1, -(-consumed // _DISASM_CHUNK_BYTES)) if consumed else 0,
            **({"timed_out": True} if timed_out else {}),
            **({"hint": hint} if hint else {}), **extract_meta, **filter_meta, "instructions": instructions,
        }

    for definition in (
        ToolDefinition(
            "memory_blocks_list",
            "列出程序的全部内存块及访问属性。\n\n输入输出与副作用：输入程序会话标识；返回块名、地址范围、大小和读写执行属性；只读。\n\n何时使用：判断代码与数据布局或选择读取范围时调用；读取实际字节时改用 memory_read。\n",
            memory_blocks_list,
        ),
        ToolDefinition(
            "memory_read",
            "从程序内存读取有界字节序列。\n\n输入输出与副作用：输入程序会话标识、地址和长度；默认返回十六进制字节；可选解释最多 4096 字节为 ASCII 和指定字节序的 1/2/4/8 字节无符号值；可选 resolve_fixups=true 时对 Mach-O chained fixups（LC_DYLD_CHAINED_FIXUPS）的 8 字节指针槽附加 resolved_fixups（slot/raw/kind/target，rebase 解码为真实 VA，bind 给出 ordinal），原始 hex 字节保持不变；只读，原始读取最多 1 MiB。\n\n何时使用：需要原始字节、字符串线索、整数或指针候选时调用；只需查看内存布局时改用 memory_blocks_list，机器指令用 instructions_list。\n",
            memory_read,
        ),
        ToolDefinition(
            "disassemble_range",
            '只读反汇编指定地址起连续字节范围的机器指令（即使地址不在任何 Ghidra 函数或未建立指令单元也可反汇编）。\n\n输入输出与副作用：输入程序会话标识、起始地址（或 start/end 别名）、length/length_bytes（默认 64；未过滤最大 65536 字节，提供 filter_pattern 或 extract 时最大 131072 字节，内部按 16 KiB 分块扫描）与可选 max_instructions（length≤16384 时默认 max(64, min(4096, length))，更大范围默认 2000，最大 4096 条；超限时返回 truncated、next_address 与 hint）；可选 filter_pattern（正则，配合 context_lines）与 extract={"mnemonics": ["bl","blr","adrp"], "window": 2, "max_matches": 200}（按小写助记符精确匹配，返回 matches 及 window 行上下文）；优先读取既有 Listing 指令，对未定义/OLLVM 平坦化孤立代码块使用只读 PseudoDisassembler 即时解码，不修改程序数据库也无需写锁；返回每条指令的地址、长度、原始字节、助记符、文本、流类型与来源，以及显式 complete、truncated、stop_reason 与 next_address。\n\n何时使用：在 ghidra_exec 或分析 OLLVM 孤立基本块、未定义函数区域、shellcode 或间接跳转目标时直接查看指令；查看已定义函数内指令分页改用 instructions_list。\n',
            disassemble_range,
            annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
        ),
        ToolDefinition(
            "functions_list",
            "按地址顺序分页列出已定义函数，并可按名称片段与地址范围（start_address/end_address 或 start/end）过滤。\n\n输入输出与副作用：输入程序会话标识、偏移、数量、可选名称片段与可选起止地址范围；返回名称、入口、签名及外部或 thunk 属性；只读。\n\n何时使用：浏览函数集合或寻找候选目标时调用；已知函数内地址并需单项详情时改用 function_get；若候选函数过多需要按逆向目标快速排序且服务端启用了分诊插件，可配合 triage_rank_functions。\n",
            functions_list,
        ),
        ToolDefinition(
            "function_get",
            "读取包含指定地址的函数详情。\n\n输入输出与副作用：输入程序会话标识和地址；返回 contained 或 unassigned 解析状态，命中时包含函数详情，未命中时明确说明地址不在 Ghidra Function body；只读。\n\n何时使用：已知地址并需要所属函数时调用；需要遍历或分页发现函数时改用 functions_list。\n",
            function_get,
            contract_version=2,
        ),
    ):
        registry.register(definition)
