"""内存与函数的只读导航工具。"""

from itertools import islice
from pathlib import Path, PurePosixPath
import re
import struct
import sys
from typing import Any

from mcp.types import ToolAnnotations

from .. import memory_cache
from ..analysis_jobs import ProgramBusyError
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from ..search_index import (
    ensure_search_index,
    existing_ready_index,
    query_functions,
)


from ghidra_mcp.tools._address import ToolInputError


def unsigned_bytes(data: Any) -> bytes:
    """把 Java byte[]（支持 buffer protocol）或整数序列零循环转为无符号 bytes。"""

    if isinstance(data, bytes):
        return data
    if isinstance(data, bytearray):
        return bytes(data)
    try:
        return memoryview(data).cast("B").tobytes()
    except TypeError:
        return bytes((int(value) & 0xFF) for value in data)


_HEX_OFFSET_RE = re.compile(r"^(?:0[xX])?[0-9a-fA-F]+$")


def _parse_addr_offset(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    get_offset = getattr(value, "getOffset", None)
    if callable(get_offset):
        try:
            off = int(get_offset())
            return off if off >= 0 else None
        except Exception:
            pass
    text = str(value).strip()
    if not text:
        return None
    if "::" in text:
        text = text.rsplit("::", 1)[-1].strip()
    elif ":" in text:
        text = text.rsplit(":", 1)[-1].strip()
    if text.lower().startswith("0x"):
        text = text[2:]
    if not text:
        return None
    try:
        off = int(text, 16)
        return off if off >= 0 else None
    except ValueError:
        return None


def _is_memory_access_error(exc: BaseException) -> bool:
    for cls in type(exc).__mro__:
        if "MemoryAccessException" in cls.__name__:
            return True
    return False


def _program_source_member(workspace: Any, program_id: str) -> str:
    source_of = getattr(workspace, "source_of", None)
    if not callable(source_of):
        return ""
    try:
        source = source_of(program_id)
    except Exception:
        return ""
    if isinstance(source, dict):
        raw_member = source.get("member")
        if isinstance(raw_member, str) and raw_member.strip():
            return raw_member.strip()
    return ""


def _resolve_raw_program_file(workspace: Any, program_id: str, program: Any) -> Path | None:
    source_of = getattr(workspace, "source_of", None)
    store = getattr(workspace, "file_store", None) or getattr(workspace, "_file_store", None)
    if callable(source_of) and store is not None:
        try:
            source = source_of(program_id)
        except Exception:
            source = None
        if isinstance(source, dict) and source.get("file_id"):
            blob_path_fn = getattr(store, "blob_path", None)
            raw_member = source.get("member")
            member_text = str(raw_member).strip() if isinstance(raw_member, str) else ""
            if not member_text:
                if callable(blob_path_fn):
                    try:
                        candidate = Path(blob_path_fn(str(source["file_id"])))
                        if candidate.is_file():
                            return candidate
                    except Exception:
                        pass
            else:
                # Archive member (IPA/APK/ZIP): never return parent archive container bytes;
                # resolve extracted member blob if still present in FileStore.
                find_extracted = getattr(store, "find_extracted", None)
                if callable(find_extracted) and callable(blob_path_fn):
                    try:
                        extracted = find_extracted(str(source["file_id"]), member_text)
                        ext_fid = getattr(extracted, "file_id", None) if extracted is not None else None
                        if ext_fid:
                            candidate = Path(blob_path_fn(str(ext_fid)))
                            if candidate.is_file():
                                return candidate
                    except Exception:
                        pass
    if program is not None:
        get_exec = getattr(program, "getExecutablePath", None)
        if callable(get_exec):
            try:
                exec_path = get_exec()
                if exec_path:
                    candidate = Path(str(exec_path))
                    if candidate.is_file():
                        return candidate
            except Exception:
                pass
    return None


def _read_from_ghidra_file_bytes(
    file_bytes_obj: Any,
    file_offset: int,
    length: int,
    *,
    prefer_original: bool = False,
) -> bytes | None:
    fb = file_bytes_obj
    if fb is None or file_offset < 0 or length <= 0:
        return None
    is_present = getattr(fb, "isPresent", None)
    if callable(is_present):
        try:
            if not is_present():
                return None
            fb = fb.get()
        except Exception:
            return None
    if fb is None:
        return None
    wanted = length
    get_size = getattr(fb, "getSize", None)
    if callable(get_size):
        try:
            fb_size = int(get_size())
            if fb_size <= 0 or file_offset >= fb_size:
                return None
            wanted = min(length, fb_size - file_offset)
        except Exception:
            wanted = length
    if wanted <= 0:
        return None

    use_jarray = False
    jpype_mod = sys.modules.get("jpype")
    if jpype_mod is not None:
        try:
            if jpype_mod.isJVMStarted() and isinstance(fb, jpype_mod.JObject):
                use_jarray = True
        except Exception:
            use_jarray = False

    methods = (
        ("getOriginalBytes", "getModifiedBytes")
        if prefer_original
        else ("getModifiedBytes", "getOriginalBytes")
    )
    for method_name in methods:
        reader = getattr(fb, method_name, None)
        if not callable(reader):
            continue
        try:
            if use_jarray:
                jbuf = jpype_mod.JArray(jpype_mod.JByte)(wanted)  # type: ignore[union-attr]
                count = int(reader(file_offset, jbuf))
                if count > 0:
                    return unsigned_bytes(jbuf)[:count]
            else:
                buf = bytearray(wanted)
                count = reader(file_offset, buf)
                if isinstance(count, (bytes, bytearray)):
                    raw = bytes(count[:wanted])
                    if raw:
                        return raw
                elif isinstance(count, int) and count > 0:
                    return bytes(buf[:count])
        except Exception:
            continue
    return None


def _ordered_ghidra_file_bytes(memory: Any, member_name: str) -> list[Any]:
    if memory is None:
        return []
    get_all_fb = getattr(memory, "getAllFileBytes", None)
    if not callable(get_all_fb):
        return []
    try:
        all_fb = list(get_all_fb())
    except Exception:
        return []
    if not all_fb or not member_name or len(all_fb) <= 1:
        return all_fb
    member_norm = member_name.strip().lstrip("/")
    member_base = PurePosixPath(member_norm).name
    preferred: list[Any] = []
    others: list[Any] = []
    for fb in all_fb:
        fb_name = ""
        get_fn = getattr(fb, "getFilename", None)
        if callable(get_fn):
            try:
                fb_name = str(get_fn() or "").strip()
            except Exception:
                fb_name = ""
        fb_norm = fb_name.lstrip("/")
        if fb_norm and (
            fb_norm == member_norm
            or fb_norm.endswith(f"/{member_norm}")
            or PurePosixPath(fb_norm).name == member_base
        ):
            preferred.append(fb)
        else:
            others.append(fb)
    return preferred + others


def _map_va_in_container_file_bytes(fb: Any, program: Any, addr_off: int) -> int | None:
    """Map virtual address ``addr_off`` to raw file offset using Mach-O / ELF segment headers in ``fb``."""

    head = _read_from_ghidra_file_bytes(fb, 0, 16384, prefer_original=True)
    if not head or len(head) < 32:
        return None
    image_base_off: int | None = None
    if program is not None:
        get_base = getattr(program, "getImageBase", None)
        if callable(get_base):
            try:
                image_base_off = _parse_addr_offset(get_base())
            except Exception:
                image_base_off = None

    magic_le = struct.unpack_from("<I", head, 0)[0]
    # Mach-O 64-bit / 32-bit (little-endian & big-endian)
    if magic_le in (0xFEEDFACF, 0xFEEDFACE, 0xCFFAEDFE, 0xCEFAEDFE):
        is_64 = magic_le in (0xFEEDFACF, 0xCFFAEDFE)
        endian = "<" if magic_le in (0xFEEDFACF, 0xFEEDFACE) else ">"
        hdr_size = 32 if is_64 else 28
        if len(head) < hdr_size:
            return None
        ncmds, sizeofcmds = struct.unpack_from(f"{endian}II", head, 16)
        total_need = hdr_size + int(sizeofcmds)
        if total_need > len(head) and total_need <= 262_144:
            full_head = _read_from_ghidra_file_bytes(fb, 0, total_need, prefer_original=True)
            if full_head and len(full_head) >= hdr_size:
                head = full_head
        lc_seg = 0x19 if is_64 else 0x1
        segments: list[tuple[str, int, int, int, int]] = []
        text_vmaddr: int | None = None
        pos = hdr_size
        for _ in range(min(int(ncmds), 512)):
            if pos + 8 > len(head):
                break
            cmd, cmdsize = struct.unpack_from(f"{endian}II", head, pos)
            if cmdsize < 8 or pos + cmdsize > len(head):
                break
            if (cmd & 0xFFFFFFFF) == lc_seg:
                min_seg_sz = 56 if is_64 else 40
                if cmdsize >= min_seg_sz:
                    raw_name = head[pos + 8 : pos + 24].split(b"\x00", 1)[0].decode("latin1")
                    if is_64:
                        vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
                            f"{endian}QQQQ", head, pos + 24
                        )
                    else:
                        vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
                            f"{endian}IIII", head, pos + 24
                        )
                    segments.append((raw_name, int(vmaddr), int(vmsize), int(fileoff), int(filesize)))
                    if text_vmaddr is None and raw_name == "__TEXT":
                        text_vmaddr = int(vmaddr)
            pos += cmdsize
        slide = (image_base_off - text_vmaddr) if (image_base_off is not None and text_vmaddr is not None) else 0
        for seg_name, vmaddr, _vmsize, fileoff, filesize in segments:
            if filesize <= 0:
                continue
            eff_va = vmaddr if seg_name == "__PAGEZERO" else (vmaddr + slide)
            if eff_va <= addr_off < eff_va + filesize:
                return fileoff + (addr_off - eff_va)
        return None

    # ELF 64-bit / 32-bit
    if head[:4] == b"\x7fELF" and len(head) >= 52:
        ei_class = head[4]
        ei_data = head[5]
        if ei_class not in (1, 2) or ei_data not in (1, 2):
            return None
        endian = "<" if ei_data == 1 else ">"
        is_64 = ei_class == 2
        if is_64 and len(head) >= 64:
            e_type = struct.unpack_from(f"{endian}H", head, 16)[0]
            e_phoff = struct.unpack_from(f"{endian}Q", head, 32)[0]
            e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", head, 54)
        elif not is_64 and len(head) >= 52:
            e_type = struct.unpack_from(f"{endian}H", head, 16)[0]
            e_phoff = struct.unpack_from(f"{endian}I", head, 28)[0]
            e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", head, 42)
        else:
            return None
        if e_phnum == 0 or e_phentsize < (56 if is_64 else 32):
            return None
        ph_end = int(e_phoff) + int(e_phentsize) * min(int(e_phnum), 256)
        ph_buf = (
            head
            if ph_end <= len(head)
            else (
                _read_from_ghidra_file_bytes(fb, 0, ph_end, prefer_original=True)
                if ph_end <= 262_144
                else None
            )
        )
        if not ph_buf or len(ph_buf) < ph_end:
            return None
        pt_loads: list[tuple[int, int, int]] = []
        for idx in range(min(int(e_phnum), 256)):
            off = int(e_phoff) + idx * int(e_phentsize)
            p_type = struct.unpack_from(f"{endian}I", ph_buf, off)[0]
            if p_type != 1:  # PT_LOAD
                continue
            if is_64:
                p_offset, p_vaddr, _p_paddr, p_filesz = struct.unpack_from(
                    f"{endian}QQQQ", ph_buf, off + 8
                )
            else:
                p_offset, p_vaddr, _p_paddr, p_filesz = struct.unpack_from(
                    f"{endian}IIII", ph_buf, off + 4
                )
            pt_loads.append((int(p_vaddr), int(p_offset), int(p_filesz)))
        if not pt_loads:
            return None
        min_vaddr = min(v for v, _, _ in pt_loads)
        slide = (
            (image_base_off - min_vaddr)
            if (image_base_off is not None and e_type == 3 and image_base_off >= min_vaddr)
            else 0
        )
        for p_vaddr, p_offset, p_filesz in pt_loads:
            if p_filesz <= 0:
                continue
            eff_va = p_vaddr + slide
            if eff_va <= addr_off < eff_va + p_filesz:
                return p_offset + (addr_off - eff_va)
    return None


_STRUCTURED_FORMAT_MARKERS = ("mach-o", "macho", "elf", "portable executable", "(pe)", "coff", "dyld")


def _is_structured_container_format(program: Any) -> bool:
    """True for segmented container formats (Mach-O/ELF/PE...) where ``VA - image_base`` != file offset.

    For those formats the raw-file offset must come from the memory block's source info
    (``MemoryBlockSourceInfo.getFileBytesOffset``); guessing via ``VA - image_base`` would return
    bytes from an unrelated segment/section.
    """
    if program is None:
        return False
    get_fmt = getattr(program, "getExecutableFormat", None)
    if not callable(get_fmt):
        return False
    try:
        fmt = str(get_fmt() or "").strip().lower()
    except Exception:
        return False
    if not fmt:
        return False
    padded = f" {fmt} "
    return any(marker in padded for marker in _STRUCTURED_FORMAT_MARKERS) or fmt == "pe"


_FIXUP_CTX_CACHE: dict[tuple[int, str, int], Any] = {}
_FIXUP_CTX_CACHE_MAX = 32
_FIXUP_MAX_SLOTS = 512


def _chained_fixup_context(workspace: Any, program_id: str, api: Any, program: Any, mirror: Any) -> Any:
    """Build (and cache per program generation) a read-only Mach-O chained-fixup decode context."""
    from .. import objc_chained, search_index

    try:
        gen = int(search_index.get_program_generation(program_id))
    except Exception:
        gen = 0
    key = (id(workspace), program_id, gen)
    if key in _FIXUP_CTX_CACHE:
        return _FIXUP_CTX_CACHE[key]
    try:
        ctx = objc_chained.build_context_from_program(program, api=api, mirror=mirror)
    except Exception:
        ctx = None
    if len(_FIXUP_CTX_CACHE) >= _FIXUP_CTX_CACHE_MAX:
        _FIXUP_CTX_CACHE.pop(next(iter(_FIXUP_CTX_CACHE)), None)
    _FIXUP_CTX_CACHE[key] = ctx
    return ctx


def _annotate_chained_fixups(ctx: Any, start_va: int, data: bytes) -> dict[str, object]:
    """Decode 8-byte aligned pointer slots in ``data`` as Mach-O chained fixups (raw bytes untouched)."""
    from .. import objc_chained

    has_fixups = ctx is not None and (
        getattr(ctx, "pointer_format", None) is not None or bool(getattr(ctx, "segment_formats", ()))
    )
    if not has_fixups:
        return {"fixup_format": None, "resolved_fixups": []}
    fixups: list[dict[str, object]] = []
    first = (-start_va) % 8
    big = bool(getattr(ctx, "big_endian", False))
    truncated = False
    formats_seen: set[int] = set()
    for off in range(first, len(data) - 7, 8):
        if len(fixups) >= _FIXUP_MAX_SLOTS:
            truncated = True
            break
        raw = int.from_bytes(data[off : off + 8], "big" if big else "little")
        if raw == 0:
            continue
        slot_va = start_va + off
        fmt = ctx.pointer_format_for(slot_va)
        if fmt is None:
            continue
        formats_seen.add(int(fmt))
        entry: dict[str, object] = {"slot": f"0x{slot_va:x}", "offset": off, "raw": f"0x{raw:016x}"}
        is_arm64e = fmt in objc_chained._ARM64E_FORMATS
        is_bind = bool((raw >> 62) & 1) if is_arm64e else bool((raw >> 63) & 1)
        if is_bind and (raw >> 48) != 0:
            entry["kind"] = "bind"
            ordinal_mask = 0xFFFF if is_arm64e and fmt != objc_chained.DYLD_CHAINED_PTR_ARM64E_USERLAND24 else 0xFFFFFF
            entry["ordinal"] = int(raw & ordinal_mask)
            fixups.append(entry)
            continue
        target = objc_chained.decode_chained_pointer(
            raw,
            image_base=int(getattr(ctx, "image_base", 0) or 0),
            slide=int(getattr(ctx, "slide", 0) or 0),
            mapped_ranges=getattr(ctx, "mapped_ranges", ()) or (),
            pointer_format=fmt,
        )
        if target is None:
            continue
        entry["kind"] = "auth_rebase" if is_arm64e and (raw >> 63) & 1 else "rebase"
        entry["target"] = f"0x{target:x}"
        fixups.append(entry)
    out: dict[str, object] = {
        "fixup_format": sorted(formats_seen)[0] if len(formats_seen) == 1 else sorted(formats_seen) or None,
        "resolved_fixups": fixups,
    }
    if truncated:
        out["resolved_fixups_truncated"] = True
    return out


def _try_raw_file_fallback(
    workspace: Any,
    program_id: str,
    api: Any,
    resolved: Any,
    length: int,
    *,
    prefer_original: bool = False,
) -> bytes | None:
    get_program = getattr(api, "getCurrentProgram", None)
    program = None
    if callable(get_program):
        try:
            program = get_program()
        except Exception:
            program = None

    addr_off = _parse_addr_offset(resolved)
    resolved_file_offset: int | None = None
    memory = None

    if program is not None:
        get_memory = getattr(program, "getMemory", None)
        if callable(get_memory):
            try:
                memory = get_memory()
            except Exception:
                memory = None
        get_block = getattr(memory, "getBlock", None) if memory is not None else None
        block = None
        if callable(get_block):
            try:
                block = get_block(resolved)
            except Exception:
                block = None

        if block is not None:
            blk_start_off = None
            get_start = getattr(block, "getStart", None)
            if callable(get_start):
                try:
                    blk_start_off = _parse_addr_offset(get_start())
                except Exception:
                    blk_start_off = None

            get_sources = getattr(block, "getSourceInfos", None)
            if callable(get_sources):
                try:
                    sources = list(get_sources())
                except Exception:
                    sources = []
                for info in sources:
                    min_off: int | None = None
                    max_off: int | None = None
                    get_min = getattr(info, "getMinAddress", None)
                    get_max = getattr(info, "getMaxAddress", None)
                    if callable(get_min) and callable(get_max):
                        try:
                            min_off = _parse_addr_offset(get_min())
                            max_off = _parse_addr_offset(get_max())
                        except Exception:
                            min_off = max_off = None
                    if (
                        addr_off is not None
                        and min_off is not None
                        and max_off is not None
                        and not (min_off <= addr_off <= max_off)
                    ):
                        continue

                    file_off: int | None = None
                    get_fo = getattr(info, "getFileBytesOffset", None)
                    if callable(get_fo):
                        try:
                            fo_val = int(get_fo(resolved))
                            if fo_val >= 0:
                                file_off = fo_val
                        except TypeError:
                            try:
                                base_fo = int(get_fo())
                                base_addr = min_off if min_off is not None else blk_start_off
                                if (
                                    base_fo >= 0
                                    and addr_off is not None
                                    and base_addr is not None
                                    and addr_off >= base_addr
                                ):
                                    file_off = base_fo + (addr_off - base_addr)
                            except Exception:
                                pass
                        except Exception:
                            pass

                    if file_off is not None and file_off >= 0:
                        get_fb = getattr(info, "getFileBytes", None)
                        if callable(get_fb):
                            try:
                                fb_data = _read_from_ghidra_file_bytes(
                                    get_fb(), file_off, length, prefer_original=prefer_original
                                )
                                if fb_data:
                                    return fb_data
                            except Exception:
                                pass
                        resolved_file_offset = file_off
                        break

            if resolved_file_offset is None:
                raw_fo = getattr(block, "file_offset", None)
                if (
                    isinstance(raw_fo, int)
                    and raw_fo >= 0
                    and addr_off is not None
                    and blk_start_off is not None
                    and addr_off >= blk_start_off
                ):
                    resolved_file_offset = raw_fo + (addr_off - blk_start_off)

        member_name = _program_source_member(workspace, program_id)
        all_fb = _ordered_ghidra_file_bytes(memory, member_name)
        if all_fb:
            if resolved_file_offset is not None and resolved_file_offset >= 0:
                for fb in all_fb:
                    fb_data = _read_from_ghidra_file_bytes(
                        fb, resolved_file_offset, length, prefer_original=prefer_original
                    )
                    if fb_data:
                        return fb_data
            elif addr_off is not None:
                is_structured = _is_structured_container_format(program)
                image_base_off: int | None = None
                if not is_structured and program is not None:
                    get_base = getattr(program, "getImageBase", None)
                    if callable(get_base):
                        try:
                            image_base_off = _parse_addr_offset(get_base())
                        except Exception:
                            image_base_off = None
                for fb in all_fb:
                    cand_fo: int | None = None
                    if is_structured:
                        cand_fo = _map_va_in_container_file_bytes(fb, program, addr_off)
                    else:
                        fb_size: int | None = None
                        get_sz = getattr(fb, "getSize", None)
                        if callable(get_sz):
                            try:
                                fb_size = int(get_sz())
                            except Exception:
                                fb_size = None
                        if (
                            image_base_off is not None
                            and addr_off >= image_base_off
                            and (fb_size is None or (addr_off - image_base_off) < fb_size)
                        ):
                            cand_fo = addr_off - image_base_off
                        elif addr_off >= 0 and (fb_size is None or addr_off < fb_size):
                            cand_fo = addr_off
                    if cand_fo is not None and cand_fo >= 0:
                        fb_data = _read_from_ghidra_file_bytes(
                            fb, cand_fo, length, prefer_original=prefer_original
                        )
                        if fb_data:
                            return fb_data

    file_path = _resolve_raw_program_file(workspace, program_id, program)
    if file_path is None:
        return None
    try:
        file_size = file_path.stat().st_size
    except OSError:
        return None

    if (
        resolved_file_offset is None
        and addr_off is not None
        and not _is_structured_container_format(program)
    ):
        image_base_off: int | None = None
        if program is not None:
            get_base = getattr(program, "getImageBase", None)
            if callable(get_base):
                try:
                    image_base_off = _parse_addr_offset(get_base())
                except Exception:
                    image_base_off = None
        if (
            image_base_off is not None
            and addr_off >= image_base_off
            and (addr_off - image_base_off) < file_size
        ):
            resolved_file_offset = addr_off - image_base_off
        elif 0 <= addr_off < file_size:
            resolved_file_offset = addr_off

    if resolved_file_offset is None or resolved_file_offset < 0 or resolved_file_offset >= file_size:
        return None
    try:
        with file_path.open("rb") as handle:
            handle.seek(resolved_file_offset)
            raw = handle.read(length)
        return raw if raw else None
    except OSError:
        return None


def _new_pseudo_disassembler(program: Any) -> Any:
    from ghidra.app.util import PseudoDisassembler

    return PseudoDisassembler(program)


from ghidra_mcp.tools._address import address_from_space as _address_from_space
from ghidra_mcp.tools._address import parse_address as _address


def _assert_not_busy_for_fallback(workspace: Any, program_id: str) -> None:
    """在镜像无法满足读取、准备回退到 Ghidra API 前，确保程序未处于后台分析忙碌状态。"""

    ensure_idle = getattr(workspace, "ensure_idle", None)
    if callable(ensure_idle):
        ensure_idle(program_id)
    for attr in ("is_analyzing", "is_program_busy"):
        checker = getattr(workspace, attr, None)
        if callable(checker) and checker(program_id):
            raise ProgramBusyError(
                "program_busy：程序正在分析中，所请求内存范围不在 mmap 镜像内，禁止无锁回退到 Ghidra"
            )


def _try_cross_block_stitch_read(
    api: Any,
    mirror: Any,
    resolved: Any,
    length: int,
) -> tuple[bytes, dict[str, object]] | None:
    """Stitch cross-boundary reads spanning initialized memory and mapped uninitialized (.bss) blocks."""

    try:
        program = api.getCurrentProgram()
        memory = program.getMemory()
        get_block = getattr(memory, "getBlock", None)
    except Exception:
        return None
    if not callable(get_block):
        return None

    start_space: Any = None
    get_space = getattr(resolved, "getAddressSpace", None)
    if callable(get_space):
        try:
            start_space = get_space()
        except Exception:
            start_space = None

    cur_addr = resolved
    remaining = length
    chunks: list[bytes] = []
    saw_initialized = False
    saw_uninitialized = False
    init_bytes_total = 0
    zero_bytes_total = 0
    uninit_names: list[str] = []
    truncated_at_end = False

    while remaining > 0:
        try:
            blk = get_block(cur_addr)
        except Exception:
            blk = None
        if blk is None:
            if saw_initialized and saw_uninitialized:
                truncated_at_end = True
                break
            return None

        if start_space is not None:
            try:
                blk_start = blk.getStart()
                blk_get_space = getattr(blk_start, "getAddressSpace", None)
                if callable(blk_get_space) and blk_get_space() != start_space:
                    return None
            except Exception:
                pass

        is_init_fn = getattr(blk, "isInitialized", None)
        if not callable(is_init_fn):
            return None
        try:
            blk_init = bool(is_init_fn())
        except Exception:
            return None

        avail: int | None = None
        try:
            end_obj = blk.getEnd()
            sub_fn = getattr(end_obj, "subtract", None)
            if callable(sub_fn):
                avail = int(sub_fn(cur_addr)) + 1
            else:
                e_off = _parse_addr_offset(end_obj)
                c_off = _parse_addr_offset(cur_addr)
                if e_off is not None and c_off is not None:
                    avail = e_off - c_off + 1
        except Exception:
            avail = None
        if avail is None or avail <= 0:
            return None

        step = min(remaining, avail)
        if blk_init:
            piece: bytes | None = None
            if mirror is not None:
                mir = memory_cache.read_bytes_from_mirror(mirror, str(cur_addr), step)
                if mir is not None:
                    piece = mir[1]
            if piece is None:
                try:
                    piece = unsigned_bytes(api.getBytes(cur_addr, step))
                except Exception:
                    return None
            if len(piece) != step:
                return None
            chunks.append(piece)
            saw_initialized = True
            init_bytes_total += step
        else:
            chunks.append(bytes(step))
            saw_uninitialized = True
            zero_bytes_total += step
            try:
                bname = str(blk.getName())
                if bname and bname not in uninit_names:
                    uninit_names.append(bname)
            except Exception:
                pass

        remaining -= step
        if remaining > 0:
            next_addr: Any = None
            add_fn = getattr(cur_addr, "add", None)
            if callable(add_fn):
                try:
                    next_addr = add_fn(step)
                except Exception:
                    next_addr = None
            if next_addr is None:
                c_off = _parse_addr_offset(cur_addr)
                if c_off is not None:
                    try:
                        next_addr = _address(api, f"0x{c_off + step:x}")
                    except Exception:
                        next_addr = None
            if next_addr is None or _parse_addr_offset(next_addr) == _parse_addr_offset(cur_addr):
                if saw_initialized and saw_uninitialized:
                    truncated_at_end = True
                    break
                return None
            cur_addr = next_addr

    if not (saw_initialized and saw_uninitialized):
        return None

    meta: dict[str, object] = {
        "zero_filled": True,
        "partial_zero_fill": True,
        "initialized_bytes": init_bytes_total,
        "zero_filled_bytes": zero_bytes_total,
        "block_name": (
            uninit_names[0] if len(uninit_names) == 1 else (uninit_names if uninit_names else None)
        ),
        "note": (
            "Read spans initialized memory and mapped uninitialized section (.bss); "
            "uninitialized bytes are zero-filled and runtime memory may differ."
        ),
    }
    if truncated_at_end:
        meta["truncated_at_block_end"] = True
    return b"".join(chunks), meta
def _uninitialized_block_at(api: Any, address: Any) -> tuple[Any, int | None] | None:
    """Return ``(block, bytes_remaining)`` when *address* lies in a mapped but
    uninitialized memory block (e.g. ``.bss``); ``None`` otherwise."""
    try:
        program = api.getCurrentProgram()
        memory = program.getMemory()
        block = memory.getBlock(address)
    except Exception:
        return None
    if block is None:
        return None
    is_init = getattr(block, "isInitialized", None)
    if not callable(is_init):
        return None
    try:
        if bool(is_init()):
            return None
    except Exception:
        return None
    remaining: int | None = None
    try:
        end = block.getEnd()
        sub_fn = getattr(end, "subtract", None)
        if callable(sub_fn):
            remaining = int(sub_fn(address)) + 1
        else:
            e_off = _parse_addr_offset(end)
            s_off = _parse_addr_offset(address)
            if e_off is not None and s_off is not None:
                remaining = e_off - s_off + 1
    except Exception:
        remaining = None
    if remaining is not None and remaining <= 0:
        return None
    return block, remaining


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
        raise ToolInputError("extract 必须是对象，例如 {\"mnemonics\": [\"bl\"], \"window\": 2}")
    unknown = set(extract) - {"mnemonics", "window", "max_matches"}
    if unknown:
        raise ToolInputError("extract 仅支持 mnemonics、window、max_matches 字段")
    raw = extract.get("mnemonics")
    if isinstance(raw, str):
        raw = [raw]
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
    window = extract.get("window", 2)
    if isinstance(window, bool) or not isinstance(window, int) or not 0 <= window <= 10:
        raise ToolInputError("extract.window 必须在 0 到 10 之间")
    max_matches = extract.get("max_matches", 200)
    if (
        isinstance(max_matches, bool)
        or not isinstance(max_matches, int)
        or not 1 <= max_matches <= _DISASM_EXTRACT_MAX_MATCHES
    ):
        raise ToolInputError("extract.max_matches 必须在 1 到 1000 之间")
    return frozenset(mnemonics), window, max_matches


def _function_json(function: Any) -> dict[str, object]:
    return {
        "name": str(function.getName()),
        "entry_point": str(function.getEntryPoint()),
        "signature": str(function.getSignature()),
        "external": bool(function.isExternal()),
        "thunk": bool(function.isThunk()),
    }


def register_navigation_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def memory_blocks_list(program_id: str) -> list[dict[str, object]]:
        memory = workspace.get(program_id).getCurrentProgram().getMemory()
        return [
            {
                "name": str(block.getName()),
                "start": str(block.getStart()),
                "end": str(block.getEnd()),
                "size": int(block.getSize()),
                "read": bool(block.isRead()),
                "write": bool(block.isWrite()),
                "execute": bool(block.isExecute()),
                "initialized": bool(block.isInitialized()),
            }
            for block in memory.getBlocks()
        ]

    def memory_read(
        program_id: str,
        address: str,
        length: int,
        interpret: bool = False,
        unit_size: int = 8,
        byte_order: str = "little",
        file_fallback: bool = False,
        resolve_fixups: bool = False,
        relocation_overlay: list[dict] | dict | None = None,
        evidence_run_id: str | None = None,
    ) -> dict[str, object]:
        if not 1 <= length <= 1_048_576:
            raise ToolInputError("length 必须在 1 到 1048576 之间")
        if unit_size not in {1, 2, 4, 8}:
            raise ToolInputError("unit_size 必须是 1、2、4 或 8")
        if byte_order not in {"little", "big"}:
            raise ToolInputError("byte_order 必须是 little 或 big")
        if interpret and length > 4096:
            raise ToolInputError("解释型 memory_read 的 length 不得超过 4096")
        existing_mirror_fn = getattr(workspace, "get_existing_memory_mirror", None)
        mirror = existing_mirror_fn(program_id) if callable(existing_mirror_fn) else None
        resolved_text: str
        data: bytes
        used_raw_file_fallback = False
        uninitialized_meta: dict[str, object] | None = None
        mirrored = (
            memory_cache.read_bytes_from_mirror(mirror, address, length)
            if mirror is not None
            else None
        )
        if mirrored is not None:
            resolved_text, data = mirrored
        else:
            _assert_not_busy_for_fallback(workspace, program_id)
            api = workspace.get(program_id)
            resolved = _address(api, address)
            resolved_text = str(resolved)
            try:
                raw_bytes = api.getBytes(resolved, length)
            except Exception as exc:
                is_mem_err = _is_memory_access_error(exc)
                stitched = (
                    _try_cross_block_stitch_read(api, mirror, resolved, length)
                    if is_mem_err
                    else None
                )
                uninit = (
                    _uninitialized_block_at(api, resolved)
                    if (is_mem_err and stitched is None)
                    else None
                )
                if stitched is not None:
                    data, uninitialized_meta = stitched
                elif uninit is not None:
                    block, remaining = uninit
                    fill_len = length if remaining is None else min(length, remaining)
                    data = bytes(fill_len)
                    try:
                        block_name = str(block.getName())
                    except Exception:
                        block_name = None
                    uninitialized_meta = {
                        "initialized": False,
                        "zero_filled": True,
                        "block_name": block_name,
                        "note": "Mapped uninitialized section (.bss); runtime memory may differ.",
                    }
                    if fill_len < length:
                        uninitialized_meta["truncated_at_block_end"] = True
                elif is_mem_err:
                    if file_fallback:
                        fallback_data = _try_raw_file_fallback(
                            workspace, program_id, api, resolved, length
                        )
                        if fallback_data is not None:
                            data = fallback_data
                            used_raw_file_fallback = True
                        else:
                            raise ToolInputError(
                                f"无法读取内存：地址 {address} 超出已初始化内存范围或不可访问，且原始文件回退不可用"
                            ) from exc
                    else:
                        raise ToolInputError(
                            f"无法读取内存：地址 {address} 超出已初始化内存范围或不可访问"
                        ) from exc
                else:
                    raise
            else:
                data = unsigned_bytes(raw_bytes)
        result: dict[str, object] = {
            "address": resolved_text,
            "length": len(data),
            "hex": data.hex(),
        }
        if uninitialized_meta is not None:
            result.update(uninitialized_meta)
        if resolve_fixups:
            start_va = _parse_addr_offset(resolved_text)
            if start_va is not None:
                try:
                    fx_api = workspace.get(program_id)
                    fx_program = fx_api.getCurrentProgram()
                    fx_ctx = _chained_fixup_context(workspace, program_id, fx_api, fx_program, mirror)
                    raw_file_data: bytes | None = None
                    try:
                        fx_resolved = _address(fx_api, resolved_text)
                    except Exception:
                        fx_resolved = None
                    if fx_resolved is not None:
                        raw_file_data = _try_raw_file_fallback(
                            workspace,
                            program_id,
                            fx_api,
                            fx_resolved,
                            len(data),
                            prefer_original=True,
                        )
                    if raw_file_data:
                        fixup_bytes = (
                            raw_file_data[: len(data)]
                            if len(raw_file_data) >= len(data)
                            else raw_file_data + data[len(raw_file_data) :]
                        )
                    else:
                        fixup_bytes = data
                    ann = _annotate_chained_fixups(fx_ctx, start_va, fixup_bytes)
                    if raw_file_data:
                        ann["fixup_source"] = "raw_file_bytes"
                    result.update(ann)
                except Exception:
                    result.update({"fixup_format": None, "resolved_fixups": []})
        if relocation_overlay is not None or evidence_run_id:
            # Read-only annotation: raw ``hex`` and ProgramDB are never mutated.
            from .. import evidence_store

            overlay_start = _parse_addr_offset(resolved_text)
            overlay_slots: list[dict[str, Any]] = []
            if overlay_start is not None:
                if relocation_overlay is not None:
                    overlay_slots = evidence_store.overlay_slots_in_range(
                        evidence_store.normalize_overlay(relocation_overlay),
                        overlay_start,
                        len(data),
                        evidence_level="observed_partial",
                    )
                if evidence_run_id:
                    run = evidence_store.get_evidence_run(program_id, evidence_run_id)
                    if run is None:
                        result["overlay_warning"] = "未找到 evidence_run_id 对应的证据记录"
                    else:
                        seen = {slot["slot_va"] for slot in overlay_slots}
                        overlay_slots.extend(
                            slot
                            for slot in evidence_store.overlay_slots_in_range(
                                run.relocation_overlay,
                                overlay_start,
                                len(data),
                                evidence_level=run.evidence_level,
                            )
                            if slot["slot_va"] not in seen
                        )
                        overlay_slots.sort(key=lambda slot: slot["slot_va"])
            result["overlay_slots"] = overlay_slots
        if used_raw_file_fallback:
            result["source"] = "raw_file_fallback"
            result["warning"] = (
                "Ghidra 内存读取失败（未初始化或不可访问），已从程序原始文件偏移回退读取字节，"
                "可能与运行时或重定位后内存内容存在差异"
            )
        if not interpret:
            return result
        complete_length = len(data) - (len(data) % unit_size)
        result.update(
            {
                "ascii": "".join(chr(value) if 32 <= value < 127 else "." for value in data),
                "unit_size": unit_size,
                "byte_order": byte_order,
                "unsigned_values": [
                    int.from_bytes(data[offset : offset + unit_size], byte_order)
                    for offset in range(0, complete_length, unit_size)
                ],
                "trailing_hex": data[complete_length:].hex(),
            }
        )
        return result

    def _memory_read_can_bypass_busy(bound_args: dict[str, Any]) -> bool:
        pid = bound_args.get("program_id")
        checker = getattr(workspace, "has_existing_memory_mirror", None)
        if not (isinstance(pid, str) and callable(checker) and bool(checker(pid))):
            return False
        existing_mirror_fn = getattr(workspace, "get_existing_memory_mirror", None)
        if not callable(existing_mirror_fn):
            return True
        mirror = existing_mirror_fn(pid)
        if mirror is None:
            return False
        address = bound_args.get("address")
        length = bound_args.get("length")
        if not isinstance(address, str) or not isinstance(length, int):
            return False
        if not 1 <= length <= 1_048_576:
            return False
        return memory_cache.read_bytes_from_mirror(mirror, address, length) is not None

    memory_read._can_bypass_program_busy = _memory_read_can_bypass_busy  # type: ignore[attr-defined]

    def _load_seed_catalog(program_id: str) -> Any | None:
        loader = getattr(workspace, "load_seed_catalog", None)
        if not callable(loader):
            return None
        try:
            return loader(program_id)
        except Exception:
            return None

    def _is_program_busy(program_id: str) -> bool:
        for attr in ("is_analyzing", "is_program_busy"):
            checker = getattr(workspace, attr, None)
            if callable(checker) and checker(program_id):
                return True
        return False

    def _fn_intersects_range(
        function: Any, start_int: int | None, end_int: int | None
    ) -> bool:
        get_body = getattr(function, "getBody", None)
        body = get_body() if callable(get_body) else None
        if body is not None:
            get_min = getattr(body, "getMinAddress", None)
            get_max = getattr(body, "getMaxAddress", None)
            if callable(get_min) and callable(get_max):
                try:
                    min_int = _parse_addr_offset(get_min())
                    max_int = _parse_addr_offset(get_max())
                    if min_int is not None and max_int is not None:
                        return (end_int is None or min_int <= end_int) and (
                            start_int is None or max_int >= start_int
                        )
                except Exception:
                    pass
        entry_int = _parse_addr_offset(function.getEntryPoint())
        if entry_int is None:
            return False
        return (start_int is None or entry_int >= start_int) and (
            end_int is None or entry_int <= end_int
        )

    def functions_list(
        program_id: str,
        offset: int = 0,
        limit: int = 100,
        contains: str | None = None,
        start_address: str | None = None,
        end_address: str | None = None,
        start: str | None = None,
        end: str | None = None,
    ) -> list[dict[str, object]] | dict[str, object]:
        if offset < 0:
            raise ToolInputError("offset 不得小于 0")
        if not 1 <= limit <= 1000:
            raise ToolInputError("limit 必须在 1 到 1000 之间")

        eff_start = start_address if start_address is not None else start
        eff_end = end_address if end_address is not None else end
        start_int: int | None = None
        end_int: int | None = None
        if eff_start is not None:
            start_int = _parse_addr_offset(eff_start)
            if start_int is None:
                value = eff_start
                raise ToolInputError(f"无法解析起始地址：{value}")
        if eff_end is not None:
            end_int = _parse_addr_offset(eff_end)
            if end_int is None:
                value = eff_end
                raise ToolInputError(f"无法解析结束地址：{value}")
        if start_int is not None and end_int is not None and start_int > end_int:
            raise ToolInputError("start_address 不得大于 end_address")
        has_range = start_int is not None or end_int is not None

        if has_range:
            from ..server import in_busy_bypass

            if in_busy_bypass() or _is_program_busy(program_id):
                catalog = _load_seed_catalog(program_id)
                if catalog is not None:
                    raw_items, _ = catalog.query(pattern=contains, offset=0, limit=1_000_000)
                    filtered_seeds = [
                        fn
                        for fn in raw_items
                        if (end_int is None or fn.entry <= end_int)
                        and (
                            start_int is None
                            or (fn.end if fn.end is not None else fn.entry) >= start_int
                        )
                    ]
                    page_items = filtered_seeds[offset : offset + limit]
                    return {
                        "functions": [
                            {
                                "name": fn.name or f"sub_{fn.entry:x}",
                                "address": f"0x{fn.entry:x}",
                                "size": (fn.end - fn.entry) if fn.end is not None else None,
                                "signature": "",
                                "source": fn.source,
                            }
                            for fn in page_items
                        ],
                        "total": len(filtered_seeds),
                        "source": "seed_catalog",
                        "approximate": True,
                    }
                db_path_busy = existing_ready_index(workspace, program_id, domain="functions")
                if db_path_busy is not None:
                    all_rows = query_functions(
                        db_path_busy, offset=0, limit=100_000, contains=contains
                    )
                    matched_rows = [
                        row
                        for row in all_rows
                        if (entry_v := _parse_addr_offset(row.get("entry_point"))) is not None
                        and (start_int is None or entry_v >= start_int)
                        and (end_int is None or entry_v <= end_int)
                    ]
                    return matched_rows[offset : offset + limit]
                return []

            api = workspace.get(program_id)
            program = api.getCurrentProgram()
            fm = program.getFunctionManager()

            def _iter_range_functions():
                seen_entries: set[str] = set()
                start_addr_obj = _address(api, eff_start) if eff_start is not None else None
                if start_addr_obj is not None:
                    get_containing = getattr(api, "getFunctionContaining", None)
                    if callable(get_containing):
                        try:
                            containing = get_containing(start_addr_obj)
                        except Exception:
                            containing = None
                        if containing is not None and _fn_intersects_range(
                            containing, start_int, end_int
                        ):
                            ep = str(containing.getEntryPoint())
                            seen_entries.add(ep)
                            yield containing
                    try:
                        iterator = fm.getFunctions(start_addr_obj, True)
                    except TypeError:
                        iterator = fm.getFunctions(True)
                else:
                    iterator = fm.getFunctions(True)

                for fn in iterator:
                    ep = str(fn.getEntryPoint())
                    if ep in seen_entries:
                        continue
                    entry_v = _parse_addr_offset(fn.getEntryPoint())
                    if end_int is not None and entry_v is not None and entry_v > end_int:
                        if not _fn_intersects_range(fn, start_int, end_int):
                            break
                    if _fn_intersects_range(fn, start_int, end_int):
                        seen_entries.add(ep)
                        yield fn

            matched_fns = _iter_range_functions()
            if contains is not None:
                matched_fns = (fn for fn in matched_fns if contains in str(fn.getName()))
            return [_function_json(fn) for fn in islice(matched_fns, offset, offset + limit)]

        db_path = existing_ready_index(workspace, program_id, domain="functions")
        if db_path is None:
            from ..server import in_busy_bypass

            if in_busy_bypass() or _is_program_busy(program_id):
                catalog = _load_seed_catalog(program_id)
                if catalog is not None:
                    seed_items, total = catalog.query(
                        pattern=contains, offset=offset, limit=limit
                    )
                    return {
                        "functions": [
                            {
                                "name": fn.name or f"sub_{fn.entry:x}",
                                "address": f"0x{fn.entry:x}",
                                "size": (fn.end - fn.entry) if fn.end is not None else None,
                                "signature": "",
                                "source": fn.source,
                            }
                            for fn in seed_items
                        ],
                        "total": total,
                        "source": "seed_catalog",
                        "approximate": True,
                    }
                return []
            db_path = ensure_search_index(workspace, program_id, domain="functions")
        if db_path is not None:
            rows = query_functions(db_path, offset=offset, limit=limit, contains=contains)
            missing_sig = [row for row in rows if not row.get("signature")]
            if missing_sig:
                from ..server import in_busy_bypass

                if in_busy_bypass():
                    for row in missing_sig:
                        row["signature"] = ""
                else:
                    try:
                        api = workspace.get(program_id)
                        manager = api.getCurrentProgram().getFunctionManager()
                        for row in missing_sig:
                            addr = api.toAddr(str(row["entry_point"]))
                            fn = manager.getFunctionAt(addr) if addr is not None else None
                            row["signature"] = (
                                str(fn.getSignature()) if fn is not None else f"undefined {row['name']}()"
                            )
                    except Exception:
                        for row in missing_sig:
                            row["signature"] = f"undefined {row['name']}()"
            return rows

        def _scan_all() -> tuple[tuple[str, dict[str, object]], ...]:
            program = workspace.get(program_id).getCurrentProgram()
            rows: list[tuple[str, dict[str, object]]] = []
            for function in program.getFunctionManager().getFunctions(True):
                row = _function_json(function)
                rows.append((str(row["name"]), row))
            return tuple(rows)

        cached_loader = getattr(workspace, "cached_artifact", None)
        if callable(cached_loader):
            entries = cached_loader(program_id, "functions_index", _scan_all)
            if contains is None:
                return [row for _, row in entries[offset : offset + limit]]
            matched = (row for name, row in entries if contains in name)
            return list(islice(matched, offset, offset + limit))

        program = workspace.get(program_id).getCurrentProgram()
        functions = program.getFunctionManager().getFunctions(True)
        if contains is not None:
            functions = (fn for fn in functions if contains in str(fn.getName()))
        return [_function_json(function) for function in islice(functions, offset, offset + limit)]

    def _functions_list_can_bypass_busy(bound_args: dict[str, Any]) -> bool:
        pid = bound_args.get("program_id")
        if not isinstance(pid, str):
            return False
        if existing_ready_index(workspace, pid, domain="functions") is not None:
            return True
        return _load_seed_catalog(pid) is not None

    functions_list._can_bypass_program_busy = _functions_list_can_bypass_busy  # type: ignore[attr-defined]

    def function_get(program_id: str, address: str) -> dict[str, object]:
        api = workspace.get(program_id)
        resolved = _address(api, address)
        function = api.getFunctionContaining(resolved)
        if function is None:
            return {
                "requested_address": str(resolved),
                "resolution": "unassigned",
                "function": None,
                "reason": "address_not_in_ghidra_function_body",
            }
        return {
            "requested_address": str(resolved),
            "resolution": "contained",
            "function": _function_json(function),
            "reason": None,
        }

    def disassemble_range(
        program_id: str,
        address: str | None = None,
        length: int | None = None,
        max_instructions: int | None = None,
        start: str | None = None,
        end: str | None = None,
        length_bytes: int | None = None,
        filter_pattern: str | None = None,
        context_lines: int = 2,
        extract: dict | None = None,
    ) -> dict[str, object]:
        extract_spec = _normalize_extract(extract)
        has_filter = filter_pattern is not None and bool(str(filter_pattern).strip())
        selective = has_filter or extract_spec is not None
        target_address = address if address is not None else start
        if target_address is None or not str(target_address).strip():
            raise ToolInputError("必须提供 address 或 start")
        if (
            isinstance(context_lines, bool)
            or not isinstance(context_lines, int)
            or not 0 <= context_lines <= 10
        ):
            raise ToolInputError("context_lines 必须在 0 到 10 之间")
        if length is not None and length_bytes is not None and length != length_bytes:
            raise ToolInputError("length 与 length_bytes 不能同时提供且值不同")

        api = workspace.get(program_id)
        resolved = _address(api, target_address)

        effective_length: int
        if length is not None:
            effective_length = length
        elif length_bytes is not None:
            effective_length = length_bytes
        elif end is not None:
            resolved_end = _address(api, end)
            sub_fn = getattr(resolved_end, "subtract", None)
            span: int | None = None
            if callable(sub_fn):
                try:
                    span = int(sub_fn(resolved))
                except Exception:
                    span = None
            if span is None:
                s_off = _parse_addr_offset(resolved)
                e_off = _parse_addr_offset(resolved_end)
                if s_off is not None and e_off is not None:
                    span = e_off - s_off
            if span is None or span <= 0:
                raise ToolInputError("end 必须大于 start")
            effective_length = span
        else:
            effective_length = 64

        max_length = _DISASM_FILTERED_MAX_LENGTH if selective else _DISASM_UNFILTERED_MAX_LENGTH
        if (
            isinstance(effective_length, bool)
            or not isinstance(effective_length, int)
            or not 1 <= effective_length <= max_length
        ):
            if selective:
                raise ToolInputError("length 必须在 1 到 131072 之间（已提供 filter_pattern/extract）")
            raise ToolInputError(
                "length 必须在 1 到 65536 之间（未过滤）；提供 filter_pattern 或 extract 时最大 131072"
            )

        if max_instructions is None:
            if effective_length <= _DISASM_LEGACY_MAX_LENGTH:
                effective_max_instructions = max(64, min(4096, effective_length))
            else:
                effective_max_instructions = _DISASM_LARGE_DEFAULT_MAX_INSTRUCTIONS
        else:
            if (
                isinstance(max_instructions, bool)
                or not isinstance(max_instructions, int)
                or not 1 <= max_instructions <= 4096
            ):
                raise ToolInputError("max_instructions 必须在 1 到 4096 之间")
            effective_max_instructions = max_instructions

        program = api.getCurrentProgram()
        get_listing = getattr(program, "getListing", None)
        listing = get_listing() if callable(get_listing) else None
        get_ins_at = getattr(listing, "getInstructionAt", None) if listing is not None else None

        get_memory = getattr(program, "getMemory", None)
        memory = get_memory() if callable(get_memory) else None
        get_block = getattr(memory, "getBlock", None) if memory is not None else None
        start_block = None
        if callable(get_block):
            try:
                start_block = get_block(resolved)
            except Exception:
                start_block = None

        pseudo: Any | None = None
        cursor = resolved
        consumed = 0
        instructions: list[dict[str, object]] = []
        next_strs: list[str | None] = []
        stop_reason: str | None = None

        # Selective modes (filter/extract) scan the whole requested range and only
        # cap the *returned* rows; unfiltered mode caps the scan itself so the
        # response stays bounded.  The loop walks the range incrementally, so
        # large ranges are processed as consecutive 16 KiB chunks without any
        # single oversized read.
        scan_limit = effective_length if selective else effective_max_instructions
        while consumed < effective_length and len(instructions) < scan_limit:
            if start_block is not None:
                contains_fn = getattr(start_block, "contains", None)
                if callable(contains_fn):
                    try:
                        if not contains_fn(cursor):
                            stop_reason = "end_of_block"
                            break
                    except Exception:
                        pass

            ins = get_ins_at(cursor) if callable(get_ins_at) else None
            source = "listing"
            if ins is None:
                if pseudo is None:
                    try:
                        pseudo = _new_pseudo_disassembler(program)
                    except Exception:
                        stop_reason = "decode_failed"
                        break
                try:
                    ins = pseudo.disassemble(cursor)
                except Exception:
                    ins = None
                source = "pseudo_disassembly"
            if ins is None:
                stop_reason = "decode_failed"
                break

            get_len = getattr(ins, "getLength", None)
            ins_len = max(1, int(get_len())) if callable(get_len) else 1
            get_addr = getattr(ins, "getAddress", None)
            ins_addr = str(get_addr()) if callable(get_addr) else str(cursor)
            get_mnemonic = getattr(ins, "getMnemonicString", None)
            mnemonic = str(get_mnemonic()) if callable(get_mnemonic) else ""
            get_bytes = getattr(ins, "getBytes", None)
            ins_bytes = ""
            if callable(get_bytes):
                try:
                    ins_bytes = unsigned_bytes(get_bytes()).hex()
                except Exception:
                    ins_bytes = ""
            get_flow = getattr(ins, "getFlowType", None)
            flow_type = str(get_flow()) if callable(get_flow) else ""

            instructions.append(
                {
                    "address": ins_addr,
                    "length": ins_len,
                    "bytes": ins_bytes,
                    "mnemonic": mnemonic,
                    "text": str(ins),
                    "flow_type": flow_type,
                    "source": source,
                }
            )
            consumed += ins_len
            add_fn = getattr(cursor, "add", None)
            if not callable(add_fn):
                next_strs.append(None)
                if consumed < effective_length:
                    stop_reason = "end_of_block"
                break
            try:
                cursor = add_fn(ins_len)
            except Exception:
                next_strs.append(None)
                stop_reason = "end_of_block"
                break
            next_strs.append(str(cursor))

        if stop_reason is None:
            if consumed >= effective_length:
                stop_reason = "length_reached"
            elif len(instructions) >= scan_limit:
                stop_reason = "max_instructions"
            else:
                stop_reason = "end_of_block"

        complete = stop_reason == "length_reached"
        truncated = stop_reason == "max_instructions" or (
            consumed < effective_length and len(instructions) >= scan_limit
        )
        next_address = str(cursor) if (truncated or not complete) else None

        total_scanned = len(instructions)
        scanned_rows = instructions
        filter_meta: dict[str, object] = {}
        extract_meta: dict[str, object] = {}
        if extract_spec is not None:
            wanted_mnemonics, window, max_matches = extract_spec
            match_indices: list[int] = []
            extract_capped = False
            for idx, item in enumerate(scanned_rows):
                if str(item.get("mnemonic", "")).strip().lower() in wanted_mnemonics:
                    if len(match_indices) >= max_matches:
                        extract_capped = True
                        break
                    match_indices.append(idx)
            matches: list[dict[str, object]] = []
            extract_keep: set[int] = set()
            for idx in match_indices:
                lo = max(0, idx - window)
                hi = min(total_scanned - 1, idx + window)
                extract_keep.update(range(lo, hi + 1))
                item = scanned_rows[idx]
                matches.append(
                    {
                        "address": item.get("address"),
                        "mnemonic": item.get("mnemonic"),
                        "text": item.get("text"),
                        "context": [
                            f"{scanned_rows[i].get('address')}: {scanned_rows[i].get('text')}"
                            for i in range(lo, hi + 1)
                        ],
                    }
                )
            extract_meta = {
                "extract": {
                    "mnemonics": sorted(wanted_mnemonics),
                    "window": window,
                    "max_matches": max_matches,
                },
                "matches": matches,
                "match_count": len(matches),
                "matches_truncated": extract_capped,
                "total_instructions_scanned": total_scanned,
            }
            if not has_filter:
                instructions = [scanned_rows[i] for i in sorted(extract_keep)]
        if has_filter:
            pat_text = str(filter_pattern)
            try:
                regex = re.compile(pat_text, re.IGNORECASE)
            except re.error:
                regex = re.compile(re.escape(pat_text), re.IGNORECASE)
            matched_indices: set[int] = set()
            for idx, item in enumerate(instructions):
                haystack = f"{item.get('text', '')} {item.get('mnemonic', '')}"
                if regex.search(haystack):
                    matched_indices.add(idx)
            keep_indices: set[int] = set()
            for idx in matched_indices:
                lo = max(0, idx - context_lines)
                hi = min(total_scanned - 1, idx + context_lines)
                keep_indices.update(range(lo, hi + 1))
            instructions = [instructions[i] for i in sorted(keep_indices)]
            filter_meta = {
                "filtered": True,
                "filter_pattern": pat_text,
                "context_lines": context_lines,
                "matched_count": len(matched_indices),
                "total_instructions_scanned": total_scanned,
            }

        rows_truncated = False
        if selective and len(instructions) > effective_max_instructions:
            rows_truncated = True
            last_kept = instructions[effective_max_instructions - 1]
            instructions = instructions[:effective_max_instructions]
            last_index = next(
                (i for i, row in enumerate(scanned_rows) if row is last_kept), None
            )
            if last_index is not None and next_strs[last_index] is not None:
                next_address = next_strs[last_index]
            truncated = True

        hint: str | None = None
        if rows_truncated:
            hint = (
                "返回行数已达 max_instructions 上限；收窄 filter_pattern/extract.mnemonics，"
                "或从 next_address 继续。"
            )
        elif not selective and (
            len(instructions) > _DISASM_HINT_THRESHOLD or truncated
        ):
            hint = (
                "大范围反汇编建议使用 filter_pattern 或 extract={\"mnemonics\": [\"bl\", \"blr\"]}"
                "（最大 131072 字节），或使用 inspect(kind='call_sites') 获取调用点。"
            )

        chunks = max(1, -(-consumed // _DISASM_CHUNK_BYTES)) if consumed else 0

        return {
            "requested_address": str(resolved),
            "length": effective_length,
            "length_bytes": effective_length,
            "max_instructions": effective_max_instructions,
            "bytes_disassembled": consumed,
            "count": len(instructions),
            "instruction_count": len(instructions),
            "complete": complete,
            "truncated": truncated,
            "stop_reason": stop_reason,
            "stopped_reason": None if complete else stop_reason,
            "next_address": next_address,
            "chunks": chunks,
            **({"hint": hint} if hint else {}),
            **extract_meta,
            **filter_meta,
            "instructions": instructions,
        }

    definitions = (
        ToolDefinition(
            "memory_blocks_list",
            """列出程序的全部内存块及访问属性。

输入输出与副作用：输入程序会话标识；返回块名、地址范围、大小和读写执行属性；只读。

何时使用：判断代码与数据布局或选择读取范围时调用；读取实际字节时改用 memory_read。
""",
            memory_blocks_list,
        ),
        ToolDefinition(
            "memory_read",
            """从程序内存读取有界字节序列。

输入输出与副作用：输入程序会话标识、地址和长度；默认返回十六进制字节；可选解释最多 4096 字节为 ASCII 和指定字节序的 1/2/4/8 字节无符号值；可选 resolve_fixups=true 时对 Mach-O chained fixups（LC_DYLD_CHAINED_FIXUPS）的 8 字节指针槽附加 resolved_fixups（slot/raw/kind/target，rebase 解码为真实 VA，bind 给出 ordinal），原始 hex 字节保持不变；只读，原始读取最多 1 MiB。

何时使用：需要原始字节、字符串线索、整数或指针候选时调用；只需查看内存布局时改用 memory_blocks_list，机器指令用 instructions_list。
""",
            memory_read,
        ),
        ToolDefinition(
            "disassemble_range",
            """只读反汇编指定地址起连续字节范围的机器指令（即使地址不在任何 Ghidra 函数或未建立指令单元也可反汇编）。

输入输出与副作用：输入程序会话标识、起始地址（或 start/end 别名）、length/length_bytes（默认 64；未过滤最大 65536 字节，提供 filter_pattern 或 extract 时最大 131072 字节，内部按 16 KiB 分块扫描）与可选 max_instructions（length≤16384 时默认 max(64, min(4096, length))，更大范围默认 2000，最大 4096 条；超限时返回 truncated、next_address 与 hint）；可选 filter_pattern（正则，配合 context_lines）与 extract={"mnemonics": ["bl","blr","adrp"], "window": 2, "max_matches": 200}（按小写助记符精确匹配，返回 matches 及 window 行上下文）；优先读取既有 Listing 指令，对未定义/OLLVM 平坦化孤立代码块使用只读 PseudoDisassembler 即时解码，不修改程序数据库也无需写锁；返回每条指令的地址、长度、原始字节、助记符、文本、流类型与来源，以及显式 complete、truncated、stop_reason 与 next_address。

何时使用：在 ghidra_exec 或分析 OLLVM 孤立基本块、未定义函数区域、shellcode 或间接跳转目标时直接查看指令；查看已定义函数内指令分页改用 instructions_list。
""",
            disassemble_range,
            annotations=ToolAnnotations(
                readOnlyHint=True,
                destructiveHint=False,
                idempotentHint=True,
                openWorldHint=False,
            ),
        ),
        ToolDefinition(
            "functions_list",
            """按地址顺序分页列出已定义函数，并可按名称片段与地址范围（start_address/end_address 或 start/end）过滤。

输入输出与副作用：输入程序会话标识、偏移、数量、可选名称片段与可选起止地址范围；返回名称、入口、签名及外部或 thunk 属性；只读。

何时使用：浏览函数集合或寻找候选目标时调用；已知函数内地址并需单项详情时改用 function_get；若候选函数过多需要按逆向目标快速排序且服务端启用了分诊插件，可配合 triage_rank_functions。
""",
            functions_list,
        ),
        ToolDefinition(
            "function_get",
            """读取包含指定地址的函数详情。

输入输出与副作用：输入程序会话标识和地址；返回 contained 或 unassigned 解析状态，命中时包含函数详情，未命中时明确说明地址不在 Ghidra Function body；只读。

何时使用：已知地址并需要所属函数时调用；需要遍历或分页发现函数时改用 functions_list。
            """,
            function_get,
            contract_version=2,
        ),
    )
    for definition in definitions:
        registry.register(definition)
