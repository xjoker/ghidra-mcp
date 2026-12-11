"""零拷贝 ARM64 拆分立即数（MOVZ/MOVN + MOVK）常量搜索引擎。"""

from __future__ import annotations

from dataclasses import dataclass
import mmap
import re
import struct
from typing import Any

from .memory_cache import (
    MappedBlockMeta,
    MemoryMirror,
    _format_hex_address,
    _is_overlay_block,
    _lease_mapping,
    _parse_hex_address,
)

MAX_UINT64 = 0xFFFFFFFFFFFFFFFF
MAX_UINT32 = 0xFFFFFFFF
_HEX_RE = re.compile(r"^[0-9a-fA-F_]+$")
_HEX_ALPHA_RE = re.compile(r"[a-fA-F]")

# ARM64 Move Wide (Immediate) opcodes (mask 0x7F800000)
_MOV_WIDE_MASK = 0x7F800000
_MOVN_BASE = 0x12800000
_MOVZ_BASE = 0x52800000
_MOVK_BASE = 0x72800000


@dataclass(frozen=True, slots=True)
class Arm64ImmMatch:
    address: str
    end_address: str
    start_offset: int
    register: str
    instructions: tuple[str, ...]


def parse_immediate_value(value: str | int) -> int:
    """解析 32/64 位无符号立即数（支持 int、0x 前缀、纯十六进制串及十进制串）。"""

    if isinstance(value, bool):
        raise ValueError("value 不得为布尔值")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("value 不能为空")
        if text.startswith("-"):
            raise ValueError("value 必须为无符号非负整数")
        if text.startswith("+"):
            text = text[1:].strip()
            if not text:
                raise ValueError("value 不能为空")
        lowered = text.lower()
        try:
            if lowered.startswith(("0x", "0b", "0o")):
                parsed = int(text, 0)
            elif _HEX_RE.fullmatch(text) and (
                _HEX_ALPHA_RE.search(text) is not None
                or (len(text) > 1 and text.startswith("0"))
            ):
                parsed = int(text, 16)
            else:
                parsed = int(text, 0)
        except ValueError as exc:
            raise ValueError(f"无法解析立即数：{value!r}") from exc
    else:
        raise ValueError(f"不支持的立即数类型：{type(value).__name__}")

    if not 0 <= parsed <= MAX_UINT64:
        raise ValueError(f"立即数超出 64 位无符号范围 (0..0x{MAX_UINT64:x})：{value!r}")
    return parsed


def format_move_wide_insn(op: str, sf: int, rd: int, imm16: int, hw: int) -> str:
    reg = f"x{rd}" if sf else f"w{rd}"
    if hw:
        return f"{op} {reg}, #{imm16:#x}, lsl #{hw * 16}"
    return f"{op} {reg}, #{imm16:#x}"


def _make_needle3(sf: int, opc_byte3_base: int, hw: int, imm16: int) -> bytes:
    """构造小端 ARM64 Move Wide 指令的 [byte1, byte2, byte3] 精确 3 字节锚点。"""

    byte1 = (imm16 >> 3) & 0xFF
    byte2 = 0x80 | ((hw & 0x3) << 5) | ((imm16 >> 11) & 0x1F)
    byte3 = opc_byte3_base | (0x80 if sf else 0x00)
    return bytes((byte1, byte2, byte3))


def build_start_needles(target: int) -> list[tuple[bytes, int, int, int, int]]:
    """生成可能作为 `target` 构造起点的 (needle3, sf, is_movn, hw, imm16) 列表。"""

    lanes = tuple((target >> (16 * i)) & 0xFFFF for i in range(4))
    inv_lanes = tuple((~lane) & 0xFFFF for lane in lanes)
    needles: list[tuple[bytes, int, int, int, int]] = []
    seen: set[bytes] = set()

    def _add(sf: int, is_movn: int, hw: int, imm16: int) -> None:
        base = 0x12 if is_movn else 0x52
        needle = _make_needle3(sf, base, hw, imm16)
        if needle not in seen:
            seen.add(needle)
            needles.append((needle, sf, is_movn, hw, imm16))

    if target <= MAX_UINT32:
        # 32-bit MOVZ (sf=0) & 64-bit MOVZ (sf=1)
        if target == 0:
            _add(0, 0, 0, 0)
            _add(0, 0, 1, 0)
            for hw in range(4):
                _add(1, 0, hw, 0)
        else:
            for hw in (0, 1):
                if lanes[hw] != 0:
                    _add(0, 0, hw, lanes[hw])
                    _add(1, 0, hw, lanes[hw])
        # 32-bit MOVN (sf=0): ~imm16 sets other lane to 0xFFFF (can be fixed by MOVK)
        if target == MAX_UINT32:
            _add(0, 1, 0, 0)
            _add(0, 1, 1, 0)
        else:
            for hw in (0, 1):
                if lanes[hw] != 0xFFFF:
                    _add(0, 1, hw, inv_lanes[hw])
    else:
        # 64-bit target (> 0xFFFFFFFF): 32-bit instructions zero upper 32 bits, so sf must be 1.
        for hw in range(4):
            if lanes[hw] != 0:
                _add(1, 0, hw, lanes[hw])
        if target == MAX_UINT64:
            for hw in range(4):
                _add(1, 1, hw, 0)
        else:
            for hw in range(4):
                if lanes[hw] != 0xFFFF:
                    _add(1, 1, hw, inv_lanes[hw])

    return needles


def _is_control_flow(word: int) -> bool:
    """判断 ARM64 指令是否为分支、调用、返回或异常指令。"""

    if (word & 0x7C000000) == 0x14000000:  # B / BL
        return True
    if (word & 0xFF000010) == 0x54000000:  # B.cond
        return True
    if (word & 0x7E000000) in (0x34000000, 0x36000000):  # CBZ/CBNZ, TBZ/TBNZ
        return True
    if (word & 0xFE000000) == 0xD6000000:  # BR / BLR / RET / ERET / DRPS
        return True
    if (word & 0xFF000000) == 0xD4000000:  # SVC / HVC / SMC / BRK / HLT
        return True
    return False


def _overwrites_gpr(word: int, rd: int) -> bool:
    """保守判断非 MOVK 指令是否改写了通用寄存器 rd（避免误判 STR/CMP/NOP）。"""

    # Data Processing - Immediate (ADR/ADRP, ADD/SUB imm, logical imm, MOVZ/MOVN, BFM, EXTR)
    if (word & 0x1C000000) == 0x10000000:
        return (word & 0x1F) == rd

    # Data Processing - Register (ADD/SUB reg, logical reg, CSEL, MUL/DIV, shifts)
    if (word & 0x0E000000) == 0x0A000000:
        return (word & 0x1F) == rd

    # Loads & Stores
    if (word & 0x0A000000) == 0x08000000:
        # SIMD/FP loads/stores have V=1 (bit 26) and do not write GPR Rd
        if (word >> 26) & 1:
            return False
        # Load/Store Pair (LDP has bit 22 == 1, writes Rt and Rt2)
        if (word & 0x3A000000) == 0x28000000:
            if (word >> 22) & 1:
                return (word & 0x1F) == rd or ((word >> 10) & 0x1F) == rd
            return False
        # Load Register (literal): LDR Wt/Xt/SW
        if (word & 0x3B000000) == 0x18000000:
            return (word & 0x1F) == rd
        # Load/Store Register (unsigned offset / pre / post / reg offset / unscaled)
        if (word & 0x3B000000) in (0x38000000, 0x39000000):
            # opc != 0 means load (LDR/LDRB/LDRH/LDRSW/LDRSH/LDRSB); opc == 0 is STR/STRB/STRH
            if ((word >> 22) & 0x3) != 0:
                return (word & 0x1F) == rd
            return False
        # Load/Store Exclusive / Atomic (bit 22 == 1 is load)
        if (word & 0x3F000000) == 0x08000000:
            if (word >> 22) & 1:
                return (word & 0x1F) == rd
            return False
    return False


def scan_buffer_arm64_immediates(
    buf: bytes | bytearray | mmap.mmap,
    *,
    buf_start: int,
    buf_end: int,
    base_address: int,
    address_template: str,
    target: int,
    window: int = 8,
    needles: list[tuple[bytes, int, int, int, int]] | None = None,
) -> list[Arm64ImmMatch]:
    """零拷贝扫描 ``buf[buf_start:buf_end]`` 中构造 ``target`` 的 ARM64 MOVZ/MOVN+MOVK 序列。"""

    if buf_end - buf_start < 4:
        return []
    active_needles = build_start_needles(target) if needles is None else needles
    if not active_needles:
        return []

    unpack_u32 = struct.unpack_from
    raw_hits: dict[int, Arm64ImmMatch] = {}

    for needle, sf, is_movn, hw, expected_imm16 in active_needles:
        search_pos = buf_start + 1
        while (hit_pos := buf.find(needle, search_pos, buf_end)) >= 0:
            search_pos = hit_pos + 1
            insn_off = hit_pos - 1
            rel_off = insn_off - buf_start
            start_addr = base_address + rel_off
            if (start_addr & 3) != 0 or insn_off + 4 > buf_end:
                continue

            word = unpack_u32("<I", buf, insn_off)[0]
            if ((word >> 5) & 0xFFFF) != expected_imm16:
                continue
            rd = word & 0x1F
            if rd == 31:
                continue

            if is_movn:
                if sf:
                    val = (~(expected_imm16 << (hw * 16))) & MAX_UINT64
                else:
                    val = (~(expected_imm16 << (hw * 16))) & MAX_UINT32
                op_name = "movn"
            else:
                val = expected_imm16 << (hw * 16)
                op_name = "movz"

            cur_sf = sf
            written_lanes = 1 << hw
            seq_insns = [format_move_wide_insn(op_name, sf, rd, expected_imm16, hw)]
            end_addr = start_addr

            # 向前追踪最多 window 条指令，合并后续对同一 rd 的 MOVK 更新
            for step in range(1, window + 1):
                next_off = insn_off + step * 4
                if next_off + 4 > buf_end:
                    break
                next_word = unpack_u32("<I", buf, next_off)[0]
                if _is_control_flow(next_word):
                    break
                op_masked = next_word & _MOV_WIDE_MASK
                if op_masked == _MOVK_BASE:
                    next_rd = next_word & 0x1F
                    if next_rd == rd:
                        next_sf = (next_word >> 31) & 1
                        next_hw = (next_word >> 21) & 0x3
                        if next_sf == 0 and next_hw >= 2:
                            break
                        if written_lanes & (1 << next_hw):
                            break
                        next_imm16 = (next_word >> 5) & 0xFFFF
                        shift = next_hw * 16
                        if next_sf:
                            val = (val & ~(0xFFFF << shift)) | (next_imm16 << shift)
                        else:
                            val = ((val & MAX_UINT32) & ~(0xFFFF << shift)) | (next_imm16 << shift)
                        cur_sf = next_sf
                        written_lanes |= 1 << next_hw
                        end_addr = start_addr + step * 4
                        seq_insns.append(
                            format_move_wide_insn("movk", next_sf, rd, next_imm16, next_hw)
                        )
                        continue
                if _overwrites_gpr(next_word, rd):
                    break

            if val == target and start_addr not in raw_hits:
                reg_name = f"x{rd}" if cur_sf else f"w{rd}"
                raw_hits[start_addr] = Arm64ImmMatch(
                    address=_format_hex_address(start_addr, address_template),
                    end_address=_format_hex_address(end_addr, address_template),
                    start_offset=start_addr,
                    register=reg_name,
                    instructions=tuple(seq_insns),
                )

    if len(raw_hits) <= 1:
        return list(raw_hits.values())
    return [raw_hits[addr] for addr in sorted(raw_hits)]


def scan_mirror_arm64_immediates(
    mirror: MemoryMirror,
    target: int,
    *,
    window: int = 8,
    allowed_ranges: set[tuple[int, int]] | None = None,
) -> list[Arm64ImmMatch] | None:
    """在只读 mmap 镜像中零拷贝扫描 ARM64 拆分立即数；镜像不可用时返回 None。"""

    needles = build_start_needles(target)
    with _lease_mapping(mirror) as mm:
        if mm is None:
            return None
        has_non_overlay = any(not _is_overlay_block(blk) and blk.size > 0 for blk in mirror.blocks)
        results: list[Arm64ImmMatch] = []
        for blk in mirror.blocks:
            if blk.size < 4:
                continue
            if has_non_overlay and _is_overlay_block(blk):
                continue
            blk_start = _parse_hex_address(blk.start_text)
            if blk_start is None:
                continue
            if allowed_ranges is not None and (blk_start, blk.size) not in allowed_ranges:
                continue
            results.extend(
                scan_buffer_arm64_immediates(
                    mm,
                    buf_start=blk.file_offset,
                    buf_end=blk.file_offset + blk.size,
                    base_address=blk_start,
                    address_template=blk.start_text,
                    target=target,
                    window=window,
                    needles=needles,
                )
            )
        results.sort(key=lambda item: item.start_offset)
        return results


def find_mirror_block_for(
    mirror: MemoryMirror,
    *,
    start_val: int,
    size: int,
    space_name: str = "",
) -> MappedBlockMeta | None:
    """在 MemoryMirror 中定位与指定内存块对应的 MappedBlockMeta。"""

    fallback: MappedBlockMeta | None = None
    for blk in mirror.blocks:
        if blk.size != size:
            continue
        blk_start = _parse_hex_address(blk.start_text)
        if blk_start != start_val:
            continue
        if space_name and blk.space_name and blk.space_name == space_name:
            return blk
        if fallback is None:
            fallback = blk
    return fallback
