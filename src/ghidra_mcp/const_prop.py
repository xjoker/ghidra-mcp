"""Fast intra-basic-block ARM64 concrete constant-propagation engine.

Recovers multi-instruction computed constants assembled via MOVZ/MOVN/MOVK and
ALU/shift/multiply instructions directly from raw ARM64 machine code (bytes,
memoryview, or MemoryMirror) with zero JVM or decompiler calls, samples them at
comparison/call/select sinks, and matches them against candidate names via
``apihash_floss``.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
import mmap
import struct
import sys
import time

from .apihash_floss import compute_hash
from .arm64_imm import (
    MAX_UINT32,
    MAX_UINT64,
    _decode_bitmask_imm,
    _is_control_flow,
    parse_immediate_value,
)
from .memory_cache import (
    MemoryMirror,
    _is_overlay_block,
    _lease_mapping,
    _parse_hex_address,
)

MAX_CHAIN_LEN = 64
DEFAULT_HASH_ALGORITHMS: tuple[str, ...] = (
    "java_hashcode",
    "fnv1a_32",
    "murmur3_32",
    "crc32",
)
_ALGO_ALIASES: dict[str, str] = {
    "java_hashcode": "java_string_hashcode",
}

_UNPACK_U32 = struct.Struct("<I").unpack_from
_IS_LITTLE_ENDIAN = sys.byteorder == "little"


@dataclass(frozen=True, slots=True)
class _TrackedReg:
    value: int
    width: int  # 32 or 64
    origin_pcs: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class ComputedConstHit:
    """A concrete constant observed at an ARM64 sink instruction."""

    value: int
    address: int
    sink_kind: str
    register: str
    chain_addresses: tuple[int, ...]
    width: int = 32
    negated: bool = False

    @property
    def signed_value(self) -> int:
        sign_bit = 1 << (self.width - 1)
        if self.value >= sign_bit:
            return self.value - (1 << self.width)
        return self.value

    def to_dict(self) -> dict[str, object]:
        return {
            "value": self.value,
            "signed_value": self.signed_value,
            "value_hex": f"0x{self.value:0{self.width // 4}x}",
            "address": self.address,
            "sink_kind": self.sink_kind,
            "register": self.register,
            "width": self.width,
            "negated": self.negated,
            "chain_addresses": list(self.chain_addresses),
        }


@dataclass(frozen=True, slots=True)
class HashMatch:
    """A candidate symbol name whose hash matches one or more computed constants."""

    name: str
    algorithm: str
    hash_value: int
    hits: tuple[ComputedConstHit, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "algorithm": self.algorithm,
            "hash_value": self.hash_value,
            "hits": [hit.to_dict() for hit in self.hits],
        }


def _sign_extend(val: int, bits: int) -> int:
    sign_bit = 1 << (bits - 1)
    if val & sign_bit:
        return val - (1 << bits)
    return val


def _apply_shift(val: int, width: int, shift_type: int, amount: int) -> int:
    mask = MAX_UINT64 if width == 64 else MAX_UINT32
    v = val & mask
    if amount == 0:
        return v
    if shift_type == 0:  # LSL
        return (v << amount) & mask
    if shift_type == 1:  # LSR
        return v >> amount
    if shift_type == 2:  # ASR
        signed = _sign_extend(v, width)
        return (signed >> amount) & mask
    # shift_type == 3: ROR
    amt = amount & (width - 1)
    if amt == 0:
        return v
    return ((v >> amt) | (v << (width - amt))) & mask


def _apply_extend(val: int, width: int, option: int, amount: int) -> int:
    """Apply ARM64 extended-register extension (UXTB..SXTX) followed by LSL #amount."""

    mask = MAX_UINT64 if width == 64 else MAX_UINT32
    if option == 0:  # UXTB
        ext = val & 0xFF
    elif option == 1:  # UXTH
        ext = val & 0xFFFF
    elif option == 2:  # UXTW
        ext = val & MAX_UINT32
    elif option == 3:  # UXTX
        ext = val & MAX_UINT64
    elif option == 4:  # SXTB
        ext = _sign_extend(val & 0xFF, 8)
    elif option == 5:  # SXTH
        ext = _sign_extend(val & 0xFFFF, 16)
    elif option == 6:  # SXTW
        ext = _sign_extend(val & MAX_UINT32, 32)
    else:  # SXTX
        ext = _sign_extend(val & MAX_UINT64, 64)
    return (ext << amount) & mask


def _merge_origins(*chains: tuple[int, ...], pc: int) -> tuple[int, ...]:
    merged: list[int] = []
    seen: set[int] = set()
    for chain in chains:
        for addr in chain:
            if addr not in seen:
                seen.add(addr)
                merged.append(addr)
    if pc not in seen:
        merged.append(pc)
    if len(merged) > MAX_CHAIN_LEN:
        merged = merged[-MAX_CHAIN_LEN:]
    return tuple(merged)


def _read_reg(regs: dict[int, _TrackedReg], idx: int, sf: int) -> tuple[int, tuple[int, ...]] | None:
    """Read GPR *idx* where 31 is XZR/WZR (= 0)."""

    if idx == 31:
        return (0, ())
    tr = regs.get(idx)
    if tr is None:
        return None
    val = tr.value if sf else (tr.value & MAX_UINT32)
    return (val, tr.origin_pcs)


def _read_reg_sp(regs: dict[int, _TrackedReg], idx: int, sf: int) -> tuple[int, tuple[int, ...]] | None:
    """Read GPR *idx* where 31 is SP (unknown)."""

    if idx == 31:
        return None
    tr = regs.get(idx)
    if tr is None:
        return None
    val = tr.value if sf else (tr.value & MAX_UINT32)
    return (val, tr.origin_pcs)


def _collect_branch_targets(
    words: Sequence[int],
    base_address: int,
) -> set[int]:
    """Pre-scan ARM64 PC-relative branches to identify intra-buffer basic-block labels."""

    end_address = base_address + len(words) * 4
    targets: set[int] = set()
    for idx, word in enumerate(words):
        op_top = word & 0x7C000000
        if op_top == 0x14000000:  # B / BL
            imm26 = _sign_extend(word & 0x03FFFFFF, 26)
            target = base_address + idx * 4 + (imm26 << 2)
        elif (word & 0xFF000010) == 0x54000000:  # B.cond
            imm19 = _sign_extend((word >> 5) & 0x7FFFF, 19)
            target = base_address + idx * 4 + (imm19 << 2)
        elif (word & 0x7E000000) == 0x34000000:  # CBZ / CBNZ
            imm19 = _sign_extend((word >> 5) & 0x7FFFF, 19)
            target = base_address + idx * 4 + (imm19 << 2)
        elif (word & 0x7E000000) == 0x36000000:  # TBZ / TBNZ
            imm14 = _sign_extend((word >> 5) & 0x3FFF, 14)
            target = base_address + idx * 4 + (imm14 << 2)
        else:
            continue
        if base_address <= target < end_address:
            targets.add(target)
    return targets


def _clear_written_gprs_for_unhandled(regs: dict[int, _TrackedReg], word: int) -> None:
    """Conservatively clear GPR(s) written by an unhandled ARM64 instruction."""

    # Data Processing - Immediate (ADR/ADRP, EXTR, etc.)
    if (word & 0x1C000000) == 0x10000000:
        regs.pop(word & 0x1F, None)
        return

    # Data Processing - Register (SDIV/UDIV, ADC/SBC, etc.)
    if (word & 0x0E000000) == 0x0A000000:
        regs.pop(word & 0x1F, None)
        return

    # Loads & Stores
    if (word & 0x0A000000) == 0x08000000:
        is_simd = (word >> 26) & 1
        # Load/Store Pair (LDP/STP)
        if (word & 0x3A000000) == 0x28000000:
            if not is_simd and ((word >> 22) & 1):  # LDP
                regs.pop(word & 0x1F, None)
                regs.pop((word >> 10) & 0x1F, None)
            # Pre-index (11) or post-index (01) writes back Rn
            if ((word >> 23) & 0x3) in (1, 3):
                regs.pop((word >> 5) & 0x1F, None)
            return
        # Load Register (literal)
        if (word & 0x3B000000) == 0x18000000:
            if not is_simd:
                regs.pop(word & 0x1F, None)
            return
        # Load/Store Register (unsigned offset / pre / post / reg offset / unscaled)
        if (word & 0x3B000000) in (0x38000000, 0x39000000):
            if not is_simd and ((word >> 22) & 0x3) != 0:  # load
                regs.pop(word & 0x1F, None)
            # Pre/post-index writeback (bit 24 == 0, bit 21 == 0, bits 11..10 in (1, 3))
            if ((word >> 24) & 1) == 0 and ((word >> 21) & 1) == 0 and ((word >> 10) & 0x3) in (1, 3):
                regs.pop((word >> 5) & 0x1F, None)
            return
        # Load/Store Exclusive / Atomic
        if (word & 0x3F000000) == 0x08000000:
            regs.pop(word & 0x1F, None)
            regs.pop((word >> 10) & 0x1F, None)
            regs.pop((word >> 16) & 0x1F, None)
            return
        return

    # MRS (system register read into Xt)
    if (word & 0xFFF00000) == 0xD5300000:
        regs.pop(word & 0x1F, None)
        return

    # Scalar FP-to-GPR conversions / FMOV Wd/Xd, Sn/Dn
    if (word & 0x1F200000) == 0x1E200000:
        regs.pop(word & 0x1F, None)
        return

    # Advanced SIMD UMOV / SMOV to GPR
    if (word & 0x1FE00400) == 0x0E000400:
        regs.pop(word & 0x1F, None)
        return


def _as_u32_words(buf: bytes | bytearray | memoryview | mmap.mmap) -> Sequence[int]:
    """View *buf* as a sequence of little-endian uint32 instruction words."""

    n_words = len(buf) // 4
    if n_words == 0:
        return ()
    aligned_len = n_words * 4
    if _IS_LITTLE_ENDIAN:
        mv = memoryview(buf)
        if len(mv) != aligned_len:
            mv = mv[:aligned_len]
        return mv.cast("I")
    unpack = _UNPACK_U32
    return [unpack(buf, off)[0] for off in range(0, aligned_len, 4)]


def _scan_arm64_buffer(
    buf: bytes | bytearray | memoryview | mmap.mmap,
    *,
    base_address: int = 0,
    detect_branch_targets: bool = True,
    block_boundaries: set[int] | None = None,
) -> list[ComputedConstHit]:
    words = _as_u32_words(buf)
    if not words:
        return []
    try:
        return _scan_arm64_words(
            words,
            base_address=base_address,
            detect_branch_targets=detect_branch_targets,
            block_boundaries=block_boundaries,
        )
    finally:
        if isinstance(words, memoryview):
            words.release()


def _scan_arm64_words(
    words: Sequence[int],
    *,
    base_address: int = 0,
    detect_branch_targets: bool = True,
    block_boundaries: set[int] | None = None,
) -> list[ComputedConstHit]:

    labels: set[int] = set(block_boundaries) if block_boundaries else set()
    if detect_branch_targets:
        labels |= _collect_branch_targets(words, base_address)

    regs: dict[int, _TrackedReg] = {}
    hits: list[ComputedConstHit] = []

    def _emit_hit(
        *,
        value: int,
        address: int,
        sink_kind: str,
        reg_idx: int,
        width: int,
        chain: tuple[int, ...],
        negated: bool = False,
        emitted_keys: set[tuple[int, int, bool]] | None = None,
    ) -> None:
        if emitted_keys is not None:
            key = (reg_idx, value, negated)
            if key in emitted_keys:
                return
            emitted_keys.add(key)
        reg_name = f"x{reg_idx}" if width == 64 else f"w{reg_idx}"
        hits.append(
            ComputedConstHit(
                value=value,
                address=address,
                sink_kind=sink_kind,
                register=reg_name,
                chain_addresses=chain,
                width=width,
                negated=negated,
            )
        )

    deadline = time.monotonic() + 30.0
    for idx, word in enumerate(words):
        if (idx & 0x3FFF) == 0:
            time.sleep(0)
            if idx > 0 and time.monotonic() >= deadline:
                break
        pc = base_address + idx * 4
        if labels and pc in labels:
            regs.clear()

        # 1. Control flow: BL / BLR sample W0..W7 / X0..X7, then all control flow clears regs
        if _is_control_flow(word):
            if (word & 0xFC000000) == 0x94000000:  # BL
                for arg_idx in range(8):
                    tr = regs.get(arg_idx)
                    if tr is not None:
                        _emit_hit(
                            value=tr.value,
                            address=pc,
                            sink_kind="bl",
                            reg_idx=arg_idx,
                            width=tr.width,
                            chain=tr.origin_pcs,
                        )
            elif (word & 0xFFFFFC1F) == 0xD63F0000:  # BLR
                for arg_idx in range(8):
                    tr = regs.get(arg_idx)
                    if tr is not None:
                        _emit_hit(
                            value=tr.value,
                            address=pc,
                            sink_kind="blr",
                            reg_idx=arg_idx,
                            width=tr.width,
                            chain=tr.origin_pcs,
                        )
            regs.clear()
            continue

        # 2. Move Wide (Immediate): MOVN / MOVZ / MOVK
        if (word & 0x1F800000) == 0x12800000:
            opc = (word >> 29) & 0x3
            rd = word & 0x1F
            sf = (word >> 31) & 1
            hw = (word >> 21) & 0x3
            if opc == 1 or (sf == 0 and hw >= 2):
                if rd != 31:
                    regs.pop(rd, None)
                continue
            if rd == 31:
                continue
            imm16 = (word >> 5) & 0xFFFF
            width = 64 if sf else 32
            mask = MAX_UINT64 if sf else MAX_UINT32
            shift = hw * 16
            if opc == 2:  # MOVZ
                regs[rd] = _TrackedReg(imm16 << shift, width, (pc,))
            elif opc == 0:  # MOVN
                regs[rd] = _TrackedReg((~(imm16 << shift)) & mask, width, (pc,))
            else:  # opc == 3: MOVK
                prev = regs.get(rd)
                if prev is not None:
                    base_val = prev.value if sf else (prev.value & MAX_UINT32)
                    val = ((base_val & ~(0xFFFF << shift)) | (imm16 << shift)) & mask
                    regs[rd] = _TrackedReg(val, width, _merge_origins(prev.origin_pcs, pc=pc))
            continue

        # 3. ADD / SUB (Immediate) — includes ADDS/SUBS/CMN/CMP imm and MOV Rd, Rn (SP)
        if (word & 0x1F800000) == 0x11000000:
            sf = (word >> 31) & 1
            is_sub = (word >> 30) & 1
            s_bit = (word >> 29) & 1
            sh = (word >> 22) & 1
            imm12 = (word >> 10) & 0xFFF
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            width = 64 if sf else 32
            mask = MAX_UINT64 if sf else MAX_UINT32
            imm_val = (imm12 << 12) if sh else imm12

            rn_info = _read_reg_sp(regs, rn, sf)
            if s_bit:
                sink_kind = ("cmp" if is_sub else "cmn") if rd == 31 else ("subs" if is_sub else "adds")
                if rn_info is not None:
                    rn_val, rn_chain = rn_info
                    emitted: set[tuple[int, int, bool]] = set()
                    _emit_hit(
                        value=rn_val,
                        address=pc,
                        sink_kind=sink_kind,
                        reg_idx=rn,
                        width=width,
                        chain=rn_chain,
                        emitted_keys=emitted,
                    )
                    if sink_kind == "cmn":
                        neg_val = (-rn_val) & mask
                        if neg_val != rn_val:
                            _emit_hit(
                                value=neg_val,
                                address=pc,
                                sink_kind=sink_kind,
                                reg_idx=rn,
                                width=width,
                                chain=rn_chain,
                                negated=True,
                                emitted_keys=emitted,
                            )
            if rd != 31:
                if rn_info is not None:
                    rn_val, rn_chain = rn_info
                    res = ((rn_val - imm_val) if is_sub else (rn_val + imm_val)) & mask
                    regs[rd] = _TrackedReg(res, width, _merge_origins(rn_chain, pc=pc))
                else:
                    regs.pop(rd, None)
            continue

        # 4. ADD / SUB (Shifted Register) — includes ADDS/SUBS/CMP/CMN/NEG/NEGS
        if (word & 0x1F200000) == 0x0B000000:
            sf = (word >> 31) & 1
            is_sub = (word >> 30) & 1
            s_bit = (word >> 29) & 1
            shift_type = (word >> 22) & 0x3
            rm = (word >> 16) & 0x1F
            imm6 = (word >> 10) & 0x3F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            width = 64 if sf else 32
            mask = MAX_UINT64 if sf else MAX_UINT32

            if shift_type == 3 or (sf == 0 and imm6 >= 32):
                if rd != 31:
                    regs.pop(rd, None)
                continue

            rn_info = _read_reg(regs, rn, sf)
            rm_info = _read_reg(regs, rm, sf)

            if s_bit:
                sink_kind = ("cmp" if is_sub else "cmn") if rd == 31 else ("subs" if is_sub else "adds")
                emitted_sr: set[tuple[int, int, bool]] = set()
                if rn != 31 and rn_info is not None:
                    rn_val, rn_chain = rn_info
                    _emit_hit(
                        value=rn_val,
                        address=pc,
                        sink_kind=sink_kind,
                        reg_idx=rn,
                        width=width,
                        chain=rn_chain,
                        emitted_keys=emitted_sr,
                    )
                    if sink_kind == "cmn":
                        neg_val = (-rn_val) & mask
                        if neg_val != rn_val:
                            _emit_hit(
                                value=neg_val,
                                address=pc,
                                sink_kind=sink_kind,
                                reg_idx=rn,
                                width=width,
                                chain=rn_chain,
                                negated=True,
                                emitted_keys=emitted_sr,
                            )
                if rm != 31 and rm_info is not None:
                    rm_raw, rm_chain = rm_info
                    rm_val = _apply_shift(rm_raw, width, shift_type, imm6)
                    _emit_hit(
                        value=rm_val,
                        address=pc,
                        sink_kind=sink_kind,
                        reg_idx=rm,
                        width=width,
                        chain=rm_chain,
                        emitted_keys=emitted_sr,
                    )
                    if sink_kind == "cmn":
                        neg_val = (-rm_val) & mask
                        if neg_val != rm_val:
                            _emit_hit(
                                value=neg_val,
                                address=pc,
                                sink_kind=sink_kind,
                                reg_idx=rm,
                                width=width,
                                chain=rm_chain,
                                negated=True,
                                emitted_keys=emitted_sr,
                            )

            if rd != 31:
                if rn_info is not None and rm_info is not None:
                    rn_val, rn_chain = rn_info
                    rm_raw, rm_chain = rm_info
                    rm_shifted = _apply_shift(rm_raw, width, shift_type, imm6)
                    res = ((rn_val - rm_shifted) if is_sub else (rn_val + rm_shifted)) & mask
                    regs[rd] = _TrackedReg(res, width, _merge_origins(rn_chain, rm_chain, pc=pc))
                else:
                    regs.pop(rd, None)
            continue

        # 5. ADD / SUB (Extended Register)
        if (word & 0x1FE00000) == 0x0B200000:
            sf = (word >> 31) & 1
            is_sub = (word >> 30) & 1
            s_bit = (word >> 29) & 1
            rm = (word >> 16) & 0x1F
            option = (word >> 13) & 0x7
            imm3 = (word >> 10) & 0x7
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            width = 64 if sf else 32
            mask = MAX_UINT64 if sf else MAX_UINT32

            if imm3 > 4:
                if rd != 31:
                    regs.pop(rd, None)
                continue

            rn_info = _read_reg_sp(regs, rn, sf)
            rm_sf = 1 if (option & 3) == 3 else 0
            rm_info = _read_reg(regs, rm, rm_sf)

            if s_bit:
                sink_kind = ("cmp" if is_sub else "cmn") if rd == 31 else ("subs" if is_sub else "adds")
                emitted_ext: set[tuple[int, int, bool]] = set()
                if rn_info is not None:
                    rn_val, rn_chain = rn_info
                    _emit_hit(
                        value=rn_val,
                        address=pc,
                        sink_kind=sink_kind,
                        reg_idx=rn,
                        width=width,
                        chain=rn_chain,
                        emitted_keys=emitted_ext,
                    )
                    if sink_kind == "cmn":
                        neg_val = (-rn_val) & mask
                        if neg_val != rn_val:
                            _emit_hit(
                                value=neg_val,
                                address=pc,
                                sink_kind=sink_kind,
                                reg_idx=rn,
                                width=width,
                                chain=rn_chain,
                                negated=True,
                                emitted_keys=emitted_ext,
                            )
                if rm != 31 and rm_info is not None:
                    rm_raw, rm_chain = rm_info
                    rm_ext = _apply_extend(rm_raw, width, option, imm3)
                    _emit_hit(
                        value=rm_ext,
                        address=pc,
                        sink_kind=sink_kind,
                        reg_idx=rm,
                        width=width,
                        chain=rm_chain,
                        emitted_keys=emitted_ext,
                    )
                    if sink_kind == "cmn":
                        neg_val = (-rm_ext) & mask
                        if neg_val != rm_ext:
                            _emit_hit(
                                value=neg_val,
                                address=pc,
                                sink_kind=sink_kind,
                                reg_idx=rm,
                                width=width,
                                chain=rm_chain,
                                negated=True,
                                emitted_keys=emitted_ext,
                            )

            if rd != 31:
                if rn_info is not None and rm_info is not None:
                    rn_val, rn_chain = rn_info
                    rm_raw, rm_chain = rm_info
                    rm_ext = _apply_extend(rm_raw, width, option, imm3)
                    res = ((rn_val - rm_ext) if is_sub else (rn_val + rm_ext)) & mask
                    regs[rd] = _TrackedReg(res, width, _merge_origins(rn_chain, rm_chain, pc=pc))
                else:
                    regs.pop(rd, None)
            continue

        # 6. Logical (Immediate): AND / ORR / EOR / ANDS (incl. MOV Rd, #imm = ORR Rd, XZR, #imm)
        if (word & 0x1F800000) == 0x12000000:
            sf = (word >> 31) & 1
            opc = (word >> 29) & 0x3
            n_bit = (word >> 22) & 1
            immr = (word >> 16) & 0x3F
            imms = (word >> 10) & 0x3F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            width = 64 if sf else 32
            mask = MAX_UINT64 if sf else MAX_UINT32

            imm_val = _decode_bitmask_imm(sf, n_bit, imms, immr)
            if imm_val is None:
                if rd != 31:
                    regs.pop(rd, None)
                continue

            rn_info = _read_reg(regs, rn, sf)
            if rd != 31:
                if rn_info is not None:
                    rn_val, rn_chain = rn_info
                    if opc in (0, 3):  # AND / ANDS
                        res = (rn_val & imm_val) & mask
                    elif opc == 1:  # ORR
                        res = (rn_val | imm_val) & mask
                    else:  # opc == 2: EOR
                        res = (rn_val ^ imm_val) & mask
                    regs[rd] = _TrackedReg(res, width, _merge_origins(rn_chain, pc=pc))
                else:
                    regs.pop(rd, None)
            continue

        # 7. Logical (Shifted Register): AND/BIC/ORR/ORN/EOR/EON/ANDS/BICS (incl. MOV, MVN)
        if (word & 0x1F000000) == 0x0A000000:
            sf = (word >> 31) & 1
            opc = (word >> 29) & 0x3
            shift_type = (word >> 22) & 0x3
            invert = (word >> 21) & 1
            rm = (word >> 16) & 0x1F
            imm6 = (word >> 10) & 0x3F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            width = 64 if sf else 32
            mask = MAX_UINT64 if sf else MAX_UINT32

            if sf == 0 and imm6 >= 32:
                if rd != 31:
                    regs.pop(rd, None)
                continue

            if rd == 31:
                continue

            rn_info = _read_reg(regs, rn, sf)
            rm_info = _read_reg(regs, rm, sf)
            if rn_info is not None and rm_info is not None:
                rn_val, rn_chain = rn_info
                rm_raw, rm_chain = rm_info
                op2 = _apply_shift(rm_raw, width, shift_type, imm6)
                if invert:
                    op2 = (~op2) & mask
                if opc in (0, 3):  # AND / BIC / ANDS / BICS
                    res = (rn_val & op2) & mask
                elif opc == 1:  # ORR / ORN
                    res = (rn_val | op2) & mask
                else:  # EOR / EON
                    res = (rn_val ^ op2) & mask
                regs[rd] = _TrackedReg(res, width, _merge_origins(rn_chain, rm_chain, pc=pc))
            elif rn == rm and imm6 == 0 and ((opc == 2 and not invert) or (opc in (0, 3) and invert)):
                # EOR Rd, Rn, Rn == 0; BIC/BICS Rd, Rn, Rn == 0
                regs[rd] = _TrackedReg(0, width, (pc,))
            else:
                regs.pop(rd, None)
            continue

        # 8. Bitfield (SBFM / BFM / UBFM) — covers LSL/LSR/ASR imm, UBFX/SBFX/UXT*/SXT*
        if (word & 0x1F800000) == 0x13000000:
            sf = (word >> 31) & 1
            opc = (word >> 29) & 0x3
            n_bit = (word >> 22) & 1
            immr = (word >> 16) & 0x3F
            imms = (word >> 10) & 0x3F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            width = 64 if sf else 32
            mask = MAX_UINT64 if sf else MAX_UINT32

            if rd == 31:
                continue
            if opc == 3 or n_bit != sf or (sf == 0 and (immr >= 32 or imms >= 32)):
                regs.pop(rd, None)
                continue

            rn_info = _read_reg(regs, rn, sf)
            if rn_info is None:
                regs.pop(rd, None)
                continue

            rn_val, rn_chain = rn_info
            if opc == 2:  # UBFM (LSL/LSR imm, UBFX, UBFIZ, UXTB, UXTH)
                if imms >= immr:
                    len_bits = imms - immr + 1
                    res = (rn_val >> immr) & ((1 << len_bits) - 1)
                else:
                    len_bits = imms + 1
                    shift_left = width - immr
                    res = ((rn_val & ((1 << len_bits) - 1)) << shift_left) & mask
                regs[rd] = _TrackedReg(res, width, _merge_origins(rn_chain, pc=pc))
            elif opc == 0:  # SBFM (ASR imm, SBFX, SBFIZ, SXTB, SXTH, SXTW)
                if imms >= immr:
                    len_bits = imms - immr + 1
                    extracted = (rn_val >> immr) & ((1 << len_bits) - 1)
                    res = _sign_extend(extracted, len_bits) & mask
                else:
                    len_bits = imms + 1
                    shift_left = width - immr
                    extracted = _sign_extend(rn_val & ((1 << len_bits) - 1), len_bits)
                    res = (extracted << shift_left) & mask
                regs[rd] = _TrackedReg(res, width, _merge_origins(rn_chain, pc=pc))
            else:  # opc == 1: BFM
                rd_info = _read_reg(regs, rd, sf)
                if rd_info is None:
                    regs.pop(rd, None)
                else:
                    rd_val, rd_chain = rd_info
                    if imms >= immr:
                        len_bits = imms - immr + 1
                        field_mask = (1 << len_bits) - 1
                        extracted = (rn_val >> immr) & field_mask
                        res = (rd_val & ~field_mask) | extracted
                    else:
                        len_bits = imms + 1
                        shift_left = width - immr
                        field_mask = ((1 << len_bits) - 1) << shift_left
                        extracted = (rn_val & ((1 << len_bits) - 1)) << shift_left
                        res = ((rd_val & ~field_mask) | extracted) & mask
                    regs[rd] = _TrackedReg(res, width, _merge_origins(rd_chain, rn_chain, pc=pc))
            continue

        # 9. Variable Shifts (LSLV / LSRV / ASRV / RORV)
        if (word & 0x7FE0FC00) in (0x1AC02000, 0x1AC02400, 0x1AC02800, 0x1AC02C00):
            sf = (word >> 31) & 1
            rm = (word >> 16) & 0x1F
            shift_type = (word >> 10) & 0x3
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if rd == 31:
                continue
            width = 64 if sf else 32
            rn_info = _read_reg(regs, rn, sf)
            rm_info = _read_reg(regs, rm, sf)
            if rn_info is not None and rm_info is not None:
                rn_val, rn_chain = rn_info
                rm_val, rm_chain = rm_info
                amt = rm_val & (width - 1)
                res = _apply_shift(rn_val, width, shift_type, amt)
                regs[rd] = _TrackedReg(res, width, _merge_origins(rn_chain, rm_chain, pc=pc))
            else:
                regs.pop(rd, None)
            continue

        # 10. MADD / MSUB (includes MUL when o0=0, Ra=31 and MNEG when o0=1, Ra=31)
        if (word & 0x7FE00000) == 0x1B000000:
            sf = (word >> 31) & 1
            rm = (word >> 16) & 0x1F
            o0 = (word >> 15) & 1
            ra = (word >> 10) & 0x1F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if rd == 31:
                continue
            width = 64 if sf else 32
            mask = MAX_UINT64 if sf else MAX_UINT32
            rn_info = _read_reg(regs, rn, sf)
            rm_info = _read_reg(regs, rm, sf)
            ra_info = _read_reg(regs, ra, sf)
            if rn_info is not None and rm_info is not None and ra_info is not None:
                rn_val, rn_chain = rn_info
                rm_val, rm_chain = rm_info
                ra_val, ra_chain = ra_info
                prod = rn_val * rm_val
                res = ((ra_val - prod) if o0 else (ra_val + prod)) & mask
                regs[rd] = _TrackedReg(
                    res, width, _merge_origins(rn_chain, rm_chain, ra_chain, pc=pc)
                )
            else:
                regs.pop(rd, None)
            continue

        # 11. Conditional Select: CSEL / CSINC / CSINV / CSNEG
        if (word & 0x3FE00800) == 0x1A800000:
            sf = (word >> 31) & 1
            op = (word >> 30) & 1
            rm = (word >> 16) & 0x1F
            o2 = (word >> 10) & 1
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            width = 64 if sf else 32
            mask = MAX_UINT64 if sf else MAX_UINT32

            if op == 0 and o2 == 0:
                sink_kind = "csel"
            elif op == 0 and o2 == 1:
                sink_kind = "csinc"
            elif op == 1 and o2 == 0:
                sink_kind = "csinv"
            else:
                sink_kind = "csneg"

            rn_info = _read_reg(regs, rn, sf)
            rm_info = _read_reg(regs, rm, sf)
            emitted_cs: set[tuple[int, int, bool]] = set()
            if rn != 31 and rn_info is not None:
                rn_val, rn_chain = rn_info
                _emit_hit(
                    value=rn_val,
                    address=pc,
                    sink_kind=sink_kind,
                    reg_idx=rn,
                    width=width,
                    chain=rn_chain,
                    emitted_keys=emitted_cs,
                )
            if rm != 31 and rm_info is not None:
                rm_val, rm_chain = rm_info
                _emit_hit(
                    value=rm_val,
                    address=pc,
                    sink_kind=sink_kind,
                    reg_idx=rm,
                    width=width,
                    chain=rm_chain,
                    emitted_keys=emitted_cs,
                )
                if sink_kind == "csneg":
                    neg_val = (-rm_val) & mask
                    if neg_val != rm_val:
                        _emit_hit(
                            value=neg_val,
                            address=pc,
                            sink_kind=sink_kind,
                            reg_idx=rm,
                            width=width,
                            chain=rm_chain,
                            negated=True,
                            emitted_keys=emitted_cs,
                        )
                elif sink_kind == "csinv":
                    inv_val = (~rm_val) & mask
                    if inv_val != rm_val:
                        _emit_hit(
                            value=inv_val,
                            address=pc,
                            sink_kind=sink_kind,
                            reg_idx=rm,
                            width=width,
                            chain=rm_chain,
                            emitted_keys=emitted_cs,
                        )
                elif sink_kind == "csinc":
                    inc_val = (rm_val + 1) & mask
                    if inc_val != rm_val:
                        _emit_hit(
                            value=inc_val,
                            address=pc,
                            sink_kind=sink_kind,
                            reg_idx=rm,
                            width=width,
                            chain=rm_chain,
                            emitted_keys=emitted_cs,
                        )

            if rd != 31:
                regs.pop(rd, None)
            continue

        # 12. Unsupported / Load / Store / System / FP instructions
        _clear_written_gprs_for_unhandled(regs, word)

    return hits


def scan_arm64_computed_constants(
    source: bytes | bytearray | memoryview | mmap.mmap | MemoryMirror,
    *,
    base_address: int = 0,
    detect_branch_targets: bool = True,
    block_boundaries: set[int] | None = None,
    allowed_ranges: set[tuple[int, int]] | None = None,
) -> list[ComputedConstHit]:
    """Scan ARM64 machine code for intra-basic-block computed constants at sinks.

    Accepts raw ``bytes`` / ``bytearray`` / ``memoryview`` / ``mmap.mmap`` or a
    :class:`~ghidra_mcp.memory_cache.MemoryMirror` instance.
    """

    if isinstance(source, MemoryMirror):
        with _lease_mapping(source) as mm:
            if mm is None:
                return []
            has_non_overlay = any(
                not _is_overlay_block(blk) and blk.size > 0 for blk in source.blocks
            )
            results: list[ComputedConstHit] = []
            for blk in source.blocks:
                if blk.size < 4:
                    continue
                if has_non_overlay and _is_overlay_block(blk):
                    continue
                blk_start = _parse_hex_address(blk.start_text)
                if blk_start is None:
                    continue
                if allowed_ranges is not None and (blk_start, blk.size) not in allowed_ranges:
                    continue
                mv = memoryview(mm)[blk.file_offset : blk.file_offset + blk.size]
                try:
                    results.extend(
                        _scan_arm64_buffer(
                            mv,
                            base_address=blk_start,
                            detect_branch_targets=detect_branch_targets,
                            block_boundaries=block_boundaries,
                        )
                    )
                finally:
                    mv.release()
            results.sort(key=lambda item: (item.address, item.register, item.value))
            return results

    return _scan_arm64_buffer(
        source,
        base_address=base_address,
        detect_branch_targets=detect_branch_targets,
        block_boundaries=block_boundaries,
    )


class ComputedConstIndex:
    """O(1) queryable index over :class:`ComputedConstHit` records with hash matching."""

    def __init__(self, hits: Sequence[ComputedConstHit] = ()) -> None:
        self._hits: list[ComputedConstHit] = []
        self._by_value: dict[int, list[ComputedConstHit]] = {}
        if hits:
            self.extend(hits)

    @classmethod
    def from_scan(
        cls,
        source: bytes | bytearray | memoryview | mmap.mmap | MemoryMirror,
        *,
        base_address: int = 0,
        detect_branch_targets: bool = True,
        block_boundaries: set[int] | None = None,
        allowed_ranges: set[tuple[int, int]] | None = None,
    ) -> ComputedConstIndex:
        return cls(
            scan_arm64_computed_constants(
                source,
                base_address=base_address,
                detect_branch_targets=detect_branch_targets,
                block_boundaries=block_boundaries,
                allowed_ranges=allowed_ranges,
            )
        )

    @property
    def hits(self) -> tuple[ComputedConstHit, ...]:
        return tuple(self._hits)

    def __len__(self) -> int:
        return len(self._hits)

    def __iter__(self) -> Iterator[ComputedConstHit]:
        return iter(self._hits)

    def add(self, hit: ComputedConstHit) -> None:
        self._hits.append(hit)
        self._by_value.setdefault(hit.value, []).append(hit)
        signed = hit.signed_value
        if signed != hit.value:
            self._by_value.setdefault(signed, []).append(hit)

    def extend(self, hits: Sequence[ComputedConstHit]) -> None:
        for hit in hits:
            self.add(hit)

    def query(self, value: int | str) -> list[ComputedConstHit]:
        """O(1) lookup by signed or unsigned int32/int64 value (or numeric string)."""

        if isinstance(value, bool):
            raise ValueError("value must not be a bool")
        target = parse_immediate_value(value) if isinstance(value, str) else int(value)
        direct = self._by_value.get(target)
        if direct is not None:
            return list(direct)
        if target < 0:
            # Also check 32-bit unsigned two's complement if in int32 range
            if -0x80000000 <= target:
                u32 = self._by_value.get(target & MAX_UINT32)
                if u32 is not None:
                    return list(u32)
            u64 = self._by_value.get(target & MAX_UINT64)
            if u64 is not None:
                return list(u64)
        return []

    def match_hashes(
        self,
        candidate_names: Sequence[str],
        algorithms: Sequence[str] = DEFAULT_HASH_ALGORITHMS,
        *,
        seed: int = 0,
    ) -> list[HashMatch]:
        """Match computed constants against hashes of *candidate_names* via ``apihash_floss``."""

        matches: list[HashMatch] = []
        seen: set[tuple[str, str]] = set()
        for name in candidate_names:
            for algo in algorithms:
                algo_key = algo.strip().lower()
                pair = (name, algo_key)
                if pair in seen:
                    continue
                seen.add(pair)
                canonical = _ALGO_ALIASES.get(algo_key, algo_key)
                h = compute_hash(canonical, name, seed=seed)
                found = self.query(h)
                if found:
                    matches.append(
                        HashMatch(
                            name=name,
                            algorithm=algo_key,
                            hash_value=h,
                            hits=tuple(found),
                        )
                    )
        return matches


__all__ = [
    "ComputedConstHit",
    "ComputedConstIndex",
    "DEFAULT_HASH_ALGORITHMS",
    "HashMatch",
    "scan_arm64_computed_constants",
]
