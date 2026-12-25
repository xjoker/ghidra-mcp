"""Fast intra-basic-block ARM64 concrete constant-propagation engine."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
import mmap
import struct
import sys
import time

from .apihash_floss import compute_hash
from .arm64_imm import (
    MAX_UINT32, MAX_UINT64, _decode_bitmask_imm, _is_control_flow,
    _iter_mirror_blocks, _sext, parse_immediate_value,
)
from .memory_cache import MemoryMirror, _lease_mapping

MAX_CHAIN_LEN = 64
DEFAULT_SCAN_BUDGET_SECONDS = 15.0
_CHECK_WORDS = 0x4000  # 16,384 ARM64 words = 64 KiB per deadline/cancel check
_CHUNK_WORDS = 0x10000  # 65,536 ARM64 words = 256 KiB per branch-target window
DEFAULT_HASH_ALGORITHMS: tuple[str, ...] = ("java_hashcode", "fnv1a_32", "murmur3_32", "crc32")
_ALGO_ALIASES: dict[str, str] = {"java_hashcode": "java_string_hashcode"}
_UNPACK_U32 = struct.Struct("<I").unpack_from
_IS_LITTLE_ENDIAN = sys.byteorder == "little"
_CSEL_KINDS = ("csel", "csinc", "csinv", "csneg")
_SINGLE_RD_MASKS = (
    (0x1C000000, 0x10000000),  # Data Processing - Immediate
    (0x0E000000, 0x0A000000),  # Data Processing - Register
    (0xFFF00000, 0xD5300000),  # MRS
    (0x1F200000, 0x1E200000),  # Scalar FP-to-GPR / FMOV
    (0x1FE00400, 0x0E000400),  # SIMD UMOV / SMOV
)


@dataclass(frozen=True, slots=True)
class _TrackedReg:
    value: int
    width: int
    origin_pcs: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class ComputedConstHit:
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
        return self.value - (1 << self.width) if self.value >= sign_bit else self.value

    def to_dict(self) -> dict[str, object]:
        return {
            "value": self.value, "signed_value": self.signed_value,
            "value_hex": f"0x{self.value:0{self.width // 4}x}", "address": self.address,
            "sink_kind": self.sink_kind, "register": self.register, "width": self.width,
            "negated": self.negated, "chain_addresses": list(self.chain_addresses),
        }


@dataclass(frozen=True, slots=True)
class HashMatch:
    name: str
    algorithm: str
    hash_value: int
    hits: tuple[ComputedConstHit, ...]

    def to_dict(self) -> dict[str, object]:
        return {"name": self.name, "algorithm": self.algorithm, "hash_value": self.hash_value, "hits": [h.to_dict() for h in self.hits]}


def _apply_shift(val: int, width: int, shift_type: int, amount: int) -> int:
    mask = MAX_UINT64 if width == 64 else MAX_UINT32
    v = val & mask
    if amount == 0:
        return v
    if shift_type == 0:
        return (v << amount) & mask
    if shift_type == 1:
        return v >> amount
    if shift_type == 2:
        return (_sext(v, width) >> amount) & mask
    amt = amount & (width - 1)
    return v if amt == 0 else ((v >> amt) | (v << (width - amt))) & mask


def _apply_extend(val: int, width: int, option: int, amount: int) -> int:
    bits = 8 << (option & 3)
    ext = val & ((1 << bits) - 1)
    if option & 4:
        ext = _sext(ext, bits)
    return (ext << amount) & (MAX_UINT64 if width == 64 else MAX_UINT32)


def _apply_logic(opc: int, a: int, b: int, mask: int) -> int:
    return ((a | b) if opc == 1 else (a ^ b) if opc == 2 else (a & b)) & mask


def _merge_origins(*chains: tuple[int, ...], pc: int) -> tuple[int, ...]:
    merged = tuple(dict.fromkeys(addr for c in (*chains, (pc,)) for addr in c))
    return merged[-MAX_CHAIN_LEN:] if len(merged) > MAX_CHAIN_LEN else merged


def _read_reg(regs: dict[int, _TrackedReg], idx: int, sf: int, *, sp: bool = False) -> tuple[int, tuple[int, ...]] | None:
    if idx == 31:
        return None if sp else (0, ())
    tr = regs.get(idx)
    return None if tr is None else (tr.value if sf else (tr.value & MAX_UINT32), tr.origin_pcs)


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


def _compute_scan_deadline(
    *, deadline: float | None = None, budget_seconds: float | None = None
) -> tuple[float, bool]:
    now = time.monotonic()
    sb_dl, sb_cancelled = _sandbox_budget_state()
    if sb_cancelled:
        return now, True
    eff = deadline if deadline is not None else (
        now + (float(budget_seconds) if budget_seconds is not None else DEFAULT_SCAN_BUDGET_SECONDS)
    )
    if sb_dl is not None:
        rem = sb_dl - now
        safe_sb = (sb_dl - 0.25) if rem > 0.5 else sb_dl
        eff = min(eff, safe_sb)
    return eff, now >= eff


def _should_abort_scan(eff_deadline: float) -> bool:
    sb_dl, sb_cancelled = _sandbox_budget_state()
    if sb_cancelled:
        return True
    now = time.monotonic()
    return now >= eff_deadline or (sb_dl is not None and now >= sb_dl)


def _parse_bound_address(value: int | str | None, label: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"{label} must not be a bool")
    parsed = parse_immediate_value(value) if isinstance(value, str) else int(value)
    if parsed < 0:
        raise ValueError(f"{label} must be non-negative: {value!r}")
    return parsed


def _collect_branch_targets(
    words: Sequence[int], base_address: int, *, eff_deadline: float | None = None,
    scan_status: dict[str, object] | None = None,
) -> set[int]:
    end_address, targets = base_address + len(words) * 4, set()
    for idx, word in enumerate(words):
        if eff_deadline is not None and idx > 0 and (idx & (_CHECK_WORDS - 1)) == 0:
            time.sleep(0)
            if _should_abort_scan(eff_deadline):
                if scan_status is not None:
                    scan_status["timed_out"] = True
                break
        if (word & 0x7C000000) == 0x14000000:
            off = _sext(word & 0x03FFFFFF, 26)
        elif (word & 0xFF000010) == 0x54000000 or (word & 0x7E000000) == 0x34000000:
            off = _sext((word >> 5) & 0x7FFFF, 19)
        elif (word & 0x7E000000) == 0x36000000:
            off = _sext((word >> 5) & 0x3FFF, 14)
        else:
            continue
        if base_address <= (target := base_address + idx * 4 + (off << 2)) < end_address:
            targets.add(target)
    return targets


def _clear_written_gprs_for_unhandled(regs: dict[int, _TrackedReg], word: int) -> None:
    if any((word & m) == b for m, b in _SINGLE_RD_MASKS):
        regs.pop(word & 0x1F, None)
        return
    if (word & 0x0A000000) != 0x08000000:
        return
    is_simd = (word >> 26) & 1
    if (word & 0x3A000000) == 0x28000000:  # LDP/STP
        if not is_simd and ((word >> 22) & 1):
            regs.pop(word & 0x1F, None)
            regs.pop((word >> 10) & 0x1F, None)
        if ((word >> 23) & 3) in (1, 3):
            regs.pop((word >> 5) & 0x1F, None)
    elif (word & 0x3B000000) == 0x18000000:  # LDR literal
        if not is_simd:
            regs.pop(word & 0x1F, None)
    elif (word & 0x3B000000) in (0x38000000, 0x39000000):  # LDR/STR reg/imm
        if not is_simd and ((word >> 22) & 3) != 0:
            regs.pop(word & 0x1F, None)
        if ((word >> 24) & 1) == 0 and ((word >> 21) & 1) == 0 and ((word >> 10) & 3) in (1, 3):
            regs.pop((word >> 5) & 0x1F, None)
    elif (word & 0x3F000000) == 0x08000000:  # Exclusive / Atomic
        for shift in (0, 10, 16):
            regs.pop((word >> shift) & 0x1F, None)


def _scan_arm64_buffer(
    buf: bytes | bytearray | memoryview | mmap.mmap, *, base_address: int = 0,
    detect_branch_targets: bool = True, block_boundaries: set[int] | None = None,
    eff_deadline: float | None = None, scan_status: dict[str, object] | None = None,
) -> list[ComputedConstHit]:
    aligned_len = (len(buf) // 4) * 4
    if aligned_len == 0:
        return []
    if eff_deadline is not None and _should_abort_scan(eff_deadline):
        if scan_status is not None:
            scan_status["timed_out"] = True
        return []
    mv: memoryview | None = None
    if _IS_LITTLE_ENDIAN:
        mv = memoryview(buf)[:aligned_len]
        words: Sequence[int] = mv.cast("I")
    else:
        words = [_UNPACK_U32(buf, off)[0] for off in range(0, aligned_len, 4)]
    try:
        total_words = len(words)
        if total_words <= _CHUNK_WORDS:
            return _scan_arm64_words(
                words, base_address=base_address,
                detect_branch_targets=detect_branch_targets, block_boundaries=block_boundaries,
                eff_deadline=eff_deadline, scan_status=scan_status,
            )
        results: list[ComputedConstHit] = []
        for w_off in range(0, total_words, _CHUNK_WORDS):
            if eff_deadline is not None and w_off > 0 and _should_abort_scan(eff_deadline):
                if scan_status is not None:
                    scan_status["timed_out"] = True
                break
            sub_words = words[w_off : min(total_words, w_off + _CHUNK_WORDS)]
            try:
                results.extend(_scan_arm64_words(
                    sub_words, base_address=base_address + w_off * 4,
                    detect_branch_targets=detect_branch_targets, block_boundaries=block_boundaries,
                    eff_deadline=eff_deadline, scan_status=scan_status,
                ))
            finally:
                if isinstance(sub_words, memoryview):
                    sub_words.release()
            if scan_status is not None and scan_status.get("timed_out"):
                break
        return results
    finally:
        if isinstance(words, memoryview):
            words.release()
        if mv is not None:
            mv.release()


def _scan_arm64_words(
    words: Sequence[int], *, base_address: int = 0,
    detect_branch_targets: bool = True, block_boundaries: set[int] | None = None,
    eff_deadline: float | None = None, scan_status: dict[str, object] | None = None,
) -> list[ComputedConstHit]:
    deadline = eff_deadline if eff_deadline is not None else _compute_scan_deadline()[0]
    labels: set[int] = set(block_boundaries) if block_boundaries else set()
    if detect_branch_targets:
        labels |= _collect_branch_targets(
            words, base_address, eff_deadline=deadline, scan_status=scan_status
        )
        if scan_status is not None and scan_status.get("timed_out"):
            return []
    regs: dict[int, _TrackedReg] = {}
    hits: list[ComputedConstHit] = []

    def _emit(
        val: int, addr: int, sink: str, ridx: int, width: int, chain: tuple[int, ...],
        *, neg: bool = False, seen: set[tuple[int, int, bool]] | None = None,
    ) -> None:
        if seen is not None:
            key = (ridx, val, neg)
            if key in seen:
                return
            seen.add(key)
        hits.append(ComputedConstHit(val, addr, sink, f"{'x' if width == 64 else 'w'}{ridx}", chain, width=width, negated=neg))

    def _finish_add_sub(
        pc: int, width: int, mask: int, is_sub: int, s_bit: int, rd: int, rn: int,
        rn_info: tuple[int, tuple[int, ...]] | None, rm: int, rm_known: bool, rm_val: int, rm_chain: tuple[int, ...],
    ) -> None:
        if s_bit:
            sink = ("cmp" if is_sub else "cmn") if rd == 31 else ("subs" if is_sub else "adds")
            emitted: set[tuple[int, int, bool]] = set()
            for ridx, val, ch in (
                ([(rn, rn_info[0], rn_info[1])] if rn != 31 and rn_info is not None else [])
                + ([(rm, rm_val, rm_chain)] if rm != 31 and rm_known else [])
            ):
                _emit(val, pc, sink, ridx, width, ch, seen=emitted)
                if sink == "cmn" and (neg_val := (-val) & mask) != val:
                    _emit(neg_val, pc, sink, ridx, width, ch, neg=True, seen=emitted)
        if rd != 31:
            if rn_info is not None and rm_known:
                res = ((rn_info[0] - rm_val) if is_sub else (rn_info[0] + rm_val)) & mask
                regs[rd] = _TrackedReg(res, width, _merge_origins(rn_info[1], rm_chain, pc=pc))
            else:
                regs.pop(rd, None)

    for idx, word in enumerate(words):
        if (idx & (_CHECK_WORDS - 1)) == 0:
            time.sleep(0)
            if _should_abort_scan(deadline):
                if scan_status is not None:
                    scan_status["timed_out"] = True
                break
        if scan_status is not None and (idx & (_CHECK_WORDS - 1)) == (_CHECK_WORDS - 1):
            scan_status["scanned_bytes"] = int(scan_status.get("scanned_bytes", 0)) + _CHECK_WORDS * 4
        pc = base_address + idx * 4
        if labels and pc in labels:
            regs.clear()

        # 1. Control flow: BL / BLR sample W0..W7 / X0..X7, then clear regs
        if _is_control_flow(word):
            call_kind = "bl" if (word & 0xFC000000) == 0x94000000 else ("blr" if (word & 0xFFFFFC1F) == 0xD63F0000 else None)
            if call_kind is not None:
                for arg_idx in range(8):
                    if (tr := regs.get(arg_idx)) is not None:
                        _emit(tr.value, pc, call_kind, arg_idx, tr.width, tr.origin_pcs)
            regs.clear()
            continue

        sf, rm, rn, rd = (word >> 31) & 1, (word >> 16) & 0x1F, (word >> 5) & 0x1F, word & 0x1F
        width, mask = (64, MAX_UINT64) if sf else (32, MAX_UINT32)
        op_imm = word & 0x1F800000

        # 2. Move Wide (Immediate): MOVN / MOVZ / MOVK
        if op_imm == 0x12800000:
            opc, hw = (word >> 29) & 3, (word >> 21) & 3
            if rd == 31:
                continue
            if opc == 1 or (sf == 0 and hw >= 2):
                regs.pop(rd, None)
                continue
            imm16, shift = (word >> 5) & 0xFFFF, hw * 16
            if opc == 2:
                regs[rd] = _TrackedReg(imm16 << shift, width, (pc,))
            elif opc == 0:
                regs[rd] = _TrackedReg((~(imm16 << shift)) & mask, width, (pc,))
            elif (prev := regs.get(rd)) is not None:
                base_val = prev.value if sf else (prev.value & MAX_UINT32)
                regs[rd] = _TrackedReg(((base_val & ~(0xFFFF << shift)) | (imm16 << shift)) & mask, width, _merge_origins(prev.origin_pcs, pc=pc))
            continue

        # 3. ADD / SUB (Immediate)
        if op_imm == 0x11000000:
            imm12 = (word >> 10) & 0xFFF
            _finish_add_sub(
                pc, width, mask, (word >> 30) & 1, (word >> 29) & 1, rd, rn, _read_reg(regs, rn, sf, sp=True),
                31, True, (imm12 << 12) if ((word >> 22) & 1) else imm12, (),
            )
            continue

        # 4. ADD / SUB (Shifted Register)
        if (word & 0x1F200000) == 0x0B000000:
            shift_type, imm6 = (word >> 22) & 3, (word >> 10) & 0x3F
            if shift_type == 3 or (sf == 0 and imm6 >= 32):
                if rd != 31:
                    regs.pop(rd, None)
                continue
            rm_info = _read_reg(regs, rm, sf)
            _finish_add_sub(
                pc, width, mask, (word >> 30) & 1, (word >> 29) & 1, rd, rn, _read_reg(regs, rn, sf),
                rm, rm_info is not None, _apply_shift(rm_info[0], width, shift_type, imm6) if rm_info else 0,
                rm_info[1] if rm_info else (),
            )
            continue

        # 5. ADD / SUB (Extended Register)
        if (word & 0x1FE00000) == 0x0B200000:
            option, imm3 = (word >> 13) & 7, (word >> 10) & 7
            if imm3 > 4:
                if rd != 31:
                    regs.pop(rd, None)
                continue
            rm_info = _read_reg(regs, rm, 1 if (option & 3) == 3 else 0)
            _finish_add_sub(
                pc, width, mask, (word >> 30) & 1, (word >> 29) & 1, rd, rn, _read_reg(regs, rn, sf, sp=True),
                rm, rm_info is not None, _apply_extend(rm_info[0], width, option, imm3) if rm_info else 0,
                rm_info[1] if rm_info else (),
            )
            continue

        # 6. Logical (Immediate): AND / ORR / EOR / ANDS
        if op_imm == 0x12000000:
            if rd == 31:
                continue
            imm_val = _decode_bitmask_imm(sf, (word >> 22) & 1, (word >> 10) & 0x3F, (word >> 16) & 0x3F)
            rn_info = None if imm_val is None else _read_reg(regs, rn, sf)
            if imm_val is not None and rn_info is not None:
                regs[rd] = _TrackedReg(_apply_logic((word >> 29) & 3, rn_info[0], imm_val, mask), width, _merge_origins(rn_info[1], pc=pc))
            else:
                regs.pop(rd, None)
            continue

        # 7. Logical (Shifted Register): AND/BIC/ORR/ORN/EOR/EON/ANDS/BICS
        if (word & 0x1F000000) == 0x0A000000:
            if rd == 31:
                continue
            opc, shift_type, invert, imm6 = (word >> 29) & 3, (word >> 22) & 3, (word >> 21) & 1, (word >> 10) & 0x3F
            if sf == 0 and imm6 >= 32:
                regs.pop(rd, None)
                continue
            rn_info, rm_info = _read_reg(regs, rn, sf), _read_reg(regs, rm, sf)
            if rn_info is not None and rm_info is not None:
                op2 = _apply_shift(rm_info[0], width, shift_type, imm6)
                op2 = (~op2) & mask if invert else op2
                regs[rd] = _TrackedReg(_apply_logic(opc, rn_info[0], op2, mask), width, _merge_origins(rn_info[1], rm_info[1], pc=pc))
            elif rn == rm and imm6 == 0 and ((opc == 2 and not invert) or (opc in (0, 3) and invert)):
                regs[rd] = _TrackedReg(0, width, (pc,))
            else:
                regs.pop(rd, None)
            continue

        # 8. Bitfield (SBFM / BFM / UBFM)
        if op_imm == 0x13000000:
            if rd == 31:
                continue
            opc, n_bit, immr, imms = (word >> 29) & 3, (word >> 22) & 1, (word >> 16) & 0x3F, (word >> 10) & 0x3F
            if opc == 3 or n_bit != sf or (sf == 0 and (immr >= 32 or imms >= 32)):
                regs.pop(rd, None)
                continue
            rn_info, rd_info = _read_reg(regs, rn, sf), (_read_reg(regs, rd, sf) if opc == 1 else (0, ()))
            if rn_info is None or rd_info is None:
                regs.pop(rd, None)
                continue
            rn_val, rn_chain = rn_info
            if imms >= immr:
                len_bits = imms - immr + 1
                fmask = (1 << len_bits) - 1
                ext = (rn_val >> immr) & fmask
                res = ext if opc == 2 else (_sext(ext, len_bits) & mask if opc == 0 else (rd_info[0] & ~fmask) | ext)
            else:
                len_bits, shl = imms + 1, width - immr
                lo_mask = (1 << len_bits) - 1
                bits = rn_val & lo_mask
                res = (bits << shl) & mask if opc == 2 else ((_sext(bits, len_bits) << shl) & mask if opc == 0 else ((rd_info[0] & ~(lo_mask << shl)) | (bits << shl)) & mask)
            regs[rd] = _TrackedReg(res, width, _merge_origins(rd_info[1], rn_chain, pc=pc) if opc == 1 else _merge_origins(rn_chain, pc=pc))
            continue

        # 9. Variable Shifts (LSLV / LSRV / ASRV / RORV)
        if (word & 0x7FE0F000) == 0x1AC02000:
            if rd == 31:
                continue
            rn_info, rm_info = _read_reg(regs, rn, sf), _read_reg(regs, rm, sf)
            if rn_info is not None and rm_info is not None:
                res = _apply_shift(rn_info[0], width, (word >> 10) & 3, rm_info[0] & (width - 1))
                regs[rd] = _TrackedReg(res, width, _merge_origins(rn_info[1], rm_info[1], pc=pc))
            else:
                regs.pop(rd, None)
            continue

        # 10. MADD / MSUB (incl. MUL / MNEG)
        if (word & 0x7FE00000) == 0x1B000000:
            if rd == 31:
                continue
            rn_info, rm_info, ra_info = _read_reg(regs, rn, sf), _read_reg(regs, rm, sf), _read_reg(regs, (word >> 10) & 0x1F, sf)
            if rn_info is not None and rm_info is not None and ra_info is not None:
                prod = rn_info[0] * rm_info[0]
                res = ((ra_info[0] - prod) if ((word >> 15) & 1) else (ra_info[0] + prod)) & mask
                regs[rd] = _TrackedReg(res, width, _merge_origins(rn_info[1], rm_info[1], ra_info[1], pc=pc))
            else:
                regs.pop(rd, None)
            continue

        # 11. Conditional Select: CSEL / CSINC / CSINV / CSNEG
        if (word & 0x3FE00800) == 0x1A800000:
            sink = _CSEL_KINDS[(((word >> 30) & 1) << 1) | ((word >> 10) & 1)]
            emitted_cs: set[tuple[int, int, bool]] = set()
            if rn != 31 and (rn_info := _read_reg(regs, rn, sf)) is not None:
                _emit(rn_info[0], pc, sink, rn, width, rn_info[1], seen=emitted_cs)
            if rm != 31 and (rm_info := _read_reg(regs, rm, sf)) is not None:
                rm_val, rm_chain = rm_info
                _emit(rm_val, pc, sink, rm, width, rm_chain, seen=emitted_cs)
                alt = {"csneg": ((-rm_val) & mask, True), "csinv": ((~rm_val) & mask, False), "csinc": ((rm_val + 1) & mask, False)}.get(sink)
                if alt is not None and alt[0] != rm_val:
                    _emit(alt[0], pc, sink, rm, width, rm_chain, neg=alt[1], seen=emitted_cs)
            if rd != 31:
                regs.pop(rd, None)
            continue

        # 12. Unsupported / Load / Store / System / FP instructions
        _clear_written_gprs_for_unhandled(regs, word)

    return hits


def scan_arm64_computed_constants(
    source: bytes | bytearray | memoryview | mmap.mmap | MemoryMirror, *,
    base_address: int = 0, detect_branch_targets: bool = True,
    block_boundaries: set[int] | None = None, allowed_ranges: set[tuple[int, int]] | None = None,
    start_address: int | str | None = None, end_address: int | str | None = None,
    budget_seconds: float | None = None, deadline: float | None = None,
    scan_status: dict[str, object] | None = None,
) -> list[ComputedConstHit]:
    """Scan ARM64 machine code for intra-basic-block computed constants at sinks."""
    start_va = _parse_bound_address(start_address, "start_address")
    end_va = _parse_bound_address(end_address, "end_address")
    if start_va is not None and end_va is not None and end_va < start_va:
        raise ValueError(f"end_address ({end_va:#x}) must be >= start_address ({start_va:#x})")
    eff_deadline, expired_now = _compute_scan_deadline(deadline=deadline, budget_seconds=budget_seconds)
    if scan_status is not None:
        scan_status.setdefault("timed_out", False)
        scan_status.setdefault("scanned_bytes", 0)
    if expired_now:
        if scan_status is not None:
            scan_status["timed_out"] = True
        return []

    if isinstance(source, MemoryMirror):
        with _lease_mapping(source) as mm:
            if mm is None:
                return []
            results: list[ComputedConstHit] = []
            for blk_start, blk in _iter_mirror_blocks(source, min_size=4, allowed_ranges=allowed_ranges):
                if _should_abort_scan(eff_deadline):
                    if scan_status is not None:
                        scan_status["timed_out"] = True
                    break
                blk_end = blk_start + blk.size
                lo_va = blk_start if start_va is None else max(blk_start, start_va)
                hi_va = blk_end if end_va is None else min(blk_end, end_va + 4)
                if rem := (lo_va - blk_start) & 3:
                    lo_va += 4 - rem
                avail = (hi_va - lo_va) & ~3
                if avail < 4:
                    continue
                fo_start = blk.file_offset + (lo_va - blk_start)
                mv = memoryview(mm)[fo_start : fo_start + avail]
                try:
                    results.extend(_scan_arm64_buffer(
                        mv, base_address=lo_va,
                        detect_branch_targets=detect_branch_targets, block_boundaries=block_boundaries,
                        eff_deadline=eff_deadline, scan_status=scan_status,
                    ))
                finally:
                    mv.release()
                if scan_status is not None and scan_status.get("timed_out"):
                    break
            results.sort(key=lambda item: (item.address, item.register, item.value))
            return results

    if start_va is not None or end_va is not None:
        aligned_total = (len(source) // 4) * 4
        buf_end = base_address + aligned_total
        lo_va = base_address if start_va is None else max(base_address, start_va)
        hi_va = buf_end if end_va is None else min(buf_end, end_va + 4)
        if rem := (lo_va - base_address) & 3:
            lo_va += 4 - rem
        avail = (hi_va - lo_va) & ~3
        if avail < 4:
            return []
        mv_slice = memoryview(source)[lo_va - base_address : lo_va - base_address + avail]
        try:
            return _scan_arm64_buffer(
                mv_slice, base_address=lo_va,
                detect_branch_targets=detect_branch_targets, block_boundaries=block_boundaries,
                eff_deadline=eff_deadline, scan_status=scan_status,
            )
        finally:
            mv_slice.release()

    return _scan_arm64_buffer(
        source, base_address=base_address,
        detect_branch_targets=detect_branch_targets, block_boundaries=block_boundaries,
        eff_deadline=eff_deadline, scan_status=scan_status,
    )


class ComputedConstIndex:
    """O(1) queryable index over :class:`ComputedConstHit` records with hash matching."""

    def __init__(self, hits: Sequence[ComputedConstHit] = (), *, timed_out: bool = False) -> None:
        self._hits: list[ComputedConstHit] = []
        self._by_value: dict[int, list[ComputedConstHit]] = {}
        self.timed_out: bool = bool(timed_out)
        if hits:
            self.extend(hits)

    @classmethod
    def from_scan(
        cls, source: bytes | bytearray | memoryview | mmap.mmap | MemoryMirror, *,
        base_address: int = 0, detect_branch_targets: bool = True,
        block_boundaries: set[int] | None = None, allowed_ranges: set[tuple[int, int]] | None = None,
        start_address: int | str | None = None, end_address: int | str | None = None,
        budget_seconds: float | None = None, deadline: float | None = None,
    ) -> ComputedConstIndex:
        status: dict[str, object] = {}
        hits = scan_arm64_computed_constants(
            source, base_address=base_address, detect_branch_targets=detect_branch_targets,
            block_boundaries=block_boundaries, allowed_ranges=allowed_ranges,
            start_address=start_address, end_address=end_address,
            budget_seconds=budget_seconds, deadline=deadline, scan_status=status,
        )
        return cls(hits, timed_out=bool(status.get("timed_out")))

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
        if (signed := hit.signed_value) != hit.value:
            self._by_value.setdefault(signed, []).append(hit)

    def extend(self, hits: Sequence[ComputedConstHit]) -> None:
        for hit in hits:
            self.add(hit)

    def query(self, value: int | str) -> list[ComputedConstHit]:
        if isinstance(value, bool):
            raise ValueError("value must not be a bool")
        target = parse_immediate_value(value) if isinstance(value, str) else int(value)
        if (direct := self._by_value.get(target)) is not None:
            return list(direct)
        if target < 0:
            if target >= -0x80000000 and (u32 := self._by_value.get(target & MAX_UINT32)) is not None:
                return list(u32)
            if (u64 := self._by_value.get(target & MAX_UINT64)) is not None:
                return list(u64)
        return []

    def match_hashes(
        self, candidate_names: Sequence[str],
        algorithms: Sequence[str] = DEFAULT_HASH_ALGORITHMS, *, seed: int = 0,
    ) -> list[HashMatch]:
        matches: list[HashMatch] = []
        seen: set[tuple[str, str]] = set()
        for name in candidate_names:
            for algo in algorithms:
                algo_key = algo.strip().lower()
                if (pair := (name, algo_key)) in seen:
                    continue
                seen.add(pair)
                h = compute_hash(_ALGO_ALIASES.get(algo_key, algo_key), name, seed=seed)
                if found := self.query(h):
                    matches.append(HashMatch(name, algo_key, h, tuple(found)))
        return matches


__all__ = ["ComputedConstHit", "ComputedConstIndex", "DEFAULT_HASH_ALGORITHMS", "HashMatch", "scan_arm64_computed_constants"]
