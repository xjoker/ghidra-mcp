"""跨程序二进制差异引擎（Java 单次 JNI 快照 + 零双锁四阶段匹配与排序）。"""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable
from contextlib import nullcontext, suppress
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import tempfile
from typing import Any

from . import search_index
from .tools.navigation import ToolInputError

MAX_SNAPSHOT_FUNCTIONS, MAX_HUB_DEGREE, MAX_FUZZY_BUCKET, MAX_PROPAGATION_WAVES = 200_000, 64, 200, 6
FUZZY_SIZE_TOLERANCE, FUZZY_JACCARD_THRESHOLD, CALL_GRAPH_SIZE_TOLERANCE = 0.25, 0.5, 0.35
_AUTO_NAME_RE = re.compile(r"^(?:thunk_|j_)?(?:FUN|sub|LAB|DAT|EXT_FUN)_[0-9a-fA-F]+$", re.IGNORECASE)
_SECURITY_KEYWORD_RE = re.compile(
    r"(?:auth|verify|check|sign|crypt|aes|rsa|ecdsa|hmac|sha\d*|ssl|tls|cert|pin|ptrace|frida|jailbreak|root|debug|token|key|secret|passwd|password|"
    r"memcpy|strcpy|sprintf|dlopen|dlsym|eval|exec|sandbox|entitlement|receipt|parse|decode|bounds|overflow|sanitize|validate|guard|anti|tamper|hook)",
    re.IGNORECASE,
)
_DIFF_KIND_ORDER = {"modified": 0, "added": 1, "removed": 2, "unchanged": 3}
_UNESC_RE, _UNESC_MAP = re.compile(r"\\(.)"), {"t": "\t", "n": "\n", "r": "\r", "\\": "\\"}

@dataclass(frozen=True, slots=True)
class FunctionFeature:
    address: str
    name: str
    canonical_name: str
    size: int
    norm_hash: str
    callees: tuple[str, ...] = ()
    callers: tuple[str, ...] = ()
    strings: tuple[str, ...] = ()
    imports: tuple[str, ...] = ()
    signature: str = ""

@dataclass(frozen=True, slots=True)
class ProgramDiffSnapshot:
    program_id: str
    functions: tuple[FunctionFeature, ...]

def is_auto_generated_name(name: str) -> bool:
    return not (s := (name or "").strip()) or bool(_AUTO_NAME_RE.match(s)) or search_index.is_auto_hex_name(s)
def canonicalize_name(name: str) -> str:
    return "" if is_auto_generated_name(s := (name or "").strip()) else s
def _unescape(raw: str) -> str:
    return _UNESC_RE.sub(lambda m: _UNESC_MAP.get(m.group(1), m.group(1)), raw) if "\\" in raw else raw
def _split_csv(raw: str) -> tuple[str, ...]:
    return tuple(tok for part in raw.split(",") if (tok := _unescape(part).strip())) if raw else ()

def _parse_snapshot_tsv(program_id: str, tsv_path: Path) -> ProgramDiffSnapshot:
    features: list[FunctionFeature] = []
    with tsv_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not (row := line.rstrip("\r\n")):
                continue
            parts = row.split("\t")
            if len(parts) < 8:
                parts.extend([""] * (8 - len(parts)))
            name = _unescape(parts[1]).strip()
            try:
                size = max(0, int(parts[2]))
            except ValueError:
                size = 0
            features.append(FunctionFeature(_unescape(parts[0]).strip(), name, canonicalize_name(name), size, _unescape(parts[3]).strip(), _split_csv(parts[4]), _split_csv(parts[5]), _split_csv(parts[6]), _split_csv(parts[7])))
    return ProgramDiffSnapshot(program_id, tuple(features))

def _safe_call(obj: Any, attr: str, *args: Any, default: Any = None) -> Any:
    if not callable(fn := getattr(obj, attr, None)):
        return default
    try:
        return fn(*args)
    except Exception:
        return default

def _flow_tag(flow: Any) -> str:
    if flow is None:
        return "F"
    if _safe_call(flow, "isTerminal"):
        return "T"
    if _safe_call(flow, "isCall"):
        return "IC" if _safe_call(flow, "isComputed") else "C"
    if _safe_call(flow, "isJump"):
        return "CJ" if _safe_call(flow, "isConditional") else ("IJ" if _safe_call(flow, "isComputed") else "J")
    return "F"

def _extract_str_tuple(raw: Any) -> tuple[str, ...]:
    return () if (raw is None or isinstance(raw, (str, bytes))) else tuple(dict.fromkeys(v for item in raw if (v := str(item).strip())))

def _extract_snapshot_python(program_id: str, program: Any, *, max_functions: int = MAX_SNAPSHOT_FUNCTIONS) -> ProgramDiffSnapshot:
    func_mgr = _safe_call(program, "getFunctionManager")
    if not callable(get_fns := getattr(func_mgr, "getFunctions", None) if func_mgr is not None else None):
        return ProgramDiffSnapshot(program_id, ())
    listing, features = _safe_call(program, "getListing"), []
    for fn in get_fns(True):
        if len(features) >= max_functions:
            break
        if _safe_call(fn, "isExternal"):
            continue
        address = str(gp()) if callable(gp := getattr(fn, "getEntryPoint", None)) else str(getattr(fn, "address", ""))
        name = str(gn() or "") if callable(gn := getattr(fn, "getName", None)) else str(getattr(fn, "name", "") or "")
        body = _safe_call(fn, "getBody")
        size = int(_safe_call(body, "getNumAddresses", default=0) or 0) if body is not None else 0
        if size == 0 and hasattr(fn, "size"):
            with suppress(TypeError, ValueError):
                size = int(getattr(fn, "size") or 0)
        signature = str(_safe_call(fn, "getSignature", default="") or "")
        callees, callers, strings, imports = (_extract_str_tuple(getattr(fn, k, None)) for k in ("callees", "callers", "strings", "imports"))
        if not callees and (called := _safe_call(fn, "getCalledFunctions", None)) is not None:
            with suppress(Exception):
                c_addrs, imp_list = [], list(imports)
                for tgt in called:
                    if _safe_call(tgt, "isExternal"):
                        if (t_name := str(tgt.getName() or "")) and t_name not in imp_list:
                            imp_list.append(t_name)
                    else:
                        c_addrs.append(str(tgt.getEntryPoint()))
                callees, imports = tuple(dict.fromkeys(c_addrs)), tuple(dict.fromkeys(imp_list))
        if not callers and (calling := _safe_call(fn, "getCallingFunctions", None)) is not None:
            with suppress(Exception):
                callers = tuple(dict.fromkeys(str(c.getEntryPoint()) for c in calling if not _safe_call(c, "isExternal")))
        if isinstance(raw_hash := getattr(fn, "norm_hash", None), str) and raw_hash.strip():
            norm_hash = raw_hash.strip()
        else:
            norm_hash = ""
            if listing is not None and body is not None and (insns := _safe_call(listing, "getInstructions", body, True)) is not None:
                digest, count = hashlib.sha256(), 0
                for insn in insns:
                    if count >= 8192:
                        break
                    mnem = str(gm() if callable(gm := getattr(insn, "getMnemonicString", None)) else getattr(insn, "mnemonic", ""))
                    flow = gf() if callable(gf := getattr(insn, "getFlowType", None)) else getattr(insn, "flow_type", None)
                    digest.update(mnem.encode("utf-8", errors="ignore") + b"|" + _flow_tag(flow).encode("ascii") + b"\n")
                    count += 1
                if count:
                    norm_hash = digest.hexdigest()[:16]
            if not norm_hash:
                payload = {"signature": signature, "size": max(0, size), "callees": len(callees), "callers": len(callers), "strings": sorted(set(strings)), "imports": sorted(set(imports))}
                norm_hash = hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()[:16]
        features.append(FunctionFeature(address, name, canonicalize_name(name), max(0, size), norm_hash, callees, callers, strings, imports, signature))
    return ProgramDiffSnapshot(program_id, tuple(features))

def _resolve_diff_locks_and_executor(workspace: Any, program_locks: Any | None) -> tuple[Any | None, Any | None]:
    from .server import current_ghidra_executor, current_program_locks

    eff_locks = (
        program_locks
        if program_locks is not None
        else (
            getattr(workspace, "_program_locks", None)
            or getattr(workspace, "_eviction_program_locks", None)
            or current_program_locks()
        )
    )
    eff_executor = current_ghidra_executor() or getattr(workspace, "_tool_executor", None)
    return eff_locks, eff_executor


def extract_snapshot(workspace: Any, program_id: str, *, program_locks: Any | None = None, max_functions: int = MAX_SNAPSHOT_FUNCTIONS) -> ProgramDiffSnapshot:
    from .server import run_in_ghidra_executor

    if not program_id or not str(program_id).strip():
        raise ToolInputError("program_id 不能为空")
    eff_locks, eff_executor = _resolve_diff_locks_and_executor(workspace, program_locks)
    reuse_turn = eff_locks is not None and (
        (callable(has_turn := getattr(eff_locks, "has_current_thread_turn", None)) and bool(has_turn(program_id, is_read=True)))
        or (callable(can_reuse := getattr(eff_locks, "can_reuse_delegated_turn", None)) and bool(can_reuse(program_id, is_read=True)))
    )
    lock_ctx = (
        nullcontext()
        if (eff_locks is None or reuse_turn or not callable(hold_read := getattr(eff_locks, "hold_read", None)))
        else hold_read(program_id)
    )
    tmp_tsv_path: Path | None = None
    snapshot: ProgramDiffSnapshot | None = None
    guard = getattr(workspace, "_program_guard", None)
    try:
        if callable(guard):
            guard(program_id)
        with lock_ctx:
            if callable(guard):
                guard(program_id)

            def _extract_on_jvm() -> tuple[Path | None, ProgramDiffSnapshot | None]:
                delegated = (
                    eff_locks.delegated_turn(program_id, is_read=True)
                    if (eff_locks is not None and hasattr(eff_locks, "delegated_turn"))
                    else nullcontext()
                )
                with delegated:
                    exporter = None
                    with suppress(Exception):
                        import jpype

                        if jpype.isJVMStarted():
                            exporter = jpype.JClass("ghidra.mcp.FastDiffSnapshotExporter")
                    api = workspace.get(program_id)
                    program = gp() if callable(gp := getattr(api, "getCurrentProgram", None)) else api
                    local_tsv: Path | None = None
                    if exporter is not None:
                        try:
                            import jpype

                            fd, tmp_name = tempfile.mkstemp(prefix="ghidra-diff-", suffix=".tsv")
                            os.close(fd)
                            local_tsv = Path(tmp_name)
                            if int(exporter.exportSnapshot(program, jpype.JClass("java.io.File")(str(local_tsv)), None)) < 0:
                                local_tsv.unlink(missing_ok=True)
                                local_tsv = None
                        except Exception:
                            if local_tsv is not None:
                                local_tsv.unlink(missing_ok=True)
                                local_tsv = None
                    if local_tsv is None:
                        return None, _extract_snapshot_python(program_id, program, max_functions=max_functions)
                    return local_tsv, None

            if eff_executor is not None and callable(run_sync := getattr(eff_executor, "run_sync", None)):
                tmp_tsv_path, snapshot = run_sync(_extract_on_jvm)
            else:
                tmp_tsv_path, snapshot = run_in_ghidra_executor(_extract_on_jvm)
        if snapshot is None and tmp_tsv_path is not None:
            snapshot = _parse_snapshot_tsv(program_id, tmp_tsv_path)
    finally:
        if tmp_tsv_path is not None:
            tmp_tsv_path.unlink(missing_ok=True)
    return snapshot if snapshot is not None else ProgramDiffSnapshot(program_id, ())

def _jaccard(a: set[str], b: set[str]) -> float:
    return (inter / float(len(a | b))) if (a and b and (inter := len(a & b))) else 0.0

def _fuzzy_feature_set(fn: FunctionFeature, *, matched_callee_map: dict[str, str], is_old: bool) -> set[str]:
    feats = {f"s:{s}" for s in fn.strings} | {f"i:{imp}" for imp in fn.imports}
    for c in fn.callees:
        if (p := matched_callee_map.get(c)) is not None:
            feats.add(f"m:{c}->{p}" if is_old else f"m:{p}->{c}")
    return feats

def _security_keyword_boost(name: str, strings: Iterable[str], imports: Iterable[str]) -> float:
    hits: set[str] = set()
    for text in (name, *strings, *imports):
        if text:
            for match in _SECURITY_KEYWORD_RE.finditer(text):
                hits.add(match.group(0).lower())
                if len(hits) >= 3:
                    return 4.5
    return len(hits) * 1.5

def _score_modified(old_fn: FunctionFeature, new_fn: FunctionFeature) -> tuple[float, dict[str, Any]]:
    o_s, n_s, o_i, n_i = set(old_fn.strings), set(new_fn.strings), set(old_fn.imports), set(new_fn.imports)
    add_s, rem_s, add_i, rem_i = sorted(n_s - o_s), sorted(o_s - n_s), sorted(n_i - o_i), sorted(o_i - n_i)
    sz_d, cal_d = new_fn.size - old_fn.size, len(new_fn.callees) - len(old_fn.callees)
    score = (
        (3.0 if old_fn.norm_hash != new_fn.norm_hash else 0.0) + (min(5.0, abs(sz_d) / 32.0) if sz_d else 0.0)
        + (min(6.0, (len(add_s) + len(rem_s)) * 1.5) if (add_s or rem_s) else 0.0)
        + (min(6.0, (len(add_i) + len(rem_i)) * 2.0) if (add_i or rem_i) else 0.0)
        + (min(4.0, abs(cal_d) * 1.0) if cal_d else 0.0) + (2.0 if old_fn.signature != new_fn.signature else 0.0)
        + _security_keyword_boost(new_fn.name or old_fn.name, (*add_s, *new_fn.strings), (*add_i, *new_fn.imports))
    )
    return round(max(0.1, score), 4), {"size_delta": sz_d, "callee_delta": cal_d, "added_strings": add_s[:8], "removed_strings": rem_s[:8], "added_imports": add_i[:8], "removed_imports": rem_i[:8]}

def _group_by(items: Iterable[FunctionFeature], key_fn: Callable[[FunctionFeature], Any]) -> dict[Any, list[FunctionFeature]]:
    groups: dict[Any, list[FunctionFeature]] = defaultdict(list)
    for fn in items:
        if (k := key_fn(fn)) not in (None, ""):
            groups[k].append(fn)
    return groups

def diff_snapshots(old: ProgramDiffSnapshot, new: ProgramDiffSnapshot, *, include_unchanged: bool = False, limit: int = 100, offset: int = 0) -> dict[str, Any]:
    eff_offset, eff_limit = max(0, int(offset)), max(1, min(int(limit), 1000))
    old_by_addr, new_by_addr = {fn.address: fn for fn in old.functions}, {fn.address: fn for fn in new.functions}
    unmatched_old, unmatched_new = set(old_by_addr), set(new_by_addr)
    old_to_new: dict[str, str] = {}
    new_to_old: dict[str, str] = {}
    matched: list[tuple[FunctionFeature, FunctionFeature, str, float]] = []
    by_method: Counter[str] = Counter()

    def _record(ofn: FunctionFeature, nfn: FunctionFeature, method: str, conf: float) -> None:
        if ofn.address not in unmatched_old or nfn.address not in unmatched_new:
            return
        unmatched_old.remove(ofn.address)
        unmatched_new.remove(nfn.address)
        old_to_new[ofn.address], new_to_old[nfn.address] = nfn.address, ofn.address
        matched.append((ofn, nfn, method, round(conf, 4)))
        by_method[method] += 1

    def _match_unique_hashes(o_fns: Iterable[FunctionFeature], n_fns: Iterable[FunctionFeature], method: str, conf: float) -> None:
        oh, nh = _group_by(o_fns, lambda f: f.norm_hash), _group_by(n_fns, lambda f: f.norm_hash)
        for h in sorted(set(oh) & set(nh)):
            if len(oh[h]) == 1 and len(nh[h]) == 1:
                _record(oh[h][0], nh[h][0], method, conf)

    ckey = lambda f: f.canonical_name.strip() if (f.canonical_name and not is_auto_generated_name(f.canonical_name)) else ""  # noqa: E731
    o_names, n_names = _group_by((old_by_addr[a] for a in sorted(unmatched_old)), ckey), _group_by((new_by_addr[a] for a in sorted(unmatched_new)), ckey)
    for key in sorted(set(o_names) & set(n_names)):
        ol, nl = o_names[key], n_names[key]
        if len(ol) == 1 and len(nl) == 1:
            _record(ol[0], nl[0], "exact_name", 1.0)
        else:
            _match_unique_hashes(ol, nl, "exact_name", 1.0)

    _match_unique_hashes((old_by_addr[a] for a in sorted(unmatched_old)), (new_by_addr[a] for a in sorted(unmatched_new)), "unique_hash", 0.95)

    queue: deque[tuple[str, str, int]] = deque((o.address, n.address, 0) for o, n, _, _ in matched)
    def _propagate(old_nbrs: Iterable[str], new_nbrs: Iterable[str], wave: int) -> None:
        o_cands = [old_by_addr[a] for a in old_nbrs if a in unmatched_old and len(old_by_addr[a].callees) + len(old_by_addr[a].callers) <= MAX_HUB_DEGREE]
        n_cands = [new_by_addr[a] for a in new_nbrs if a in unmatched_new and len(new_by_addr[a].callees) + len(new_by_addr[a].callers) <= MAX_HUB_DEGREE]
        if not o_cands or not n_cands:
            return
        sole, scored = len(o_cands) == 1 and len(n_cands) == 1, []
        for oc in o_cands:
            oc_feats = set(oc.strings) | set(oc.imports)
            for nc in n_cands:
                if oc.norm_hash and oc.norm_hash == nc.norm_hash:
                    score = 0.92
                else:
                    max_sz = max(oc.size, nc.size)
                    sz_sim = 1.0 if max_sz <= 0 else max(0.0, 1.0 - abs(oc.size - nc.size) / float(max_sz))
                    if not (max_sz == 0 or (1.0 - sz_sim) <= CALL_GRAPH_SIZE_TOLERANCE or (max_sz <= 64 and abs(oc.size - nc.size) <= 32)):
                        continue
                    jac = _jaccard(oc_feats, set(nc.strings) | set(nc.imports))
                    score = max(0.65, 0.5 * sz_sim + 0.3 * jac + 0.2) if sole else (0.55 * sz_sim + 0.45 * jac)
                if score >= 0.5:
                    scored.append((score, oc.address, nc.address))
        for score, oa, na in sorted(scored, key=lambda it: (-it[0], it[1], it[2])):
            if oa in unmatched_old and na in unmatched_new:
                _record(old_by_addr[oa], new_by_addr[na], "call_graph", min(0.92, score))
                if wave + 1 < MAX_PROPAGATION_WAVES:
                    queue.append((oa, na, wave + 1))

    while queue:
        oa, na, wave = queue.popleft()
        ofn, nfn = old_by_addr[oa], new_by_addr[na]
        if len(ofn.callees) + len(ofn.callers) <= MAX_HUB_DEGREE and len(nfn.callees) + len(nfn.callers) <= MAX_HUB_DEGREE:
            _propagate(ofn.callees, nfn.callees, wave)
            _propagate(ofn.callers, nfn.callers, wave)

    bkt_fn = lambda f: 0 if f.size <= 0 else int(math.log2(f.size) * 4.0)  # noqa: E731
    o_bkt, n_bkt = _group_by((old_by_addr[a] for a in sorted(unmatched_old)), bkt_fn), _group_by((new_by_addr[a] for a in sorted(unmatched_new)), bkt_fn)
    o_fc: dict[str, set[str]] = {}
    n_fc: dict[str, set[str]] = {}
    fuzzy: list[tuple[float, int, str, str]] = []
    for bid in sorted(o_bkt):
        if len(o_list := o_bkt[bid]) > MAX_FUZZY_BUCKET:
            continue
        n_pool: list[FunctionFeature] = []
        skip = False
        for adj in (bid - 1, bid, bid + 1):
            if nb := n_bkt.get(adj):
                if len(nb) > MAX_FUZZY_BUCKET:
                    skip = True
                    break
                n_pool.extend(nb)
        if skip or not n_pool or len(n_pool) > MAX_FUZZY_BUCKET:
            continue
        for ofn in o_list:
            if not (of := o_fc.setdefault(ofn.address, _fuzzy_feature_set(ofn, matched_callee_map=old_to_new, is_old=True))):
                continue
            for nfn in n_pool:
                if (max_sz := max(ofn.size, nfn.size)) > 0 and abs(ofn.size - nfn.size) > FUZZY_SIZE_TOLERANCE * max_sz:
                    continue
                if (nf := n_fc.setdefault(nfn.address, _fuzzy_feature_set(nfn, matched_callee_map=new_to_old, is_old=False))) and (jac := _jaccard(of, nf)) >= FUZZY_JACCARD_THRESHOLD:
                    fuzzy.append((jac, -abs(ofn.size - nfn.size), ofn.address, nfn.address))
    for jac, _, oa, na in sorted(fuzzy, key=lambda it: (-it[0], -it[1], it[2], it[3])):
        if oa in unmatched_old and na in unmatched_new:
            _record(old_by_addr[oa], new_by_addr[na], "fuzzy", jac)

    changes, unchanged_items, mod_cnt, unch_cnt = [], [], 0, 0
    for o, n, method, conf in matched:
        base = {"name": n.name or o.name, "old_address": o.address, "new_address": n.address, "old_size": o.size, "new_size": n.size, "match_method": method, "match_confidence": conf}
        if o.norm_hash != n.norm_hash or o.size != n.size or o.signature != n.signature or set(o.strings) != set(n.strings) or set(o.imports) != set(n.imports) or len(o.callees) != len(n.callees):
            mod_cnt += 1
            score, details = _score_modified(o, n)
            changes.append({"diff_kind": "modified", **base, "old_name": o.name, "new_name": n.name, "old_hash": o.norm_hash, "new_hash": n.norm_hash, "change_score": score, **details})
        else:
            unch_cnt += 1
            if include_unchanged:
                unchanged_items.append({"diff_kind": "unchanged", **base, "change_score": 0.0})

    for kind, pfx, base_s, addrs, lookup in (("added", "new", 2.5, unmatched_new, new_by_addr), ("removed", "old", 1.5, unmatched_old, old_by_addr)):
        for addr in sorted(addrs):
            fn = lookup[addr]
            sc = round(base_s + min(3.0, fn.size / 64.0) + min(4.5, len(fn.strings) * 1.5) + min(4.0, len(fn.imports) * 2.0) + _security_keyword_boost(fn.name, fn.strings, fn.imports), 4)
            changes.append({"diff_kind": kind, "name": fn.name, f"{pfx}_address": fn.address, f"{pfx}_size": fn.size, f"{pfx}_hash": fn.norm_hash, f"{pfx}_strings": list(fn.strings[:8]), f"{pfx}_imports": list(fn.imports[:8]), "match_method": "unmatched", "match_confidence": 0.0, "change_score": sc})

    all_items = sorted(changes + unchanged_items if include_unchanged else changes, key=lambda it: (-float(it.get("change_score", 0.0)), _DIFF_KIND_ORDER.get(str(it.get("diff_kind", "")), 9), str(it.get("name", "")), str(it.get("new_address") or it.get("old_address") or "")))
    page = all_items[eff_offset : eff_offset + eff_limit]
    return {
        "old_program_id": old.program_id, "new_program_id": new.program_id,
        "summary": {
            "old_function_count": len(old.functions), "new_function_count": len(new.functions), "matched_count": len(matched),
            "unchanged_count": unch_cnt, "modified_count": mod_cnt, "added_count": len(unmatched_new), "removed_count": len(unmatched_old),
            "by_match_method": dict(sorted(by_method.items())), "total_changes": len(all_items), "total_returned": len(page),
            "offset": eff_offset, "limit": eff_limit, "has_more": eff_offset + len(page) < len(all_items),
        },
        "changes": page,
    }

def diff_programs(workspace: Any, old_program_id: str, new_program_id: str, *, program_locks: Any | None = None, include_unchanged: bool = False, limit: int = 100, offset: int = 0, max_functions: int = MAX_SNAPSHOT_FUNCTIONS) -> dict[str, Any]:
    if not old_program_id or not str(old_program_id).strip():
        raise ToolInputError("program_id 不能为空")
    if not new_program_id or not str(new_program_id).strip():
        raise ToolInputError("compare_program_id 不能为空")
    old_clean, new_clean = str(old_program_id).strip(), str(new_program_id).strip()
    if old_clean == new_clean:
        raise ToolInputError("program_id 与 compare_program_id 不能相同")
    resolver = getattr(workspace, "resolve_program_id", None)
    resolved_old = str(resolver(old_clean)) if callable(resolver) else old_clean
    resolved_new = str(resolver(new_clean)) if callable(resolver) else new_clean
    if resolved_old == resolved_new:
        raise ToolInputError("program_id 与 compare_program_id 不能相同")
    snapshots: dict[str, ProgramDiffSnapshot] = {}
    for pid in sorted((resolved_old, resolved_new)):
        snapshots[pid] = extract_snapshot(workspace, pid, program_locks=program_locks, max_functions=max_functions)
    return diff_snapshots(
        snapshots[resolved_old],
        snapshots[resolved_new],
        include_unchanged=include_unchanged, limit=limit, offset=offset,
    )
