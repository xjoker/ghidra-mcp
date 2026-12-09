"""跨程序二进制差异引擎（Java 单次 JNI 快照 + 零双锁四阶段匹配与排序）。

严格锁纪律：
- ``extract_snapshot`` 仅在单程序 ``program_locks.hold_read(program_id)`` 内提取特征并立即释放锁；
- ``diff_programs`` 顺序提取 ``old`` 与 ``new`` 快照，绝不同时持有两把程序锁（零双锁死锁风险）。
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Sequence
from contextlib import nullcontext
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

MAX_SNAPSHOT_FUNCTIONS = 200_000
MAX_HUB_DEGREE = 64
MAX_FUZZY_BUCKET = 200
MAX_PROPAGATION_WAVES = 6
FUZZY_SIZE_TOLERANCE = 0.25
FUZZY_JACCARD_THRESHOLD = 0.5
CALL_GRAPH_SIZE_TOLERANCE = 0.35

_AUTO_NAME_RE = re.compile(
    r"^(?:thunk_|j_)?(?:FUN|sub|LAB|DAT|EXT_FUN)_[0-9a-fA-F]+$",
    re.IGNORECASE,
)

_SECURITY_KEYWORD_RE = re.compile(
    r"(?:auth|verify|check|sign|crypt|aes|rsa|ecdsa|hmac|sha\d*|ssl|tls|cert|pin|"
    r"ptrace|frida|jailbreak|root|debug|token|key|secret|passwd|password|"
    r"memcpy|strcpy|sprintf|dlopen|dlsym|eval|exec|sandbox|entitlement|receipt|"
    r"parse|decode|bounds|overflow|sanitize|validate|guard|anti|tamper|hook)",
    re.IGNORECASE,
)

_DIFF_KIND_ORDER = {
    "modified": 0,
    "added": 1,
    "removed": 2,
    "unchanged": 3,
}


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
    stripped = (name or "").strip()
    if not stripped:
        return True
    if _AUTO_NAME_RE.match(stripped):
        return True
    return search_index.is_auto_hex_name(stripped)


def canonicalize_name(name: str) -> str:
    stripped = (name or "").strip()
    if is_auto_generated_name(stripped):
        return ""
    return stripped


def _canonical_match_key(fn: FunctionFeature) -> str:
    if fn.canonical_name and not is_auto_generated_name(fn.canonical_name):
        return fn.canonical_name.strip()
    return ""


def _unescape_tsv_field(raw: str) -> str:
    if "\\" not in raw:
        return raw
    out: list[str] = []
    i = 0
    length = len(raw)
    while i < length:
        ch = raw[i]
        if ch == "\\" and i + 1 < length:
            nxt = raw[i + 1]
            if nxt == "t":
                out.append("\t")
            elif nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "\\":
                out.append("\\")
            else:
                out.append(nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_csv_field(raw: str) -> tuple[str, ...]:
    if not raw:
        return ()
    return tuple(tok for tok in (_unescape_tsv_field(part).strip() for part in raw.split(",")) if tok)


def _parse_snapshot_tsv(program_id: str, tsv_path: Path) -> ProgramDiffSnapshot:
    features: list[FunctionFeature] = []
    with tsv_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            row = line.rstrip("\r\n")
            if not row:
                continue
            parts = row.split("\t")
            if len(parts) < 8:
                parts.extend([""] * (8 - len(parts)))
            entry_hex = _unescape_tsv_field(parts[0]).strip()
            name = _unescape_tsv_field(parts[1]).strip()
            try:
                size = int(parts[2])
            except ValueError:
                size = 0
            mnem_hash = _unescape_tsv_field(parts[3]).strip()
            callees = _split_csv_field(parts[4])
            callers = _split_csv_field(parts[5])
            strings = _split_csv_field(parts[6])
            imports = _split_csv_field(parts[7])
            features.append(
                FunctionFeature(
                    address=entry_hex,
                    name=name,
                    canonical_name=canonicalize_name(name),
                    size=max(0, size),
                    norm_hash=mnem_hash,
                    callees=callees,
                    callers=callers,
                    strings=strings,
                    imports=imports,
                )
            )
    return ProgramDiffSnapshot(program_id=program_id, functions=tuple(features))


def _load_java_diff_exporter() -> Any | None:
    try:
        import jpype

        if not jpype.isJVMStarted():
            return None
        return jpype.JClass("ghidra.mcp.FastDiffSnapshotExporter")
    except Exception:
        return None


def _flow_tag(flow: Any) -> str:
    if flow is None:
        return "F"
    is_terminal = getattr(flow, "isTerminal", None)
    if callable(is_terminal) and is_terminal():
        return "T"
    is_call = getattr(flow, "isCall", None)
    is_computed = getattr(flow, "isComputed", None)
    if callable(is_call) and is_call():
        return "IC" if (callable(is_computed) and is_computed()) else "C"
    is_jump = getattr(flow, "isJump", None)
    is_cond = getattr(flow, "isConditional", None)
    if callable(is_jump) and is_jump():
        if callable(is_cond) and is_cond():
            return "CJ"
        return "IJ" if (callable(is_computed) and is_computed()) else "J"
    return "F"


def _compute_python_instruction_hash(listing: Any, body: Any) -> str:
    if listing is None or body is None:
        return ""
    get_insns = getattr(listing, "getInstructions", None)
    if not callable(get_insns):
        return ""
    try:
        insns = get_insns(body, True)
    except Exception:
        return ""
    digest = hashlib.sha256()
    count = 0
    for insn in insns:
        if count >= 8192:
            break
        get_mnem = getattr(insn, "getMnemonicString", None)
        mnem = str(get_mnem() if callable(get_mnem) else getattr(insn, "mnemonic", ""))
        get_flow = getattr(insn, "getFlowType", None)
        flow = get_flow() if callable(get_flow) else getattr(insn, "flow_type", None)
        digest.update(mnem.encode("utf-8", errors="ignore"))
        digest.update(b"|")
        digest.update(_flow_tag(flow).encode("ascii"))
        digest.update(b"\n")
        count += 1
    if count == 0:
        return ""
    return digest.hexdigest()[:16]


def _fallback_feature_hash(
    *,
    signature: str,
    size: int,
    callees_count: int,
    callers_count: int,
    strings: Sequence[str],
    imports: Sequence[str],
) -> str:
    payload = {
        "signature": signature,
        "size": size,
        "callees": callees_count,
        "callers": callers_count,
        "strings": sorted(set(strings)),
        "imports": sorted(set(imports)),
    }
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:16]


def _extract_str_tuple(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, (str, bytes)):
        return ()
    items: list[str] = []
    seen: set[str] = set()
    for item in raw:
        val = str(item).strip()
        if val and val not in seen:
            seen.add(val)
            items.append(val)
    return tuple(items)


def _extract_snapshot_python(
    program_id: str,
    program: Any,
    *,
    max_functions: int = MAX_SNAPSHOT_FUNCTIONS,
) -> ProgramDiffSnapshot:
    get_fm = getattr(program, "getFunctionManager", None)
    if not callable(get_fm):
        return ProgramDiffSnapshot(program_id=program_id, functions=())
    func_mgr = get_fm()
    get_fns = getattr(func_mgr, "getFunctions", None)
    if not callable(get_fns):
        return ProgramDiffSnapshot(program_id=program_id, functions=())

    get_listing = getattr(program, "getListing", None)
    listing = get_listing() if callable(get_listing) else None

    features: list[FunctionFeature] = []
    for fn in get_fns(True):
        if len(features) >= max_functions:
            break
        is_ext = getattr(fn, "isExternal", None)
        if callable(is_ext) and is_ext():
            continue

        get_ep = getattr(fn, "getEntryPoint", None)
        address = str(get_ep()) if callable(get_ep) else str(getattr(fn, "address", ""))
        get_name = getattr(fn, "getName", None)
        name = str(get_name() or "") if callable(get_name) else str(getattr(fn, "name", "") or "")

        body = None
        get_body = getattr(fn, "getBody", None)
        if callable(get_body):
            try:
                body = get_body()
            except Exception:
                body = None

        size = 0
        if body is not None:
            get_num = getattr(body, "getNumAddresses", None)
            if callable(get_num):
                try:
                    size = int(get_num())
                except Exception:
                    size = 0
        if size == 0 and hasattr(fn, "size"):
            try:
                size = int(getattr(fn, "size") or 0)
            except (TypeError, ValueError):
                size = 0

        signature = ""
        get_sig = getattr(fn, "getSignature", None)
        if callable(get_sig):
            try:
                signature = str(get_sig() or "")
            except Exception:
                signature = ""

        callees = _extract_str_tuple(getattr(fn, "callees", None))
        callers = _extract_str_tuple(getattr(fn, "callers", None))
        strings = _extract_str_tuple(getattr(fn, "strings", None))
        imports = _extract_str_tuple(getattr(fn, "imports", None))

        if not callees:
            get_called = getattr(fn, "getCalledFunctions", None)
            if callable(get_called):
                try:
                    called_list = get_called(None)
                    c_addrs: list[str] = []
                    imp_list: list[str] = list(imports)
                    for target in called_list:
                        t_ext = getattr(target, "isExternal", None)
                        if callable(t_ext) and t_ext():
                            t_name = str(target.getName() or "")
                            if t_name and t_name not in imp_list:
                                imp_list.append(t_name)
                        else:
                            c_addrs.append(str(target.getEntryPoint()))
                    callees = tuple(dict.fromkeys(c_addrs))
                    imports = tuple(dict.fromkeys(imp_list))
                except Exception:
                    pass

        if not callers:
            get_calling = getattr(fn, "getCallingFunctions", None)
            if callable(get_calling):
                try:
                    calling_list = get_calling(None)
                    callers = tuple(
                        dict.fromkeys(
                            str(c.getEntryPoint())
                            for c in calling_list
                            if not (callable(getattr(c, "isExternal", None)) and c.isExternal())
                        )
                    )
                except Exception:
                    pass

        raw_hash = getattr(fn, "norm_hash", None)
        if isinstance(raw_hash, str) and raw_hash.strip():
            norm_hash = raw_hash.strip()
        else:
            norm_hash = _compute_python_instruction_hash(listing, body)
            if not norm_hash:
                norm_hash = _fallback_feature_hash(
                    signature=signature,
                    size=max(0, size),
                    callees_count=len(callees),
                    callers_count=len(callers),
                    strings=strings,
                    imports=imports,
                )

        features.append(
            FunctionFeature(
                address=address,
                name=name,
                canonical_name=canonicalize_name(name),
                size=max(0, size),
                norm_hash=norm_hash,
                callees=callees,
                callers=callers,
                strings=strings,
                imports=imports,
                signature=signature,
            )
        )

    return ProgramDiffSnapshot(program_id=program_id, functions=tuple(features))


def _hold_single_read_lock(program_locks: Any | None, program_id: str) -> Any:
    if program_locks is None:
        return nullcontext()
    hold_read = getattr(program_locks, "hold_read", None)
    if callable(hold_read):
        return hold_read(program_id)
    return nullcontext()


def extract_snapshot(
    workspace: Any,
    program_id: str,
    *,
    program_locks: Any | None = None,
    max_functions: int = MAX_SNAPSHOT_FUNCTIONS,
) -> ProgramDiffSnapshot:
    """在单程序读锁内提取结构特征快照并立即释放锁（绝不同时持有两把程序锁）。"""

    if not program_id or not str(program_id).strip():
        raise ToolInputError("program_id 不能为空")

    exporter = _load_java_diff_exporter()
    tmp_tsv_path: Path | None = None
    snapshot: ProgramDiffSnapshot | None = None

    try:
        with _hold_single_read_lock(program_locks, program_id):
            api = workspace.get(program_id)
            get_prog = getattr(api, "getCurrentProgram", None)
            program = get_prog() if callable(get_prog) else api

            if exporter is not None:
                try:
                    import jpype

                    fd, tmp_name = tempfile.mkstemp(prefix="ghidra-diff-", suffix=".tsv")
                    os.close(fd)
                    tmp_tsv_path = Path(tmp_name)
                    java_file = jpype.JClass("java.io.File")(str(tmp_tsv_path))
                    exported = int(exporter.exportSnapshot(program, java_file, None))
                    if exported < 0:
                        tmp_tsv_path.unlink(missing_ok=True)
                        tmp_tsv_path = None
                except Exception:
                    if tmp_tsv_path is not None:
                        tmp_tsv_path.unlink(missing_ok=True)
                        tmp_tsv_path = None

            if tmp_tsv_path is None:
                snapshot = _extract_snapshot_python(
                    program_id, program, max_functions=max_functions
                )

        # 读锁已释放：在锁外解析 TSV 快照
        if snapshot is None and tmp_tsv_path is not None:
            snapshot = _parse_snapshot_tsv(program_id, tmp_tsv_path)
    finally:
        if tmp_tsv_path is not None:
            tmp_tsv_path.unlink(missing_ok=True)

    return snapshot if snapshot is not None else ProgramDiffSnapshot(program_id=program_id, functions=())


def _degree(fn: FunctionFeature) -> int:
    return len(fn.callees) + len(fn.callers)


def _size_similarity(size_a: int, size_b: int) -> float:
    max_sz = max(size_a, size_b)
    if max_sz <= 0:
        return 1.0
    return max(0.0, 1.0 - abs(size_a - size_b) / float(max_sz))


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    if inter == 0:
        return 0.0
    return inter / float(len(a | b))


def _fuzzy_feature_set(
    fn: FunctionFeature,
    *,
    matched_callee_map: dict[str, str],
    is_old: bool,
) -> set[str]:
    feats: set[str] = set()
    for s in fn.strings:
        feats.add(f"s:{s}")
    for imp in fn.imports:
        feats.add(f"i:{imp}")
    for callee in fn.callees:
        partner = matched_callee_map.get(callee)
        if partner is not None:
            token = f"m:{callee}->{partner}" if is_old else f"m:{partner}->{callee}"
            feats.add(token)
    return feats


def _size_bucket(size: int) -> int:
    if size <= 0:
        return 0
    return int(math.log2(size) * 4.0)


def _security_keyword_boost(
    name: str,
    strings: Iterable[str],
    imports: Iterable[str],
) -> float:
    hits: set[str] = set()
    for text in (name, *strings, *imports):
        if not text:
            continue
        for match in _SECURITY_KEYWORD_RE.finditer(text):
            hits.add(match.group(0).lower())
            if len(hits) >= 3:
                return 4.5
    return len(hits) * 1.5


def _score_modified(old_fn: FunctionFeature, new_fn: FunctionFeature) -> tuple[float, dict[str, Any]]:
    old_str = set(old_fn.strings)
    new_str = set(new_fn.strings)
    old_imp = set(old_fn.imports)
    new_imp = set(new_fn.imports)

    added_strings = sorted(new_str - old_str)
    removed_strings = sorted(old_str - new_str)
    added_imports = sorted(new_imp - old_imp)
    removed_imports = sorted(old_imp - new_imp)

    size_delta = new_fn.size - old_fn.size
    callee_delta = len(new_fn.callees) - len(old_fn.callees)

    score = 0.0
    if old_fn.norm_hash != new_fn.norm_hash:
        score += 3.0
    if size_delta != 0:
        score += min(5.0, abs(size_delta) / 32.0)
    if added_strings or removed_strings:
        score += min(6.0, (len(added_strings) + len(removed_strings)) * 1.5)
    if added_imports or removed_imports:
        score += min(6.0, (len(added_imports) + len(removed_imports)) * 2.0)
    if callee_delta != 0:
        score += min(4.0, abs(callee_delta) * 1.0)
    if old_fn.signature != new_fn.signature:
        score += 2.0

    score += _security_keyword_boost(
        new_fn.name or old_fn.name,
        (*added_strings, *new_fn.strings),
        (*added_imports, *new_fn.imports),
    )
    return round(max(0.1, score), 4), {
        "size_delta": size_delta,
        "callee_delta": callee_delta,
        "added_strings": added_strings[:8],
        "removed_strings": removed_strings[:8],
        "added_imports": added_imports[:8],
        "removed_imports": removed_imports[:8],
    }


def _score_unmatched(fn: FunctionFeature, *, is_added: bool) -> float:
    score = 2.5 if is_added else 1.5
    score += min(3.0, fn.size / 64.0)
    score += min(4.5, len(fn.strings) * 1.5)
    score += min(4.0, len(fn.imports) * 2.0)
    score += _security_keyword_boost(fn.name, fn.strings, fn.imports)
    return round(score, 4)


def _is_modified(old_fn: FunctionFeature, new_fn: FunctionFeature) -> bool:
    if old_fn.norm_hash != new_fn.norm_hash:
        return True
    if old_fn.size != new_fn.size:
        return True
    if old_fn.signature != new_fn.signature:
        return True
    if set(old_fn.strings) != set(new_fn.strings):
        return True
    if set(old_fn.imports) != set(new_fn.imports):
        return True
    if len(old_fn.callees) != len(new_fn.callees):
        return True
    return False


def diff_snapshots(
    old: ProgramDiffSnapshot,
    new: ProgramDiffSnapshot,
    *,
    include_unchanged: bool = False,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    """四阶段确定性跨程序函数匹配与差异排序。

    - Pass 1: 精确规范名（非 ``FUN_`` / ``sub_``）匹配
    - Pass 2: 全局唯一 ``norm_hash`` 锚点（仅当两侧未匹配集合中该 hash 均恰出现 1 次）
    - Pass 3: 从已匹配锚点沿调用图（callees/callers）传播（跳过 ``degree > 64`` 的高扇出枢纽节点）
    - Pass 4: 有界模糊匹配（±25% 大小分桶，跳过 > 200 桶，``{strings, imports, matched_callees}`` Jaccard >= 0.5）
    """

    eff_offset = max(0, int(offset))
    eff_limit = max(1, min(int(limit), 1000))

    old_by_addr: dict[str, FunctionFeature] = {fn.address: fn for fn in old.functions}
    new_by_addr: dict[str, FunctionFeature] = {fn.address: fn for fn in new.functions}

    unmatched_old: set[str] = set(old_by_addr)
    unmatched_new: set[str] = set(new_by_addr)
    old_to_new: dict[str, str] = {}
    new_to_old: dict[str, str] = {}
    matched: list[tuple[FunctionFeature, FunctionFeature, str, float]] = []
    by_match_method: Counter[str] = Counter()

    def _record_match(
        old_fn: FunctionFeature,
        new_fn: FunctionFeature,
        method: str,
        confidence: float,
    ) -> None:
        if old_fn.address not in unmatched_old or new_fn.address not in unmatched_new:
            return
        unmatched_old.remove(old_fn.address)
        unmatched_new.remove(new_fn.address)
        old_to_new[old_fn.address] = new_fn.address
        new_to_old[new_fn.address] = old_fn.address
        matched.append((old_fn, new_fn, method, round(confidence, 4)))
        by_match_method[method] += 1

    # ------------------------------------------------------------------
    # Pass 1: Exact canonical non-FUN_/sub_ name match
    # ------------------------------------------------------------------
    old_by_name: dict[str, list[FunctionFeature]] = defaultdict(list)
    new_by_name: dict[str, list[FunctionFeature]] = defaultdict(list)
    for addr in sorted(unmatched_old):
        fn = old_by_addr[addr]
        key = _canonical_match_key(fn)
        if key:
            old_by_name[key].append(fn)
    for addr in sorted(unmatched_new):
        fn = new_by_addr[addr]
        key = _canonical_match_key(fn)
        if key:
            new_by_name[key].append(fn)

    for key in sorted(set(old_by_name) & set(new_by_name)):
        old_list = old_by_name[key]
        new_list = new_by_name[key]
        if len(old_list) == 1 and len(new_list) == 1:
            _record_match(old_list[0], new_list[0], "exact_name", 1.0)
        else:
            # 存在同名重载/静态函数时，仅对同 hash 且唯一的配对做确定性匹配
            o_hash_map: dict[str, list[FunctionFeature]] = defaultdict(list)
            n_hash_map: dict[str, list[FunctionFeature]] = defaultdict(list)
            for fn in old_list:
                if fn.norm_hash:
                    o_hash_map[fn.norm_hash].append(fn)
            for fn in new_list:
                if fn.norm_hash:
                    n_hash_map[fn.norm_hash].append(fn)
            for h in sorted(set(o_hash_map) & set(n_hash_map)):
                if len(o_hash_map[h]) == 1 and len(n_hash_map[h]) == 1:
                    _record_match(o_hash_map[h][0], n_hash_map[h][0], "exact_name", 1.0)

    # ------------------------------------------------------------------
    # Pass 2: Globally unique norm_hash anchors (strict 1-to-1 uniqueness)
    # ------------------------------------------------------------------
    old_hash_groups: dict[str, list[FunctionFeature]] = defaultdict(list)
    new_hash_groups: dict[str, list[FunctionFeature]] = defaultdict(list)
    for addr in sorted(unmatched_old):
        fn = old_by_addr[addr]
        if fn.norm_hash:
            old_hash_groups[fn.norm_hash].append(fn)
    for addr in sorted(unmatched_new):
        fn = new_by_addr[addr]
        if fn.norm_hash:
            new_hash_groups[fn.norm_hash].append(fn)

    for h in sorted(set(old_hash_groups) & set(new_hash_groups)):
        if len(old_hash_groups[h]) == 1 and len(new_hash_groups[h]) == 1:
            _record_match(old_hash_groups[h][0], new_hash_groups[h][0], "unique_hash", 0.95)

    # ------------------------------------------------------------------
    # Pass 3: Call-graph propagation from matched anchors (skip degree > 64 hubs)
    # ------------------------------------------------------------------
    queue: deque[tuple[str, str, int]] = deque(
        (ofn.address, nfn.address, 0) for ofn, nfn, _, _ in matched
    )

    def _propagate_neighbors(
        old_neighbor_addrs: Iterable[str],
        new_neighbor_addrs: Iterable[str],
        wave: int,
    ) -> None:
        old_cands = [
            old_by_addr[a]
            for a in old_neighbor_addrs
            if a in unmatched_old and _degree(old_by_addr[a]) <= MAX_HUB_DEGREE
        ]
        new_cands = [
            new_by_addr[a]
            for a in new_neighbor_addrs
            if a in unmatched_new and _degree(new_by_addr[a]) <= MAX_HUB_DEGREE
        ]
        if not old_cands or not new_cands:
            return

        sole_pair = len(old_cands) == 1 and len(new_cands) == 1
        scored: list[tuple[float, str, str]] = []
        for oc in old_cands:
            oc_feats = set(oc.strings) | set(oc.imports)
            for nc in new_cands:
                if oc.norm_hash and oc.norm_hash == nc.norm_hash:
                    score = 0.92
                else:
                    sz_sim = _size_similarity(oc.size, nc.size)
                    max_sz = max(oc.size, nc.size)
                    size_ok = (
                        max_sz == 0
                        or (1.0 - sz_sim) <= CALL_GRAPH_SIZE_TOLERANCE
                        or (max_sz <= 64 and abs(oc.size - nc.size) <= 32)
                    )
                    if not size_ok:
                        continue
                    nc_feats = set(nc.strings) | set(nc.imports)
                    feat_jac = _jaccard(oc_feats, nc_feats)
                    if sole_pair:
                        score = max(0.65, 0.5 * sz_sim + 0.3 * feat_jac + 0.2)
                    else:
                        score = 0.55 * sz_sim + 0.45 * feat_jac
                if score >= 0.5:
                    scored.append((score, oc.address, nc.address))

        scored.sort(key=lambda item: (-item[0], item[1], item[2]))
        for score, oa, na in scored:
            if oa in unmatched_old and na in unmatched_new:
                _record_match(old_by_addr[oa], new_by_addr[na], "call_graph", min(0.92, score))
                if wave + 1 < MAX_PROPAGATION_WAVES:
                    queue.append((oa, na, wave + 1))

    while queue:
        oa, na, wave = queue.popleft()
        ofn = old_by_addr[oa]
        nfn = new_by_addr[na]
        if _degree(ofn) > MAX_HUB_DEGREE or _degree(nfn) > MAX_HUB_DEGREE:
            continue
        _propagate_neighbors(ofn.callees, nfn.callees, wave)
        _propagate_neighbors(ofn.callers, nfn.callers, wave)

    # ------------------------------------------------------------------
    # Pass 4: Bounded fuzzy match (size ±25% bucket, skip buckets > 200, Jaccard >= 0.5)
    # ------------------------------------------------------------------
    old_buckets: dict[int, list[FunctionFeature]] = defaultdict(list)
    new_buckets: dict[int, list[FunctionFeature]] = defaultdict(list)
    for addr in sorted(unmatched_old):
        fn = old_by_addr[addr]
        old_buckets[_size_bucket(fn.size)].append(fn)
    for addr in sorted(unmatched_new):
        fn = new_by_addr[addr]
        new_buckets[_size_bucket(fn.size)].append(fn)

    old_feat_cache: dict[str, set[str]] = {}
    new_feat_cache: dict[str, set[str]] = {}

    fuzzy_candidates: list[tuple[float, int, str, str]] = []
    for bucket_id in sorted(old_buckets):
        o_list = old_buckets[bucket_id]
        if len(o_list) > MAX_FUZZY_BUCKET:
            continue
        # 检查相邻分桶以完整覆盖 ±25% 尺寸容差
        n_pool: list[FunctionFeature] = []
        skip_bucket = False
        for adj in (bucket_id - 1, bucket_id, bucket_id + 1):
            nb = new_buckets.get(adj)
            if not nb:
                continue
            if len(nb) > MAX_FUZZY_BUCKET:
                skip_bucket = True
                break
            n_pool.extend(nb)
        if skip_bucket or not n_pool or len(n_pool) > MAX_FUZZY_BUCKET:
            continue

        for ofn in o_list:
            ofeats = old_feat_cache.get(ofn.address)
            if ofeats is None:
                ofeats = _fuzzy_feature_set(ofn, matched_callee_map=old_to_new, is_old=True)
                old_feat_cache[ofn.address] = ofeats
            if not ofeats:
                continue
            for nfn in n_pool:
                max_sz = max(ofn.size, nfn.size)
                if max_sz > 0 and abs(ofn.size - nfn.size) > FUZZY_SIZE_TOLERANCE * max_sz:
                    continue
                nfeats = new_feat_cache.get(nfn.address)
                if nfeats is None:
                    nfeats = _fuzzy_feature_set(nfn, matched_callee_map=new_to_old, is_old=False)
                    new_feat_cache[nfn.address] = nfeats
                if not nfeats:
                    continue
                jac = _jaccard(ofeats, nfeats)
                if jac >= FUZZY_JACCARD_THRESHOLD:
                    fuzzy_candidates.append(
                        (jac, -abs(ofn.size - nfn.size), ofn.address, nfn.address)
                    )

    fuzzy_candidates.sort(key=lambda item: (-item[0], -item[1], item[2], item[3]))
    for jac, _, oa, na in fuzzy_candidates:
        if oa in unmatched_old and na in unmatched_new:
            _record_match(old_by_addr[oa], new_by_addr[na], "fuzzy", jac)

    # ------------------------------------------------------------------
    # Classification & Deterministic Ranking
    # ------------------------------------------------------------------
    changes: list[dict[str, Any]] = []
    unchanged_items: list[dict[str, Any]] = []
    modified_count = 0
    unchanged_count = 0

    for old_fn, new_fn, method, confidence in matched:
        if _is_modified(old_fn, new_fn):
            modified_count += 1
            score, details = _score_modified(old_fn, new_fn)
            changes.append(
                {
                    "diff_kind": "modified",
                    "name": new_fn.name or old_fn.name,
                    "old_name": old_fn.name,
                    "new_name": new_fn.name,
                    "old_address": old_fn.address,
                    "new_address": new_fn.address,
                    "old_size": old_fn.size,
                    "new_size": new_fn.size,
                    "old_hash": old_fn.norm_hash,
                    "new_hash": new_fn.norm_hash,
                    "match_method": method,
                    "match_confidence": confidence,
                    "change_score": score,
                    **details,
                }
            )
        else:
            unchanged_count += 1
            if include_unchanged:
                unchanged_items.append(
                    {
                        "diff_kind": "unchanged",
                        "name": new_fn.name or old_fn.name,
                        "old_address": old_fn.address,
                        "new_address": new_fn.address,
                        "old_size": old_fn.size,
                        "new_size": new_fn.size,
                        "match_method": method,
                        "match_confidence": confidence,
                        "change_score": 0.0,
                    }
                )

    added_count = 0
    for addr in sorted(unmatched_new):
        added_count += 1
        nfn = new_by_addr[addr]
        changes.append(
            {
                "diff_kind": "added",
                "name": nfn.name,
                "new_address": nfn.address,
                "new_size": nfn.size,
                "new_hash": nfn.norm_hash,
                "new_strings": list(nfn.strings[:8]),
                "new_imports": list(nfn.imports[:8]),
                "match_method": "unmatched",
                "match_confidence": 0.0,
                "change_score": _score_unmatched(nfn, is_added=True),
            }
        )

    removed_count = 0
    for addr in sorted(unmatched_old):
        removed_count += 1
        ofn = old_by_addr[addr]
        changes.append(
            {
                "diff_kind": "removed",
                "name": ofn.name,
                "old_address": ofn.address,
                "old_size": ofn.size,
                "old_hash": ofn.norm_hash,
                "old_strings": list(ofn.strings[:8]),
                "old_imports": list(ofn.imports[:8]),
                "match_method": "unmatched",
                "match_confidence": 0.0,
                "change_score": _score_unmatched(ofn, is_added=False),
            }
        )

    all_items = changes + unchanged_items if include_unchanged else changes
    all_items.sort(
        key=lambda item: (
            -float(item.get("change_score", 0.0)),
            _DIFF_KIND_ORDER.get(str(item.get("diff_kind", "")), 9),
            str(item.get("name", "")),
            str(item.get("new_address") or item.get("old_address") or ""),
        )
    )

    page = all_items[eff_offset : eff_offset + eff_limit]
    return {
        "old_program_id": old.program_id,
        "new_program_id": new.program_id,
        "summary": {
            "old_function_count": len(old.functions),
            "new_function_count": len(new.functions),
            "matched_count": len(matched),
            "unchanged_count": unchanged_count,
            "modified_count": modified_count,
            "added_count": added_count,
            "removed_count": removed_count,
            "by_match_method": dict(sorted(by_match_method.items())),
            "total_changes": len(all_items),
            "total_returned": len(page),
            "offset": eff_offset,
            "limit": eff_limit,
            "has_more": eff_offset + len(page) < len(all_items),
        },
        "changes": page,
    }


def diff_programs(
    workspace: Any,
    old_program_id: str,
    new_program_id: str,
    *,
    program_locks: Any | None = None,
    include_unchanged: bool = False,
    limit: int = 100,
    offset: int = 0,
    max_functions: int = MAX_SNAPSHOT_FUNCTIONS,
) -> dict[str, Any]:
    """顺序提取两个程序快照（零双锁）并执行四阶段二进制差异分析。"""

    if not old_program_id or not str(old_program_id).strip():
        raise ToolInputError("program_id 不能为空")
    if not new_program_id or not str(new_program_id).strip():
        raise ToolInputError("compare_program_id 不能为空")
    if str(old_program_id).strip() == str(new_program_id).strip():
        raise ToolInputError("program_id 与 compare_program_id 不能相同")

    old_snapshot = extract_snapshot(
        workspace,
        old_program_id,
        program_locks=program_locks,
        max_functions=max_functions,
    )
    new_snapshot = extract_snapshot(
        workspace,
        new_program_id,
        program_locks=program_locks,
        max_functions=max_functions,
    )
    return diff_snapshots(
        old_snapshot,
        new_snapshot,
        include_unchanged=include_unchanged,
        limit=limit,
        offset=offset,
    )
