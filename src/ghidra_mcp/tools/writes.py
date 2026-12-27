"""函数、符号和注释的事务写工具。"""

import base64
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
import re
import threading
from typing import Any
import uuid
import weakref

from ghidra_mcp.tools._address import parse_address as _address

from .. import evidence_store as _evidence_store
from .. import search_index
from ..patch_journal import PatchJournal, PatchJournalError, get_patch_journal
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace, _ensure_program_instance_id
from ..transaction import program_transaction
from .navigation import ToolInputError

_DEOBF_LOGICAL_KINDS = frozenset({"logical", "cfg", "cff", "state", "state_transition", "dispatcher", "note"})
_DEOBF_PHYSICAL_KINDS = frozenset({"physical", "indirect", "computed_jump", "jump_table", "indirect_branch"})
_DEOBF_LOGICAL_ORIGINS = frozenset({"static_cff", "ghidra_listing"})
_DEOBF_PHYSICAL_ORIGINS = frozenset({"static_indirect_table", "dynamic_trace"})
_INDIRECT_BRANCH_MNEMONICS = frozenset({
    "br", "braa", "brab", "braaz", "brabz", "blr", "blraa", "blrab", "blraaz", "blrabz",
    "bx", "blx", "jmp", "call", "callq", "jalr", "jr",
})
_JUMP_TABLE_MNEMONICS = frozenset({"tbb", "tbh", "tbb.w", "tbh.w"})
_PC_WRITE_MNEMONICS = frozenset({"ldr", "ldr.w", "mov", "mov.w", "add", "add.w"})
_DEOBF_NOTE_PREFIX = "[deobf] logical CFG edge -> "
_DEOBF_MAX_RUN_INSNS = 4096
_MAX_BATCH_FUNCTION_CREATE = 4096
_DEFERRED_SAVE_LOCK = threading.Lock()
_DEFERRED_SAVE_DEBOUNCE_SECONDS = 0.25


@dataclass(slots=True)
class _PendingDeferredSave:
    timer: threading.Timer
    workspace_getter: Any
    program_id: str
    preserve_search_index: bool
    executor: Any | None = None
    program_locks: Any | None = None
    cancelled: bool = False
    started_on_worker: bool = False
    saving_self: bool = False
    done_event: threading.Event = field(default_factory=threading.Event)


_DEFERRED_SAVE_TIMERS: dict[tuple[int, str], _PendingDeferredSave] = {}
_IN_FLIGHT_DEFERRED_SAVES: dict[tuple[int, str], _PendingDeferredSave] = {}
_REC_COMPUTED_JUMP, _REC_LOGICAL_NOTE, _REC_DISASSEMBLY, _REC_BODY_EXPANSION = (
    "COMPUTED_JUMP", "LOGICAL_NOTE", "DISASSEMBLY", "BODY_EXPANSION",
)


class _EmptyBatchRollback(Exception):
    pass


def _call(obj: Any, attr: str, *args: Any, default: Any = None) -> Any:
    fn = getattr(obj, attr, None) if obj is not None else None
    if not callable(fn):
        return default
    try:
        return fn(*args)
    except Exception:
        return default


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
    upper = value.upper()
    try:
        from ghidra.program.model.listing import CommentType
    except ImportError:
        if upper not in {"EOL", "PRE", "POST", "PLATE", "REPEATABLE"}:
            raise ToolInputError("kind 必须是 eol、pre、post、plate 或 repeatable")
        return upper
    try:
        return getattr(CommentType, upper)
    except AttributeError as error:
        raise ToolInputError("kind 必须是 eol、pre、post、plate 或 repeatable") from error


def _address_set(start: Any, end: Any) -> Any:
    from ghidra.program.model.address import AddressSet
    return AddressSet(start, end)


def _body_ranges(body: Any) -> list[dict[str, str]]:
    return [{"start": str(r.getMinAddress()), "end": str(r.getMaxAddress())} for r in body.getAddressRanges()]


def _name(value: str) -> str:
    name = value.strip()
    if not name:
        raise ToolInputError("name 不得为空")
    return name


def _gen_get(program_id: str) -> int:
    fn = getattr(search_index, "get_program_generation", None)
    return int(fn(program_id)) if callable(fn) else 0


def _gen_bump(program_id: str) -> int:
    fn = getattr(search_index, "bump_program_generation", None)
    if callable(fn):
        res = fn(program_id)
        return int(res) if res is not None else _gen_get(program_id)
    return 0


def _save_program(workspace: Any, program_id: str, **kwargs: Any) -> None:
    try:
        workspace.save(program_id, **kwargs)
    except TypeError:
        workspace.save(program_id)


def _canonical_deferred_pid(workspace: Any, program_id: str) -> str:
    resolver = getattr(workspace, "resolve_program_id", None)
    if callable(resolver):
        try:
            return str(resolver(program_id, include_restorable=False))
        except TypeError:
            try:
                return str(resolver(program_id))
            except Exception:
                return str(program_id)
        except Exception:
            return str(program_id)
    return str(program_id)


def _make_workspace_getter(workspace: Any) -> Any:
    try:
        ref = weakref.ref(workspace)
        return ref
    except TypeError:
        return lambda: workspace


def _capture_save_gate(workspace: Any) -> tuple[Any | None, Any | None]:
    from ..server import current_ghidra_executor, current_program_locks

    executor = getattr(workspace, "_tool_executor", None) or current_ghidra_executor()
    locks = (
        getattr(workspace, "_program_locks", None)
        or getattr(workspace, "_eviction_program_locks", None)
        or current_program_locks()
    )
    return executor, locks


def _is_executor_closing(executor: Any | None) -> bool:
    if executor is None:
        return False
    return bool(getattr(executor, "is_closing", False) or getattr(executor, "_closing", False))


def _execute_managed_save(
    ws: Any,
    pid: str,
    *,
    preserve_search_index: bool,
    executor: Any | None,
    program_locks: Any | None,
    is_cancelled: Any | None = None,
    on_worker_start: Any | None = None,
) -> bool:
    from ..server import ExecutorClosedError

    if callable(is_cancelled) and is_cancelled():
        return False
    if callable(contains := getattr(ws, "contains", None)) and not contains(pid):
        return False
    in_worker_outer = executor is not None and callable(iwo := getattr(executor, "in_worker_thread", None)) and bool(iwo())
    if executor is not None and not in_worker_outer and _is_executor_closing(executor):
        return False
    reuse_turn = program_locks is not None and (
        (callable(has_turn := getattr(program_locks, "has_current_thread_turn", None)) and bool(has_turn(pid, is_read=False)))
        or (callable(can_reuse := getattr(program_locks, "can_reuse_delegated_turn", None)) and bool(can_reuse(pid, is_read=False)))
    )
    lock_ctx = (
        nullcontext()
        if (program_locks is None or reuse_turn or not callable(hold := getattr(program_locks, "hold", None)))
        else hold(pid)
    )
    saved = False
    with lock_ctx:
        if callable(is_cancelled) and is_cancelled():
            return False
        if callable(contains := getattr(ws, "contains", None)) and not contains(pid):
            return False

        entered_do_save = False

        def _do_save() -> None:
            nonlocal saved, entered_do_save
            entered_do_save = True
            if callable(is_cancelled) and is_cancelled():
                return
            if callable(contains_inner := getattr(ws, "contains", None)) and not contains_inner(pid):
                return
            if callable(on_worker_start):
                on_worker_start()
            delegated = (
                program_locks.delegated_turn(pid, is_read=False)
                if (program_locks is not None and not reuse_turn and hasattr(program_locks, "delegated_turn"))
                else nullcontext()
            )
            with delegated:
                _save_program(ws, pid, preserve_search_index=preserve_search_index, preserve_memory_mirror=True)
                saved = True

        if executor is not None:
            in_worker = callable(iw := getattr(executor, "in_worker_thread", None)) and bool(iw())
            if in_worker:
                _do_save()
            else:
                if _is_executor_closing(executor):
                    return False
                if callable(run_sync := getattr(executor, "run_sync", None)):
                    try:
                        run_sync(_do_save)
                    except ExecutorClosedError:
                        return False
                    except RuntimeError:
                        if entered_do_save or not _is_executor_closing(executor):
                            raise
                        return False
                elif callable(submit_fn := getattr(executor, "submit", None)):
                    try:
                        submit_fn(_do_save).result()
                    except ExecutorClosedError:
                        return False
                    except RuntimeError:
                        if entered_do_save or not _is_executor_closing(executor):
                            raise
                        return False
                else:
                    return False
        else:
            _do_save()
    return saved


def _cancel_deferred_save(workspace: Any, program_id: str) -> bool:
    pid = _canonical_deferred_pid(workspace, program_id)
    key = (id(workspace), pid)
    preserve = True
    with _DEFERRED_SAVE_LOCK:
        prev = _DEFERRED_SAVE_TIMERS.pop(key, None)
        inflight = _IN_FLIGHT_DEFERRED_SAVES.get(key)
        if prev is not None:
            prev.cancelled = True
            preserve = preserve and prev.preserve_search_index
        if inflight is not None and not inflight.saving_self:
            inflight.cancelled = True
            preserve = preserve and inflight.preserve_search_index
    if prev is not None:
        prev.timer.cancel()
        prev.done_event.set()
    return preserve


def cancel_deferred_saves(workspace: Any, program_id: str | None = None, *, wait_in_flight: bool = False) -> int:
    target_pid = _canonical_deferred_pid(workspace, program_id) if program_id is not None else None
    ws_id = id(workspace)
    with _DEFERRED_SAVE_LOCK:
        keys = [k for k in _DEFERRED_SAVE_TIMERS if k[0] == ws_id and (target_pid is None or k[1] == target_pid)]
        popped = [_DEFERRED_SAVE_TIMERS.pop(k) for k in keys]
        for entry in popped:
            entry.cancelled = True
        inflight = [
            e for k, e in _IN_FLIGHT_DEFERRED_SAVES.items()
            if k[0] == ws_id and (target_pid is None or k[1] == target_pid)
        ]
        for entry in inflight:
            entry.cancelled = True
    for entry in popped:
        entry.timer.cancel()
        entry.done_event.set()
    if wait_in_flight:
        cur_thread = threading.current_thread()
        for entry in inflight:
            if entry.timer is not cur_thread:
                entry.done_event.wait(timeout=2.0)
    return len(popped)


def stop_deferred_save_timers(
    workspace: Any, program_id: str | None = None, *, wait_in_flight: bool = False
) -> int:
    """Stop active background timer threads without dropping pending retryable save entries."""
    target_pid = _canonical_deferred_pid(workspace, program_id) if program_id is not None else None
    ws_id = id(workspace)
    with _DEFERRED_SAVE_LOCK:
        pending = [
            e for k, e in _DEFERRED_SAVE_TIMERS.items()
            if k[0] == ws_id and (target_pid is None or k[1] == target_pid)
        ]
        inflight = [
            e for k, e in _IN_FLIGHT_DEFERRED_SAVES.items()
            if k[0] == ws_id and (target_pid is None or k[1] == target_pid)
        ]
    for entry in pending:
        entry.timer.cancel()
        entry.done_event.set()
    if wait_in_flight:
        cur_thread = threading.current_thread()
        for entry in inflight:
            if entry.timer is not cur_thread:
                entry.done_event.wait(timeout=2.0)
    return len(pending)


def _schedule_deferred_save(
    workspace: Any, program_id: str, *, preserve_search_index: bool, delay: float = _DEFERRED_SAVE_DEBOUNCE_SECONDS
) -> None:
    pid = _canonical_deferred_pid(workspace, program_id)
    key = (id(workspace), pid)
    sched_executor, sched_locks = _capture_save_gate(workspace)
    ws_getter = _make_workspace_getter(workspace)
    with _DEFERRED_SAVE_LOCK:
        prev = _DEFERRED_SAVE_TIMERS.pop(key, None)
        eff_preserve = (prev.preserve_search_index if prev is not None else True) and preserve_search_index
        if prev is not None:
            prev.cancelled = True
            prev.timer.cancel()
            prev.done_event.set()
        if (inflight := _IN_FLIGHT_DEFERRED_SAVES.get(key)) is not None:
            inflight.cancelled = True

        entry_box: list[_PendingDeferredSave] = []

        def _flush() -> None:
            if not entry_box:
                return
            entry = entry_box[0]
            with _DEFERRED_SAVE_LOCK:
                cur = _DEFERRED_SAVE_TIMERS.get(key)
                if cur is not entry or entry.cancelled:
                    entry.done_event.set()
                    return
                if _is_executor_closing(entry.executor):
                    # Leave entry pending so workspace.close_all() finalizer flushes it on the JVM worker.
                    entry.done_event.set()
                    return
                _DEFERRED_SAVE_TIMERS.pop(key, None)
                _IN_FLIGHT_DEFERRED_SAVES[key] = entry
            requeue_pending = False
            ws: Any | None = None
            try:
                ws = entry.workspace_getter()
                if ws is None:
                    return
                eff_exec = entry.executor or getattr(ws, "_tool_executor", None)
                if _is_executor_closing(eff_exec):
                    requeue_pending = True
                    return
                eff_locks = (
                    entry.program_locks
                    or getattr(ws, "_program_locks", None)
                    or getattr(ws, "_eviction_program_locks", None)
                )
                entry.saving_self = True
                saved_ok = _execute_managed_save(
                    ws,
                    entry.program_id,
                    preserve_search_index=entry.preserve_search_index,
                    executor=eff_exec,
                    program_locks=eff_locks,
                    is_cancelled=lambda: entry.cancelled,
                    on_worker_start=lambda: setattr(entry, "started_on_worker", True),
                )
                if not saved_ok and not entry.cancelled:
                    still_open = not callable(contains := getattr(ws, "contains", None)) or bool(contains(entry.program_id))
                    if still_open:
                        requeue_pending = True
            except Exception:
                if not entry.cancelled and ws is not None:
                    still_open = not callable(contains := getattr(ws, "contains", None)) or bool(contains(entry.program_id))
                    if still_open:
                        requeue_pending = True
            finally:
                entry.saving_self = False
                with _DEFERRED_SAVE_LOCK:
                    if _IN_FLIGHT_DEFERRED_SAVES.get(key) is entry:
                        _IN_FLIGHT_DEFERRED_SAVES.pop(key, None)
                    if requeue_pending and not entry.cancelled:
                        entry.started_on_worker = False
                        existing_pending = _DEFERRED_SAVE_TIMERS.get(key)
                        if existing_pending is None:
                            _DEFERRED_SAVE_TIMERS[key] = entry
                        else:
                            existing_pending.preserve_search_index = (
                                existing_pending.preserve_search_index and entry.preserve_search_index
                            )
                entry.done_event.set()

        timer = threading.Timer(max(0.01, float(delay)), _flush)
        timer.daemon = True
        timer.name = f"ghidra-mcp-deferred-save-{pid[:8]}"
        entry = _PendingDeferredSave(
            timer=timer,
            workspace_getter=ws_getter,
            program_id=pid,
            preserve_search_index=eff_preserve,
            executor=sched_executor,
            program_locks=sched_locks,
        )
        entry_box.append(entry)
        _DEFERRED_SAVE_TIMERS[key] = entry
        timer.start()


def flush_deferred_saves(workspace: Any, program_id: str | None = None) -> int:
    target_pid = _canonical_deferred_pid(workspace, program_id) if program_id is not None else None
    ws_id = id(workspace)
    merged_by_pid: dict[str, _PendingDeferredSave] = {}
    timers_to_cancel: list[_PendingDeferredSave] = []
    with _DEFERRED_SAVE_LOCK:
        keys = [k for k in _DEFERRED_SAVE_TIMERS if k[0] == ws_id and (target_pid is None or k[1] == target_pid)]
        for k in keys:
            entry = _DEFERRED_SAVE_TIMERS.pop(k)
            entry.cancelled = True
            timers_to_cancel.append(entry)
            merged_by_pid[entry.program_id] = entry
        inflight_keys = [
            k for k, e in _IN_FLIGHT_DEFERRED_SAVES.items()
            if k[0] == ws_id and (target_pid is None or k[1] == target_pid) and not e.started_on_worker
        ]
        for k in inflight_keys:
            inflight_entry = _IN_FLIGHT_DEFERRED_SAVES.pop(k)
            inflight_entry.cancelled = True
            prev_entry = merged_by_pid.get(inflight_entry.program_id)
            if prev_entry is None:
                merged_by_pid[inflight_entry.program_id] = inflight_entry
            else:
                prev_entry.preserve_search_index = (
                    prev_entry.preserve_search_index and inflight_entry.preserve_search_index
                )
    for entry in timers_to_cancel:
        entry.timer.cancel()
        entry.done_event.set()
    flushed = 0
    pending_entries = list(merged_by_pid.values())
    for idx, entry in enumerate(pending_entries):
        ws = entry.workspace_getter() or workspace
        eff_exec = entry.executor or getattr(ws, "_tool_executor", None)
        eff_locks = (
            entry.program_locks
            or getattr(ws, "_program_locks", None)
            or getattr(ws, "_eviction_program_locks", None)
        )
        try:
            saved_ok = _execute_managed_save(
                ws,
                entry.program_id,
                preserve_search_index=entry.preserve_search_index,
                executor=eff_exec,
                program_locks=eff_locks,
            )
        except BaseException:
            with _DEFERRED_SAVE_LOCK:
                for rem in pending_entries[idx:]:
                    rem_key = (ws_id, rem.program_id)
                    rem.cancelled = False
                    rem.started_on_worker = False
                    existing_rem = _DEFERRED_SAVE_TIMERS.get(rem_key)
                    if existing_rem is None:
                        _DEFERRED_SAVE_TIMERS[rem_key] = rem
                    else:
                        existing_rem.preserve_search_index = (
                            existing_rem.preserve_search_index and rem.preserve_search_index
                        )
            raise
        if saved_ok:
            flushed += 1
        elif not callable(contains := getattr(ws, "contains", None)) or bool(contains(entry.program_id)):
            with _DEFERRED_SAVE_LOCK:
                rem_key = (ws_id, entry.program_id)
                entry.cancelled = False
                entry.started_on_worker = False
                existing_rem = _DEFERRED_SAVE_TIMERS.get(rem_key)
                if existing_rem is None:
                    _DEFERRED_SAVE_TIMERS[rem_key] = entry
                else:
                    existing_rem.preserve_search_index = (
                        existing_rem.preserve_search_index and entry.preserve_search_index
                    )
    return flushed


def _diagnose_fn_create_refusal(api: Any, program: Any, resolved: Any, addr_lbl: str) -> str:
    listing = _call(program, "getListing")
    if (data := _call(listing, "getDefinedDataContaining", resolved)) is not None:
        dtype = str(_call(data, "getDataType", default="data") or "data")
        return f"地址 {addr_lbl} 存在已定义数据（{dtype}），需先清理数据单元再创建函数"
    if callable(get_insn := getattr(api, "getInstructionAt", None)) and get_insn(resolved) is None:
        if _call(listing, "getInstructionContaining", resolved) is not None:
            return f"地址 {addr_lbl} 位于已有指令内部（非指令起点）"
        return f"地址 {addr_lbl} 处无法反汇编为有效机器指令"
    return f"Ghidra 未能在 {addr_lbl} 创建函数（可能存在无效指令、数据冲突或函数体边界重叠）"


def _sync_search_index(workspace: Any, program_id: str, callback: Any) -> bool:
    db_path = _call(workspace, "search_index_path", program_id)
    if db_path is None or not db_path.is_file():
        return True
    lock_fn = getattr(workspace, "search_index_lock", None)
    if callable(lock_fn):
        with lock_fn(program_id):
            return bool(callback(db_path))
    return bool(callback(db_path))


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
        text = raw.strip().rsplit(":", 1)[-1].strip()
        if not text:
            return None
        try:
            val = int(text, 16)
            return val if val >= 0 else None
        except ValueError:
            return None
    return None


def _address_offset(resolved: Any) -> int | None:
    if callable(get_offset := getattr(resolved, "getOffset", None)):
        return int(get_offset())
    try:
        return int(str(resolved).strip().rsplit(":", 1)[-1], 16)
    except ValueError:
        return None


def _offset_to_addr(api: Any, program: Any, offset: int) -> Any:
    if (addr := api.toAddr(f"0x{offset:x}")) is not None:
        return addr
    if callable(get_af := getattr(program, "getAddressFactory", None)):
        return get_af().getDefaultAddressSpace().getAddress(offset)
    raise ToolInputError("无法解析目标地址")


def _read_memory_bytes(api: Any, memory: Any, start_addr: Any, length: int) -> bytes:
    if callable(get_api := getattr(api, "getBytes", None)):
        return bytes(int(b) & 0xFF for b in get_api(start_addr, length))
    if callable(get_mem := getattr(memory, "getBytes", None)):
        jtype = None
        try:
            import jpype  # type: ignore[import-not-found]
            jtype = jpype
        except ImportError:
            jtype = None
        if jtype is not None and isinstance(memory, jtype.JObject):
            jbuf = jtype.JArray(jtype.JByte)(length)
            n = int(get_mem(start_addr, jbuf))
            return bytes(int(jbuf[i]) & 0xFF for i in range(max(0, min(n, length))))
        buf = bytearray(length)
        get_mem(start_addr, buf)
        return bytes(buf)
    return b"\x00" * length


def _clear_code_units_range(listing: Any, start_addr: Any, end_addr: Any) -> None:
    if not callable(clear_fn := getattr(listing, "clearCodeUnits", None)):
        return
    get_cu = getattr(listing, "getCodeUnitContaining", None)
    first = get_cu(start_addr) if callable(get_cu) else None
    last = get_cu(end_addr) if callable(get_cu) else None
    clear_fn(first.getMinAddress() if first is not None else start_addr, last.getMaxAddress() if last is not None else end_addr, False)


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
    metas: list[dict[str, Any]] = []
    for block in _call(_call(program, "getMemory"), "getBlocks") or ():
        start_off, end_off = _address_offset(block.getStart()), _address_offset(block.getEnd())
        if start_off is None or end_off is None:
            continue
        raw_size = _call(block, "getSize")
        size = int(raw_size) if raw_size is not None else (end_off - start_off + 1)
        sources = list(_call(block, "getSourceInfos") or ())
        fo = _call(sources[0], "getFileBytesOffset") if sources else None
        file_offset = int(fo) if (fo is not None and int(fo) >= 0) else (
            raw_fo if isinstance((raw_fo := getattr(block, "file_offset", None)), int) and raw_fo >= 0 else None
        )
        metas.append({"block": block, "name": str(_call(block, "getName", default="")), "start": start_off, "end": end_off, "size": size, "file_offset": file_offset})
    return metas


def _translate_va_to_ghidra(
    raw_va: int, *, is_relative_offset: bool, segments: list[dict[str, Any]] | None,
    module_base_int: int | None, ghidra_image_base: int, blocks_meta: list[dict[str, Any]],
) -> int:
    def _in_blocks(va: int) -> bool:
        return any(m["start"] <= va <= m["end"] for m in blocks_meta)

    seg_dicts = [s for s in (segments or ()) if isinstance(s, dict)]
    if is_relative_offset:
        for seg in seg_dicts:
            seg_fo = _parse_int_address(seg.get("file_offset"))
            seg_sz = _parse_int_address(seg.get("size") if seg.get("size") is not None else seg.get("memsz"))
            if seg_fo is not None and seg_sz is not None and seg_fo <= raw_va < seg_fo + seg_sz:
                delta = raw_va - seg_fo
                if (gv := _parse_int_address(seg.get("ghidra_vaddr"))) is not None:
                    return gv + delta
                for bm in blocks_meta:
                    if bm["file_offset"] is not None and bm["file_offset"] <= seg_fo < bm["file_offset"] + bm["size"]:
                        return bm["start"] + (seg_fo - bm["file_offset"]) + delta
        cand = ghidra_image_base + raw_va
        return cand if (_in_blocks(cand) or not _in_blocks(raw_va)) else raw_va

    for seg in seg_dicts:
        seg_va = _parse_int_address(seg.get("emu_vaddr") if seg.get("emu_vaddr") is not None else seg.get("vaddr"))
        seg_sz = _parse_int_address(seg.get("size") if seg.get("size") is not None else seg.get("memsz"))
        if seg_va is None or seg_sz is None or seg_sz <= 0 or not (seg_va <= raw_va < seg_va + seg_sz):
            continue
        delta = raw_va - seg_va
        if (gv := _parse_int_address(seg.get("ghidra_vaddr"))) is not None:
            return gv + delta
        if (seg_fo := _parse_int_address(seg.get("file_offset"))) is not None:
            for bm in blocks_meta:
                if bm["file_offset"] == seg_fo:
                    return bm["start"] + delta
            for bm in blocks_meta:
                if bm["file_offset"] is not None and bm["file_offset"] <= seg_fo < bm["file_offset"] + bm["size"]:
                    return bm["start"] + (seg_fo - bm["file_offset"]) + delta
        if (seg_name := str(seg.get("name") or "").strip().lower()):
            for bm in blocks_meta:
                if bm["name"].strip().lower() == seg_name:
                    return bm["start"] + delta
        if module_base_int is not None and seg_va >= module_base_int:
            return ghidra_image_base + (seg_va - module_base_int) + delta
        if seg_fo is not None and _in_blocks(ghidra_image_base + seg_fo + delta):
            return ghidra_image_base + seg_fo + delta

    if module_base_int is not None and raw_va >= module_base_int and _in_blocks(cand := ghidra_image_base + (raw_va - module_base_int)):
        return cand
    if _in_blocks(raw_va):
        return raw_va
    if ghidra_image_base > 0 and _in_blocks(cand := ghidra_image_base + raw_va):
        return cand
    return raw_va


def _clean_jni_symbol_name(cls_name: str, method_name: str) -> str:
    cls = cls_name.strip()
    if cls.startswith("L") and cls.endswith(";"):
        cls = cls[1:-1]
    cls = re.sub(r"[/$.]+", "_", cls).strip("_")
    combined = f"{cls}_{method_name.strip()}" if cls else method_name.strip()
    sanitized = re.sub(r"_+", "_", re.sub(r"[^A-Za-z0-9_]", "_", combined)).strip("_")
    return "jni_native" if not sanitized else (f"jni_{sanitized}" if sanitized[0].isdigit() else sanitized)


def _is_arm32_thumb_target(program: Any) -> bool:
    get_ptr = getattr(program, "getDefaultPointerSize", None)
    ptr_size = int(get_ptr()) if callable(get_ptr) else None
    if ptr_size is not None and ptr_size != 4:
        return False
    language = _call(program, "getLanguage")
    if callable(get_proc := getattr(language, "getProcessor", None)):
        return str(get_proc()).strip().upper() == "ARM"
    for cand in (program, language):
        if (lid := _call(cand, "getLanguageID")) is not None:
            text = str(lid).strip().upper()
            return not text.startswith(("AARCH64", "ARM64")) and (text == "ARM" or text.startswith("ARM:") or "THUMB" in text)
    return False


def _align_thumb_address(api: Any, program: Any, resolved: Any, aligned_offset: int) -> Any:
    for obj, attr, arg in ((resolved, "getNewAddress", aligned_offset), (resolved, "subtract", 1), (api, "toAddr", f"0x{aligned_offset:x}")):
        if callable(fn := getattr(obj, attr, None)) and (res := fn(arg)) is not None:
            return res
    return get_af().getDefaultAddressSpace().getAddress(aligned_offset) if callable(get_af := getattr(program, "getAddressFactory", None)) else resolved


def _set_thumb_tmode(program: Any, address: Any) -> bool:
    ctx = _call(program, "getProgramContext")
    get_reg, set_val = getattr(ctx, "getRegister", None), getattr(ctx, "setValue", None)
    if not callable(get_reg) or not callable(set_val) or (tmode := get_reg("TMode")) is None:
        return False
    try:
        from java.math import BigInteger
        value: Any = BigInteger.ONE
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


def _edge_kind_hint(item: dict[str, Any], source_list: str) -> str | None:
    for key in ("edge_kind", "kind", "edge_type"):
        if isinstance((raw := item.get(key)), str) and (norm := raw.strip().lower()):
            if norm in _DEOBF_LOGICAL_KINDS:
                return "logical"
            if norm in _DEOBF_PHYSICAL_KINDS:
                return "physical"
    if item.get("state_value") is not None:
        return "logical"
    if isinstance((origin := item.get("origin")), str):
        norm_origin = origin.strip().lower()
        if norm_origin in _DEOBF_LOGICAL_ORIGINS:
            return "logical"
        if norm_origin in _DEOBF_PHYSICAL_ORIGINS:
            return "physical"
    if source_list == "indirect_branches" or any(item.get(k) is not None for k in ("br_addr", "br_offset")):
        return "physical"
    return None


def _is_indirect_branch_insn(insn: Any) -> bool:
    flow = _call(insn, "getFlowType")
    if flow is not None and _call(flow, "isComputed") and (_call(flow, "isJump") or _call(flow, "isCall")):
        return True
    text = str(insn)
    mnemonic = str(_call(insn, "getMnemonicString") or (text.split(None, 1)[0] if text.strip() else ""))
    mn = mnemonic.strip().lower()
    ops = text[len(mnemonic):].strip().lower() if text.startswith(mnemonic) else (text.split(None, 1)[1].strip().lower() if " " in text else "")
    if mn in _JUMP_TABLE_MNEMONICS:
        return True
    if mn in _INDIRECT_BRANCH_MNEMONICS:
        if not ops:
            return False
        first = ops.split(",", 1)[0].strip()
        return not ("0x" in first or first.startswith("#") or first[:1].isdigit())
    return mn in _PC_WRITE_MNEMONICS and bool(ops) and ops.split(",", 1)[0].strip() == "pc"


def _get_comment_text(listing: Any, address: Any, comment_type: Any) -> str | None:
    if not callable(get_comment := getattr(listing, "getComment", None)):
        return None
    for args in ((comment_type, address), (address, comment_type)):
        try:
            value = get_comment(*args)
            return str(value) if value is not None else None
        except Exception:
            continue
    return None


def _function_containing(program: Any, api: Any, address: Any) -> Any | None:
    fm = _call(program, "getFunctionManager")
    return _call(fm, "getFunctionContaining", address) if (fm is not None and callable(getattr(fm, "getFunctionContaining", None))) else _call(api, "getFunctionContaining", address)


def _same_function(a: Any, b: Any) -> bool:
    if a is None or b is None:
        return False
    if a is b:
        return True
    try:
        return str(a.getEntryPoint()) == str(b.getEntryPoint())
    except Exception:
        return False


def _flow_terminates(insn: Any) -> bool:
    flow = _call(insn, "getFlowType")
    if flow is not None and (_call(flow, "isTerminal") or (_call(flow, "isJump") and _call(flow, "isUnConditional"))):
        return True
    if callable(get_ft := getattr(insn, "getFallThrough", None)):
        try:
            return get_ft() is None
        except Exception:
            return False
    return False


def _contiguous_run_end(
    program: Any, api: Any, start_insn: Any, *, owner: Any = None,
    stop_at_flow_end: bool = False, bound_offset: int | None = None,
) -> Any:
    listing, end_addr, cur = _call(program, "getListing"), start_insn.getMaxAddress(), start_insn
    if stop_at_flow_end and _flow_terminates(start_insn):
        return end_addr
    for _ in range(_DEOBF_MAX_RUN_INSNS):
        if (nxt := _call(listing, "getInstructionAfter", cur.getMaxAddress())) is None:
            break
        end_off, nxt_off = _address_offset(end_addr), _address_offset(nxt.getMinAddress())
        if end_off is None or nxt_off is None or nxt_off != end_off + 1 or (bound_offset is not None and nxt_off >= bound_offset):
            break
        if owner is not None and (nxt_owner := _function_containing(program, api, nxt.getMinAddress())) is not None and not _same_function(nxt_owner, owner):
            break
        end_addr, cur = nxt.getMaxAddress(), nxt
        if stop_at_flow_end and _flow_terminates(nxt):
            break
    return end_addr


def _block_flags(block: Any) -> tuple[bool, bool]:
    is_init, is_exec = getattr(block, "isInitialized", None), getattr(block, "isExecute", None)
    return (bool(is_init()) if callable(is_init) else True), (bool(is_exec()) if callable(is_exec) else True)


def _revert_logical_note(api: Any, listing: Any, rec: dict[str, Any]) -> bool:
    if not callable(set_comment := getattr(listing, "setComment", None)):
        return False
    addr, ctype = _address(api, str(rec["from_addr"])), _comment_type(str(rec.get("comment_kind") or "eol"))
    current = _get_comment_text(listing, addr, ctype)
    if current is None:
        if callable(getattr(listing, "getComment", None)):
            return False
        prev = rec.get("previous_comment")
        set_comment(addr, ctype, prev if isinstance(prev, str) else None)
        return True
    note = str(rec.get("note") or "")
    kept = [line for line in current.split("\n") if line != note]
    set_comment(addr, ctype, "\n".join(kept) if kept else None)
    return True


def _revert_body_expansion(api: Any, rec: dict[str, Any]) -> bool:
    ranges = rec.get("previous_body_ranges") or []
    if not ranges or (fn := api.getFunctionAt(_address(api, str(rec["from_addr"])))) is None:
        return False
    restored: Any = None
    for item in ranges:
        part = _address_set(_address(api, str(item["start"])), _address(api, str(item["end"])))
        restored = part if restored is None else restored.union(part)
    fn.setBody(restored)
    return True


def _validate_function_create_target(program: Any, resolved: Any, address: str, *, thumb_mode: bool = False) -> None:
    if callable(get_block := getattr(_call(program, "getMemory"), "getBlock", None)):
        if (block := get_block(resolved)) is None:
            raise ToolInputError(f"地址不在任何已映射内存段中，不能创建函数：{address}")
        is_init, is_exec = _block_flags(block)
        if not is_init or not is_exec:
            name = str(_call(block, "getName", default="<unknown>"))
            r, w, x = ("r" if _call(block, "isRead") else "-"), ("w" if _call(block, "isWrite") else "-"), ("x" if is_exec else "-")
            reason = f"rwx={r}{w}{x}，{'已初始化' if is_init else '未初始化'}"
            raise ToolInputError(f"地址位于非可执行/未初始化段 {name}（{reason}），不能创建函数：{address}")
    if callable(get_align := getattr(_call(program, "getLanguage"), "getInstructionAlignment", None)):
        eff_align = min(int(get_align()), 2) if thumb_mode else int(get_align())
        if eff_align > 1 and (offset := _address_offset(resolved)) is not None and offset % eff_align != 0:
            reason = f"需要 {eff_align} 字节对齐，当前偏移 0x{offset:x}"
            raise ToolInputError(f"地址未按指令对齐（{reason}），不能创建函数：{address}")


def _compute_final_patch_slices(resolved_patches: list[dict[str, Any]]) -> list[bytes]:
    if not resolved_patches:
        return []
    indexed = sorted(
        ((int(p["target_va"]), int(p["target_va"]) + len(p["data"]), idx) for idx, p in enumerate(resolved_patches)),
        key=lambda t: (t[0], t[1], t[2]),
    )
    groups: list[tuple[int, int, list[int]]] = []
    cur_s, cur_e, cur_idxs = indexed[0][0], indexed[0][1], [indexed[0][2]]
    for s, e, idx in indexed[1:]:
        if s < cur_e:
            if e > cur_e:
                cur_e = e
            cur_idxs.append(idx)
        else:
            groups.append((cur_s, cur_e, cur_idxs))
            cur_s, cur_e, cur_idxs = s, e, [idx]
    groups.append((cur_s, cur_e, cur_idxs))

    expected_slices: list[bytes] = [b""] * len(resolved_patches)
    for seg_s, seg_e, idxs in groups:
        if len(idxs) == 1:
            only = idxs[0]
            expected_slices[only] = resolved_patches[only]["data"]
            continue
        idxs.sort()
        buf = bytearray(seg_e - seg_s)
        for idx in idxs:
            p = resolved_patches[idx]
            rel = int(p["target_va"]) - seg_s
            data = p["data"]
            buf[rel : rel + len(data)] = data
        for idx in idxs:
            p = resolved_patches[idx]
            rel = int(p["target_va"]) - seg_s
            expected_slices[idx] = bytes(buf[rel : rel + len(p["data"])])
    return expected_slices


def _ref_matches_dst(existing: Any, dst_str: str, dst_off: int | None) -> bool:
    ex_to = _call(existing, "getToAddress")
    return ex_to is not None and (str(ex_to) == dst_str or (dst_off is not None and _address_offset(ex_to) == dst_off))


def register_write_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def _invalidate(program_id: str, *, mirror: bool) -> None:
        if mirror:
            _call(workspace, "invalidate_memory_mirror", program_id)
        _call(workspace, "invalidate_xref_cache", program_id)

    def _persist_rename(program_id: str, address: str, old_name: str, new_name: str, is_function: bool) -> Any:
        save_rename = getattr(workspace, "save_after_rename", None)
        return (
            (lambda: save_rename(program_id, address=address, old_name=old_name, new_name=new_name, is_function=is_function))
            if callable(save_rename) else (lambda: workspace.save(program_id))
        )

    def function_rename(
        program_id: str,
        address: str,
        name: str,
        create_if_missing: bool = True,
    ) -> dict[str, Any]:
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        resolved = _address(api, address)
        new_name = _name(name)
        function = api.getFunctionContaining(resolved)
        is_thumb, aligned_off = False, _address_offset(resolved)
        if function is None:
            if not create_if_missing:
                raise ToolInputError(
                    f"地址未包含在函数中：{address}（如需在此处自动创建函数并命名，请传 create_if_missing=True）"
                )
            raw_off = aligned_off
            is_thumb = _is_arm32_thumb_target(program) and raw_off is not None and (raw_off & 1) == 1
            aligned_off = (raw_off & ~1) if (is_thumb and raw_off is not None) else raw_off
            if is_thumb and aligned_off is not None:
                resolved = _align_thumb_address(api, program, resolved, aligned_off)
                function = api.getFunctionContaining(resolved)
        if function is not None:
            old_name, entry_point = str(function.getName()), str(function.getEntryPoint())
            with program_transaction(
                program,
                "Rename function",
                persist=_persist_rename(program_id, entry_point, old_name, new_name, True),
            ):
                function.setName(new_name, _user_defined_source())
            _gen_bump(program_id)
            return {"entry_point": entry_point, "old_name": old_name, "name": new_name}

        _validate_function_create_target(program, resolved, address, thumb_mode=is_thumb)
        created_metas: list[dict[str, Any]] = []
        created_out: dict[str, Any] = {}
        with program_transaction(
            program,
            "Create and rename function",
            persist=lambda: _persist_created_fns(program_id, created_metas, defer_save=False),
        ):
            meta, created_out = _create_fn_in_tx(api, program, resolved, new_name, address, is_thumb, aligned_off)
            created_metas.append(meta)
        _gen_bump(program_id)
        out: dict[str, Any] = {
            "entry_point": created_out["entry_point"],
            "old_name": None,
            "name": created_out["name"],
            "created_function": True,
        }
        if "isa_mode" in created_out:
            out["isa_mode"] = created_out["isa_mode"]
            out["interworking_address"] = created_out["interworking_address"]
        return out

    def symbol_rename(program_id: str, address: str, name: str) -> dict[str, str]:
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        if (symbol := program.getSymbolTable().getPrimarySymbol(_address(api, address))) is None:
            raise ToolInputError(f"地址没有主符号：{address}")
        old_name, new_name, sym_addr = str(symbol.getName()), _name(name), str(symbol.getAddress())
        with program_transaction(program, "Rename symbol", persist=_persist_rename(program_id, sym_addr, old_name, new_name, False)):
            symbol.setName(new_name, _user_defined_source())
        _gen_bump(program_id)
        return {"address": sym_addr, "old_name": old_name, "name": new_name}

    _valid_comment_kinds = frozenset({"eol", "pre", "post", "plate", "repeatable"})

    def comment_set(
        program_id: str,
        address: str,
        kind: str = "plate",
        text: str | None = None,
        *,
        comment: str | None = None,
    ) -> dict[str, str | None]:
        eff_text = text if text is not None else comment
        raw_kind = str(kind)
        if eff_text is None and raw_kind.strip().lower() not in _valid_comment_kinds:
            eff_text = raw_kind
            normalized_kind = "plate"
        else:
            normalized_kind = raw_kind.strip().lower()
        api = workspace.get(program_id)
        resolved, program = _address(api, address), api.getCurrentProgram()
        comment_type = _comment_type(normalized_kind)
        with program_transaction(program, "Set comment", persist=lambda: _save_program(workspace, program_id, preserve_search_index=True, preserve_memory_mirror=True, preserve_decompilers=True)):
            program.getListing().setComment(resolved, comment_type, eff_text)
        _gen_bump(program_id)
        return {"address": str(resolved), "kind": normalized_kind, "text": eff_text}

    def _existing_fn_response(
        existing: Any, address: str, name: str | None, *, is_thumb: bool, aligned_off: int | None
    ) -> dict[str, Any]:
        existing_name = str(existing.getName())
        req_name = name.strip() if isinstance(name, str) and name.strip() else None
        if req_name is not None and req_name != existing_name:
            raise ToolInputError(
                f"地址已有函数：{address}（请求名称与现有函数名冲突；如需改名请使用 function_rename）"
            )
        out: dict[str, Any] = {"name": existing_name, "entry_point": str(existing.getEntryPoint()), "already_existed": True}
        if is_thumb and aligned_off is not None:
            out["isa_mode"], out["interworking_address"] = "thumb", hex(aligned_off | 1)
        return out

    def _prepare_fn_create(
        api: Any, program: Any, address: str, name: str | None = None, *, if_exists: str = "error"
    ) -> tuple[Any, str, bool, int | None, dict[str, Any] | None]:
        resolved = _address(api, address)
        raw_off = _address_offset(resolved)
        is_thumb = _is_arm32_thumb_target(program) and raw_off is not None and (raw_off & 1) == 1
        aligned_off = (raw_off & ~1) if (is_thumb and raw_off is not None) else raw_off
        if is_thumb and aligned_off is not None:
            resolved = _align_thumb_address(api, program, resolved, aligned_off)
        if (existing := api.getFunctionAt(resolved)) is not None:
            if if_exists == "return":
                return resolved, str(existing.getName()), is_thumb, aligned_off, _existing_fn_response(
                    existing, address, name, is_thumb=is_thumb, aligned_off=aligned_off
                )
            raise ToolInputError(f"地址已有函数：{address}")
        if callable(gc := getattr(api, "getFunctionContaining", None)) and gc(resolved) is not None:
            raise ToolInputError(f"地址位于已有函数内部，不能创建重叠函数：{address}")
        _validate_function_create_target(program, resolved, address, thumb_mode=is_thumb)
        if name is None or not str(name).strip():
            off = _address_offset(resolved)
            if off is not None:
                new_name = f"FUN_{off:08x}"
            else:
                raw_addr = str(resolved).strip().rsplit(":", 1)[-1].strip()
                new_name = f"FUN_{raw_addr[2:] if raw_addr.lower().startswith('0x') else raw_addr}"
        else:
            new_name = _name(name)
        return resolved, new_name, is_thumb, aligned_off, None

    def _create_fn_in_tx(api: Any, program: Any, resolved: Any, new_name: str, addr_lbl: str, is_thumb: bool, aligned_off: int | None) -> tuple[dict[str, Any], dict[str, Any]]:
        if is_thumb:
            _set_thumb_tmode(program, resolved)
        fn = api.createFunction(resolved, new_name)
        if fn is None and callable(disasm := getattr(api, "disassemble", None)):
            get_insn = getattr(api, "getInstructionAt", None)
            if not callable(get_insn) or get_insn(resolved) is None:
                disasm(resolved)
                fn = api.createFunction(resolved, new_name)
        if fn is None:
            raise ToolInputError(
                "Ghidra 未能在目标地址创建函数（请检查该地址是否位于可执行代码段、指令对齐或已被其他函数/数据占用）"
            )
        sig = str(_call(fn, "getPrototypeString", False, False, default="") or "") if callable(getattr(fn, "getPrototypeString", None)) else str(_call(fn, "getSignature", default=""))
        ep, fn_name = str(fn.getEntryPoint()), str(fn.getName())
        meta = {"entry_point": ep, "name": fn_name, "signature": sig, "external": bool(_call(fn, "isExternal", default=False)), "thunk": bool(_call(fn, "isThunk", default=False))}
        res: dict[str, Any] = {"name": fn_name, "entry_point": ep}
        if is_thumb and aligned_off is not None:
            res["isa_mode"], res["interworking_address"] = "thumb", hex(aligned_off | 1)
        return meta, res

    def _persist_created_fns(program_id: str, metas: list[dict[str, Any]], *, defer_save: bool = False) -> None:
        synced = _sync_search_index(workspace, program_id, lambda db: all(bool(search_index.insert_function(db, m["entry_point"], m["name"], signature=m["signature"], external=m["external"], thunk=m["thunk"])) for m in metas)) if metas else True
        if defer_save:
            _call(workspace, "invalidate_decompile_cache", program_id)
            _schedule_deferred_save(workspace, program_id, preserve_search_index=synced)
        else:
            prev_preserve = _cancel_deferred_save(workspace, program_id)
            try:
                _save_program(workspace, program_id, preserve_search_index=synced and prev_preserve, preserve_memory_mirror=True)
            except BaseException:
                _call(workspace, "invalidate_search_index", program_id)
                raise

    def function_create(
        program_id: str, address: str | list[Any] | None = None, name: str | None = None,
        addresses: list[Any] | None = None, names: list[str | None] | dict[str, str] | None = None,
        if_exists: str | None = None, defer_save: bool = False,
    ) -> dict[str, Any]:
        if if_exists is not None and if_exists not in {"return", "error"}:
            raise ToolInputError("if_exists 必须是 return 或 error")
        if address is not None and addresses is not None:
            raise ToolInputError("address 与 addresses 不能同时提供，请只传其一")
        raw_batch: list[Any] | None = None
        if addresses is not None:
            if isinstance(addresses, (str, bytes)) or not isinstance(addresses, (list, tuple)):
                raise ToolInputError("addresses 必须是地址列表")
            raw_batch = list(addresses)
        elif isinstance(address, (list, tuple)):
            raw_batch = list(address)
        elif address is None:
            raise ToolInputError("必须提供 address 或 addresses")

        if raw_batch is None:
            if isinstance(address, bool) or not isinstance(address, (str, int)):
                raise ToolInputError("address 必须是有效的地址字符串")
            eff_if_exists = "return" if if_exists is None else if_exists
            single_addr = f"0x{address:x}" if isinstance(address, int) else address
            api = workspace.get(program_id)
            program = api.getCurrentProgram()
            resolved, new_name, is_thumb, aligned_off, existing_res = _prepare_fn_create(
                api, program, single_addr, name, if_exists=eff_if_exists
            )
            if existing_res is not None:
                return existing_res
            created_metas: list[dict[str, Any]] = []
            created_out: dict[str, Any] = {}
            with program_transaction(
                program, "Create function",
                persist=lambda: _persist_created_fns(program_id, created_metas, defer_save=defer_save),
            ):
                meta, created_out = _create_fn_in_tx(api, program, resolved, new_name, single_addr, is_thumb, aligned_off)
                created_metas.append(meta)
            _gen_bump(program_id)
            if defer_save:
                created_out["save_deferred"] = True
            return created_out

        if not raw_batch:
            raise ToolInputError("批量创建函数的地址列表不能为空")
        if len(raw_batch) > _MAX_BATCH_FUNCTION_CREATE:
            raise ToolInputError("单次批量创建函数最多支持 4096 个地址")
        if names is not None:
            if isinstance(names, (list, tuple)):
                if len(names) != len(raw_batch):
                    raise ToolInputError("names 列表长度必须与批量地址数量一致")
            elif not isinstance(names, dict):
                raise ToolInputError("names 必须是名称列表或地址到名称的字典")

        eff_if_exists = "error" if if_exists is None else if_exists
        base_prefix = _name(str(name)) if (name is not None and str(name).strip()) else None
        api = workspace.get(program_id)
        program = api.getCurrentProgram()

        def _extract_item(idx: int, raw_item: Any) -> tuple[str | None, str | None, str | None]:
            item_addr_raw, item_name = raw_item, None
            if isinstance(raw_item, dict):
                item_addr_raw = next((raw_item[k] for k in ("address", "entry_point", "target") if raw_item.get(k) is not None), None)
                item_name = str(raw_item["name"]) if raw_item.get("name") is not None else None
            elif isinstance(raw_item, (list, tuple)) and len(raw_item) == 2:
                item_addr_raw, item_name = raw_item[0], (str(raw_item[1]) if raw_item[1] is not None else None)
            if isinstance(item_addr_raw, bool) or item_addr_raw is None:
                return None, None, "批量函数项缺少有效地址"
            if isinstance(item_addr_raw, int):
                if item_addr_raw < 0:
                    return hex(item_addr_raw), None, "地址不能为负数"
                addr_str = f"0x{item_addr_raw:x}"
            elif isinstance(item_addr_raw, str):
                if not (addr_str := item_addr_raw.strip()):
                    return "", None, "地址不得为空"
            else:
                return None, None, "批量函数项地址类型无效"
            if item_name is None and names is not None:
                if isinstance(names, (list, tuple)):
                    item_name = str(names[idx]) if names[idx] is not None else None
                elif isinstance(names, dict):
                    if names.get(addr_str) is not None:
                        item_name = str(names[addr_str])
                    elif (pi := _parse_int_address(addr_str)) is not None:
                        for kc in (f"0x{pi:x}", f"0x{pi:08x}", f"{pi:x}", f"{pi:08x}"):
                            if names.get(kc) is not None:
                                item_name = str(names[kc])
                                break
            if item_name is None and base_prefix is not None:
                item_name = base_prefix if len(raw_batch) == 1 else f"{base_prefix}_{idx}"
            return addr_str, item_name, None

        results: list[dict[str, Any]] = [{} for _ in range(len(raw_batch))]
        pending: list[tuple[int, str, str | None]] = []
        first_idx: int | None = None
        first_prep: tuple[Any, str, bool, int | None, dict[str, Any] | None] | None = None
        already_existed_count = 0
        for idx, raw_item in enumerate(raw_batch):
            addr_str, item_name, parse_err = _extract_item(idx, raw_item)
            if parse_err is not None or addr_str is None:
                results[idx] = {"address": addr_str if addr_str is not None else raw_item, "ok": False, "error": parse_err or "无效地址"}
            elif first_idx is None:
                try:
                    prep = _prepare_fn_create(api, program, addr_str, item_name, if_exists=eff_if_exists)
                    if prep[4] is not None:
                        results[idx] = {"address": addr_str, "ok": True, **prep[4]}
                        already_existed_count += 1
                    else:
                        first_prep = prep
                        first_idx = idx
                        pending.append((idx, addr_str, item_name))
                except ToolInputError as exc:
                    results[idx] = {"address": addr_str, "ok": False, "error": str(exc)}
            else:
                pending.append((idx, addr_str, item_name))

        batch_metas: list[dict[str, Any]] = []
        if first_idx is not None and pending:
            try:
                with program_transaction(
                    program, "Batch create functions",
                    persist=lambda: _persist_created_fns(program_id, batch_metas, defer_save=defer_save),
                ):
                    with _suppress_program_events(program):
                        for idx, addr_str, item_name in pending:
                            try:
                                resolved, new_name, is_thumb, aligned_off, existing_res = (
                                    first_prep if (idx == first_idx and first_prep is not None)
                                    else _prepare_fn_create(api, program, addr_str, item_name, if_exists=eff_if_exists)
                                )
                                if existing_res is not None:
                                    results[idx] = {"address": addr_str, "ok": True, **existing_res}
                                    already_existed_count += 1
                                    continue
                                meta, item_res = _create_fn_in_tx(api, program, resolved, new_name, addr_str, is_thumb, aligned_off)
                                batch_metas.append(meta)
                                results[idx] = {"address": addr_str, "ok": True, **item_res}
                            except ToolInputError as exc:
                                results[idx] = {"address": addr_str, "ok": False, "error": str(exc)}
                            except RuntimeError:
                                results[idx] = {"address": addr_str, "ok": False, "error": f"Ghidra 未能在 {addr_str} 创建函数"}
                        if not batch_metas:
                            raise _EmptyBatchRollback()
            except _EmptyBatchRollback:
                pass

        if batch_metas:
            _gen_bump(program_id)
        created_count = len(batch_metas)
        failed_count = len(results) - created_count - already_existed_count
        payload: dict[str, Any] = {
            "ok": (created_count + already_existed_count) > 0,
            "created_count": created_count,
            "failed_count": failed_count,
            "results": results,
        }
        if already_existed_count:
            payload["already_existed_count"] = already_existed_count
        if defer_save and batch_metas:
            payload["save_deferred"] = True
        if created_count == 0 and already_existed_count == 0 and failed_count > 0:
            payload["status"], payload["error"] = "batch_failed", next((str(r["error"]) for r in results if r.get("error")), "批量创建函数全部失败")
        return payload

    def function_delete(program_id: str, address: str) -> dict[str, str]:
        api = workspace.get(program_id)
        if (function := api.getFunctionAt(_address(api, address))) is None:
            raise ToolInputError(f"地址不是函数入口：{address}")
        entry_point = str(function.getEntryPoint())

        def _persist_delete() -> None:
            synced = _sync_search_index(workspace, program_id, lambda db: search_index.delete_function(db, entry_point))
            try:
                _save_program(
                    workspace, program_id,
                    preserve_search_index=synced,
                    preserve_memory_mirror=True,
                )
            except BaseException:
                _call(workspace, "invalidate_search_index", program_id)
                raise

        with program_transaction(
            api.getCurrentProgram(), "Delete function",
            persist=_persist_delete,
        ):
            api.removeFunction(function)
        _gen_bump(program_id)
        return {"deleted": entry_point}

    def function_body_add(
        program_id: str, entry_point: str | None = None, start: str | None = None, end: str | None = None,
        ranges: list[dict[str, Any]] | None = None, skip_overlapping: bool = True,
        function_address: str | None = None, address: str | None = None, size: int | None = None, length: int | None = None,
    ) -> dict[str, object]:
        eff_entry = entry_point if entry_point is not None else function_address
        if eff_entry is None or not str(eff_entry).strip():
            raise ToolInputError("必须提供 entry_point 或 function_address")
        api = workspace.get(program_id)
        resolved_entry = _address(api, str(eff_entry))

        def _resolve_pair(s_raw: Any, e_raw: Any, a_raw: Any, sz_raw: Any, ln_raw: Any) -> tuple[Any, Any]:
            eff_s = s_raw if s_raw is not None else a_raw
            if eff_s is None or not str(eff_s).strip():
                raise ToolInputError("每个范围必须提供 start 或 address")
            res_s = _address(api, str(eff_s))
            if e_raw is not None:
                res_e = _address(api, str(e_raw))
            else:
                span = sz_raw if sz_raw is not None else ln_raw
                if span is None:
                    raise ToolInputError("每个范围必须提供 end 或 size/length")
                if isinstance(span, bool) or not isinstance(span, int) or span < 1:
                    raise ToolInputError("size/length 必须是正整数")
                if callable(add_fn := getattr(res_s, "add", None)):
                    res_e = add_fn(span - 1)
                else:
                    if (s_off := _parse_int_address(res_s)) is None:
                        raise ToolInputError("无法根据 size/length 计算结束地址")
                    res_e = _address(api, f"0x{s_off + span - 1:x}")
            if res_s.compareTo(res_e) > 0:
                raise ToolInputError("start 不得大于 end")
            return res_s, res_e

        pairs: list[tuple[Any, Any]] = []
        if any(v is not None for v in (start, end, address, size, length)):
            pairs.append(_resolve_pair(start, end, address, size, length))
        if ranges is not None:
            if not isinstance(ranges, list):
                raise ToolInputError("ranges 必须是列表")
            for item in ranges:
                if not isinstance(item, dict):
                    raise ToolInputError("ranges 元素必须是字典")
                pairs.append(_resolve_pair(item.get("start"), item.get("end"), item.get("address"), item.get("size"), item.get("length")))
        if not pairs:
            raise ToolInputError("必须提供 start/end、address+size 或 ranges")

        if (function := api.getFunctionAt(resolved_entry)) is None:
            entry_point = str(eff_entry)
            raise ToolInputError(f"地址不是函数入口：{entry_point}")
        previous_body, previous_ranges = function.getBody(), _body_ranges(function.getBody())
        requested_set = _address_set(pairs[0][0], pairs[0][1])
        for req_s, req_e in pairs[1:]:
            requested_set = requested_set.union(_address_set(req_s, req_e))

        program = api.getCurrentProgram()
        target_ep_str = str(function.getEntryPoint())
        skipped_overlaps: list[dict[str, object]] = []
        effective_add_set = requested_set
        if callable(get_ov := getattr(_call(program, "getFunctionManager"), "getFunctionsOverlapping", None)):
            for other in get_ov(requested_set):
                if (other_ep := str(other.getEntryPoint())) == target_ep_str:
                    continue
                other_body = other.getBody()
                overlap_ranges = _body_ranges(requested_set.intersect(other_body) if callable(getattr(requested_set, "intersect", None)) else other_body)
                if overlap_ranges:
                    skipped_overlaps.append({"owner_function": str(other.getName()), "owner_entry_point": other_ep, "ranges": overlap_ranges})
                    if skip_overlapping and callable(getattr(effective_add_set, "subtract", None)):
                        effective_add_set = effective_add_set.subtract(other_body)

        if not skip_overlapping and skipped_overlaps:
            return {
                "entry_point": target_ep_str, "applied": False, "conflict": True, "conflicts": skipped_overlaps,
                "added_range": None, "added_ranges": [], "skipped_overlaps": skipped_overlaps,
                "previous_body_ranges": previous_ranges, "body_ranges": previous_ranges,
            }

        added_ranges = _body_ranges(effective_add_set)
        if added_ranges:
            with program_transaction(program, "Add function body range", persist=lambda: _save_program(workspace, program_id, preserve_search_index=True, preserve_memory_mirror=True)):
                function.setBody(previous_body.union(effective_add_set))
            _gen_bump(program_id)

        return {
            "entry_point": str(function.getEntryPoint()), "added_range": added_ranges[0] if len(added_ranges) == 1 else None,
            "added_ranges": added_ranges, "skipped_overlaps": skipped_overlaps,
            "previous_body_ranges": previous_ranges, "body_ranges": _body_ranges(function.getBody()),
        }

    def apply_deobfuscation(
        program_id: str, edges: list[dict[str, Any]] | None = None, indirect_branches: list[dict[str, Any]] | None = None,
        observed_edges: list[dict[str, Any]] | None = None, expected_generation: int | None = None, dry_run: bool = False,
        disassemble_targets: bool = True, expand_body: bool = False, annotate_logical_edges: bool = True,
        evidence_run_id: str | None = None, evidence_level: str | None = None,
    ) -> dict[str, Any]:
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        current_generation = _gen_get(program_id)
        if expected_generation is not None and current_generation != int(expected_generation):
            raise ToolInputError("程序代际已变更，请重新规划后再提交")

        try:
            explicit_level = _evidence_store.normalize_level(evidence_level)
        except ValueError:
            raise ToolInputError("evidence_level 必须是 observed_partial、proved_complete 或 heuristic") from None
        evidence_run = None
        if evidence_run_id:
            if (evidence_run := _evidence_store.get_evidence_run(program_id, str(evidence_run_id))) is None:
                raise ToolInputError("未找到 evidence_run_id 对应的证据记录")
            if not edges and not indirect_branches and not observed_edges:
                edges = [dict(item) for item in evidence_run.indirect_edges]
        edge_levels = [
            lvl.strip().lower()
            for item in list(edges or []) + list(indirect_branches or []) + list(observed_edges or [])
            if isinstance(item, dict) and isinstance((lvl := item.get("evidence_level")), str) and lvl.strip().lower() in _evidence_store.EVIDENCE_LEVELS
        ]
        strip_levels = {
            "proved_complete": "proved_complete",
            "inferred": "heuristic",
            "partial": "heuristic",
            "observed": "heuristic",
        }
        edge_levels += [
            strip_levels[ev]
            for item in list(edges or []) + list(indirect_branches or []) + list(observed_edges or [])
            if isinstance(item, dict) and (ev := str(item.get("evidence") or "").strip().lower()) in strip_levels
        ]
        effective_level = _evidence_store.weakest_level(explicit_level, evidence_run.evidence_level if evidence_run is not None else None, *edge_levels)
        note_prefix = f"[deobf:{effective_level}] logical CFG edge -> " if effective_level else _DEOBF_NOTE_PREFIX
        provenance = {k: v for k, v in (("evidence_level", effective_level), ("evidence_run_id", evidence_run.run_id if evidence_run else None)) if v}

        ghidra_base = _address_offset(_call(program, "getImageBase")) or 0
        is_thumb = _is_arm32_thumb_target(program)
        listing_obj = _call(program, "getListing")
        can_verify = listing_obj is not None and callable(getattr(listing_obj, "getInstructionAt", None))
        raw_items: list[tuple[Any, Any, str | None]] = []
        skipped_unresolved = skipped_pruned = skipped_advisory = 0
        dst_addr_keys, dst_offset_keys = ("target_addr", "dst", "dst_addr", "to_addr", "to", "target"), ("dst_offset", "target_offset")

        def _resolve_edge_addr(item: dict[str, Any], addr_keys: tuple[str, ...], offset_keys: tuple[str, ...]) -> Any | None:
            for key in addr_keys:
                if (val := item.get(key)) is not None:
                    if (parsed := _parse_int_address(val)) is not None:
                        return _offset_to_addr(api, program, parsed)
                    if isinstance(val, str) and val.strip():
                        return _address(api, val.strip())
            for key in offset_keys:
                if (val := item.get(key)) is not None and (parsed := _parse_int_address(val)) is not None:
                    return _offset_to_addr(api, program, ghidra_base + parsed)
            return None

        for items, source_list in ((edges, "edges"), (indirect_branches, "indirect_branches"), (observed_edges, "observed_edges")):
            if not items:
                continue
            if not isinstance(items, list):
                raise ToolInputError("边定义格式无效，每条边必须包含源地址与目标地址")
            for item in items:
                if isinstance(item, dict):
                    item_status = str(item.get("status") or "").strip().lower()
                    if item_status == "bcf_pruned":
                        skipped_pruned += 1
                        continue
                    if item_status == "unknown":
                        skipped_unresolved += 1
                        continue
                    if item.get("advisory") is True:
                        skipped_advisory += 1
                        continue
                if not isinstance(item, dict) or (src_addr := _resolve_edge_addr(item, ("br_addr", "src", "from_addr", "from", "source"), ("br_offset", "src_offset"))) is None:
                    raise ToolInputError("边定义格式无效，每条边必须包含源地址与目标地址")
                hint = _edge_kind_hint(item, source_list)
                multi_targets = next((item[k] for k in ("resolved_targets", "targets", "destinations") if isinstance(item.get(k), list)), None)
                multi_is_offset = False
                if multi_targets is None and isinstance(item.get("dst_offsets"), list):
                    multi_targets, multi_is_offset = item["dst_offsets"], True
                if multi_targets is not None:
                    for tgt in multi_targets:
                        if (pt := _parse_int_address(tgt)) is not None:
                            raw_items.append((src_addr, _offset_to_addr(api, program, (ghidra_base + pt) if multi_is_offset else pt), hint))
                        elif isinstance(tgt, str) and tgt.strip():
                            raw_items.append((src_addr, _address(api, tgt.strip()), hint))
                elif (dst_addr := _resolve_edge_addr(item, dst_addr_keys, dst_offset_keys)) is not None:
                    raw_items.append((src_addr, dst_addr, hint))
                elif any(key in item for key in dst_addr_keys + dst_offset_keys):
                    skipped_unresolved += 1
                else:
                    raise ToolInputError("边定义格式无效，每条边必须包含源地址与目标地址")

        thumb_normalized = 0
        physical: dict[tuple[str, str], dict[str, Any]] = {}
        logical: dict[tuple[str, str], dict[str, Any]] = {}
        for src_raw, dst_raw, hint in raw_items:
            src_addr, src_odd = (_align_thumb_address(api, program, src_raw, off & ~1), True) if (is_thumb and (off := _address_offset(src_raw)) is not None and (off & 1)) else (src_raw, False)
            dst_addr, dst_odd = (_align_thumb_address(api, program, dst_raw, off & ~1), True) if (is_thumb and (off := _address_offset(dst_raw)) is not None and (off & 1)) else (dst_raw, False)
            thumb_normalized += int(src_odd) + int(dst_odd)
            key = (str(src_addr), str(dst_addr))
            insn = _call(listing_obj, "getInstructionAt", src_addr) if can_verify else None
            verdict = _is_indirect_branch_insn(insn) if insn is not None else None
            if hint == "logical":
                kind, reason, verified = "logical", "declared_logical", False
            elif verdict is True:
                kind, reason, verified = "physical", None, True
            elif verdict is False:
                kind, reason, verified = "logical", "source_not_indirect_branch", False
            else:
                kind, reason, verified = "physical", None, False
            if kind == "physical":
                prev = physical.get(key)
                if prev is None:
                    physical[key] = {"src": src_addr, "dst": dst_addr, "verified": verified, "thumb": bool(dst_odd)}
                else:
                    prev["verified"], prev["thumb"] = prev["verified"] or verified, prev["thumb"] or bool(dst_odd)
                logical.pop(key, None)
            elif key not in physical and key not in logical:
                logical[key] = {"src": src_addr, "dst": dst_addr, "reason": reason}

        if not physical and not logical:
            raise ToolInputError("至少需要提供一条有效的间接跳转边（edges / indirect_branches / observed_edges）")

        physical_entries, logical_entries = [physical[k] for k in sorted(physical)], [logical[k] for k in sorted(logical)]
        planned_refs = [{"from_addr": str(e["src"]), "to_addr": str(e["dst"]), "ref_type": _REC_COMPUTED_JUMP} for e in physical_entries]
        planned_logical = [{"from_addr": str(e["src"]), "to_addr": str(e["dst"]), "reason": e["reason"]} for e in logical_entries]
        plan_payload: Any = planned_refs if (not planned_logical and not expand_body) else {"refs": planned_refs, "logical": [[i["from_addr"], i["to_addr"]] for i in planned_logical], "expand_body": bool(expand_body)}
        plan_hash = PatchJournal.compute_plan_hash("apply_deobfuscation", plan_payload)
        verified_count = sum(1 for e in physical_entries if e["verified"])
        classification = {
            "verified_physical_refs": verified_count, "unverified_physical_refs": len(physical_entries) - verified_count,
            "logical_edges": len(logical_entries), "thumb_normalized": thumb_normalized,
            "skipped_unresolved_edges": skipped_unresolved,
            "skipped_pruned_edges": skipped_pruned,
            "skipped_advisory_edges": skipped_advisory,
        }
        if dry_run:
            return {"dry_run": True, "planned_refs": planned_refs, "planned_logical_edges": planned_logical, **classification, "plan_hash": plan_hash, "current_generation": current_generation, **provenance}

        journal = get_patch_journal(workspace)
        journal.ensure_no_unresolved_pending(program_id)
        program_instance_id = _ensure_program_instance_id(program, write_in_tx=False)
        computed_jump, user_source = _computed_jump_ref_type(), _user_defined_source()
        ref_mgr, listing = program.getReferenceManager(), program.getListing()
        get_refs_from = getattr(ref_mgr, "getReferencesFrom", None)
        if (
            existing_op := journal.find_applied_by_plan_hash(
                program_id, plan_hash, program_instance_id=program_instance_id
            )
        ) is not None:
            deobf_in_db = bool(physical_entries or logical_entries)
            if deobf_in_db and physical_entries:
                if not callable(get_refs_from):
                    deobf_in_db = False
                else:
                    for entry in physical_entries:
                        src_addr, dst_addr = entry["src"], entry["dst"]
                        dst_str, dst_off = str(dst_addr), _address_offset(dst_addr)
                        has_ref = any(
                            _ref_matches_dst(ex, dst_str, dst_off)
                            and ((rt := _call(ex, "getReferenceType")) == computed_jump or "COMPUTED_JUMP" in str(rt or ""))
                            for ex in (get_refs_from(src_addr) or ())
                        )
                        if not has_ref:
                            deobf_in_db = False
                            break
            if deobf_in_db and disassemble_targets and can_verify and callable(getattr(api, "disassemble", None)):
                for prev_rec in existing_op.get("added_refs") or ():
                    if isinstance(prev_rec, dict) and prev_rec.get("ref_type") == _REC_DISASSEMBLY:
                        if _call(listing, "getInstructionAt", _address(api, str(prev_rec["from_addr"]))) is None:
                            deobf_in_db = False
                            break
            if deobf_in_db and expand_body and physical_entries:
                for prev_rec in existing_op.get("added_refs") or ():
                    if isinstance(prev_rec, dict) and prev_rec.get("ref_type") == _REC_BODY_EXPANSION:
                        owner_chk = api.getFunctionAt(_address(api, str(prev_rec["from_addr"])))
                        body_chk = _call(owner_chk, "getBody")
                        for rng in prev_rec.get("added_ranges") or ():
                            if isinstance(rng, dict) and rng.get("start") is not None:
                                if not _call(body_chk, "contains", _address(api, str(rng["start"])), default=False):
                                    deobf_in_db = False
                                    break
                        if not deobf_in_db:
                            break
            if deobf_in_db and annotate_logical_edges and logical_entries and callable(getattr(listing, "setComment", None)):
                eol_chk = _comment_type("eol")
                has_get_comment = callable(getattr(listing, "getComment", None))
                mock_comments = getattr(listing, "comments", None)
                by_src_chk: dict[str, tuple[Any, list[str]]] = {}
                for entry in logical_entries:
                    by_src_chk.setdefault(str(entry["src"]), (entry["src"], []))[1].append(str(entry["dst"]))
                for _src_k, (src_a, tgts) in sorted(by_src_chk.items()):
                    expected_note = note_prefix + ", ".join(tgts)
                    if has_get_comment:
                        cur_comment = _get_comment_text(listing, src_a, eol_chk)
                    elif isinstance(mock_comments, dict) and (src_off := _address_offset(src_a)) is not None:
                        cur_comment = mock_comments.get((src_off, str(eol_chk)))
                    else:
                        cur_comment = None
                    if not cur_comment or expected_note not in str(cur_comment).split("\n"):
                        deobf_in_db = False
                        break
            if deobf_in_db:
                return {"ok": True, "status": "noop_already_applied", "op_id": existing_op["op_id"], "plan_hash": plan_hash, "generation": current_generation}

        records: list[dict[str, Any]] = []
        skipped_refs = notes_written = 0
        disassembled: list[str] = []
        disassembly_failed: list[str] = []
        body_expansions: list[dict[str, Any]] = []
        body_expansion_skipped: list[dict[str, Any]] = []
        op_id, provisional_generation = uuid.uuid4().hex, current_generation + 1

        deobf_save_failed = False

        def _persist_deobf() -> None:
            nonlocal deobf_save_failed
            journal.record_operation(
                program_id,
                action="apply_deobfuscation",
                plan_hash=plan_hash,
                generation_before=current_generation,
                generation_after=provisional_generation,
                added_refs=records,
                op_id=op_id,
                status="pending",
                program_instance_id=program_instance_id,
            )
            _call(workspace, "invalidate_xref_cache", program_id)
            try:
                _save_program(workspace, program_id, preserve_search_index=True, preserve_memory_mirror=True)
            except BaseException:
                deobf_save_failed = True
                raise
            _invalidate(program_id, mirror=False)

        def _deobf_rolled_back() -> None:
            if deobf_save_failed:
                journal.mark_reverted(program_id, op_id)

        with program_transaction(
            program, "Apply deobfuscation", persist=_persist_deobf, on_rollback=_deobf_rolled_back
        ):
            _ensure_program_instance_id(program, write_in_tx=True)
            with _suppress_program_events(program):
                for entry in physical_entries:
                    src_addr, dst_addr = entry["src"], entry["dst"]
                    dst_str, dst_off = str(dst_addr), _address_offset(dst_addr)
                    if callable(get_refs_from) and any(
                        _ref_matches_dst(ex, dst_str, dst_off) and ((rt := _call(ex, "getReferenceType")) == computed_jump or "COMPUTED_JUMP" in str(rt or ""))
                        for ex in (get_refs_from(src_addr) or ())
                    ):
                        skipped_refs += 1
                        continue
                    ref_mgr.addMemoryReference(src_addr, dst_addr, computed_jump, user_source, -1)
                    records.append({"from_addr": str(src_addr), "to_addr": dst_str, "ref_type": _REC_COMPUTED_JUMP})

                if disassemble_targets and can_verify and callable(disasm_fn := getattr(api, "disassemble", None)):
                    seen_targets: set[str] = set()
                    get_block = getattr(_call(program, "getMemory"), "getBlock", None)
                    for entry in physical_entries:
                        dst_addr, dst_str = entry["dst"], str(entry["dst"])
                        if dst_str in seen_targets:
                            continue
                        seen_targets.add(dst_str)
                        if _call(listing, "getInstructionAt", dst_addr) is not None:
                            continue
                        if callable(get_block) and ((blk := get_block(dst_addr)) is None or not all(_block_flags(blk))):
                            continue
                        bound = _call(listing, "getInstructionAfter", dst_addr)
                        bound_off = _address_offset(bound.getMinAddress()) if bound is not None else None
                        if entry["thumb"]:
                            _set_thumb_tmode(program, dst_addr)
                        try:
                            ok = disasm_fn(dst_addr)
                        except Exception:
                            ok = False
                        if ok is False or (insn := _call(listing, "getInstructionAt", dst_addr)) is None:
                            disassembly_failed.append(dst_str)
                            continue
                        end_addr = _contiguous_run_end(program, api, insn, bound_offset=bound_off)
                        records.append({"from_addr": dst_str, "to_addr": dst_str, "end_addr": str(end_addr), "ref_type": _REC_DISASSEMBLY})
                        disassembled.append(dst_str)

                if expand_body and physical_entries:
                    grouped: dict[str, tuple[Any, list[Any]]] = {}
                    for entry in physical_entries:
                        if (owner := _function_containing(program, api, entry["src"])) is None:
                            body_expansion_skipped.append({"target": str(entry["dst"]), "reason": "source_not_in_function"})
                        else:
                            grouped.setdefault(str(owner.getEntryPoint()), (owner, []))[1].append(entry["dst"])
                    get_ov = getattr(_call(program, "getFunctionManager"), "getFunctionsOverlapping", None)
                    for owner_key in sorted(grouped):
                        owner, targets = grouped[owner_key]
                        body = owner.getBody()
                        previous_ranges, add_set, added_ranges = _body_ranges(body), None, []
                        for dst_addr in targets:
                            if _call(body, "contains", dst_addr, default=False) or (add_set is not None and _call(add_set, "contains", dst_addr, default=False)):
                                continue
                            if (other := _function_containing(program, api, dst_addr)) is not None and not _same_function(other, owner):
                                body_expansion_skipped.append({"target": str(dst_addr), "reason": "owned_by_other_function", "owner_entry_point": str(other.getEntryPoint())})
                                continue
                            if (insn := _call(listing, "getInstructionAt", dst_addr)) is None:
                                body_expansion_skipped.append({"target": str(dst_addr), "reason": "no_instruction"})
                                continue
                            end_addr = _contiguous_run_end(program, api, insn, owner=owner, stop_at_flow_end=True)
                            block_set = _address_set(dst_addr, end_addr)
                            add_set = block_set if add_set is None else add_set.union(block_set)
                            added_ranges.append({"start": str(dst_addr), "end": str(end_addr)})
                        if add_set is None:
                            continue
                        if callable(get_ov):
                            for other in list(get_ov(add_set) or ()):
                                if not _same_function(other, owner) and callable(getattr(add_set, "subtract", None)):
                                    add_set = add_set.subtract(other.getBody())
                        if _call(add_set, "isEmpty"):
                            continue
                        try:
                            owner.setBody(body.union(add_set))
                        except Exception as error:
                            body_expansion_skipped.append({"function": owner_key, "reason": "set_body_rejected", "error_type": type(error).__name__})
                            continue
                        records.append({"from_addr": owner_key, "to_addr": added_ranges[0]["start"], "ref_type": _REC_BODY_EXPANSION, "previous_body_ranges": previous_ranges, "added_ranges": added_ranges})
                        body_expansions.append({"function": owner_key, "added_ranges": added_ranges})

                if annotate_logical_edges and logical_entries and callable(set_comment := getattr(listing, "setComment", None)):
                    eol_type = _comment_type("eol")
                    by_src: dict[str, tuple[Any, list[str]]] = {}
                    for entry in logical_entries:
                        by_src.setdefault(str(entry["src"]), (entry["src"], []))[1].append(str(entry["dst"]))
                    for src_key in sorted(by_src):
                        src_addr, targets = by_src[src_key]
                        note = note_prefix + ", ".join(targets)
                        existing_text = _get_comment_text(listing, src_addr, eol_type)
                        if existing_text and note in existing_text.split("\n"):
                            continue
                        set_comment(src_addr, eol_type, f"{existing_text}\n{note}" if existing_text else note)
                        records.append({"from_addr": src_key, "to_addr": targets[0], "ref_type": _REC_LOGICAL_NOTE, "comment_kind": "eol", "note": note, "previous_comment": existing_text})
                        notes_written += 1

                if provenance:
                    for rec in records:
                        rec.update(provenance)

        generation_after = _gen_bump(program_id)
        journal.mark_applied(program_id, op_id, generation_after=generation_after)
        return {
            "ok": True, "op_id": op_id, "applied_refs": sum(1 for r in records if r["ref_type"] == _REC_COMPUTED_JUMP),
            "skipped_refs": skipped_refs, **classification, "logical_notes_written": notes_written,
            "disassembled_targets": disassembled, "disassembly_failed": disassembly_failed,
            "body_expansions": body_expansions, "body_expansion_skipped": body_expansion_skipped,
            "plan_hash": plan_hash, "generation": generation_after, **provenance,
        }

    def apply_unpack(
        program_id: str, segments: list[dict[str, Any]] | None = None, dirty_regions: list[dict[str, Any]] | None = None,
        patches: list[dict[str, Any]] | None = None, registered_natives: list[dict[str, Any]] | None = None,
        module_base: str | int | None = None, expected_generation: int | None = None, dry_run: bool = False,
    ) -> dict[str, Any]:
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        current_generation = _gen_get(program_id)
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

        memory, listing = program.getMemory(), program.getListing()
        blocks_meta = _extract_ghidra_blocks_meta(program)
        ghidra_base = _address_offset(_call(program, "getImageBase")) or 0
        module_base_int = _parse_int_address(module_base) if module_base is not None else None

        resolved_patches: list[dict[str, Any]] = []
        for region in raw_regions:
            if not isinstance(region, dict):
                raise ToolInputError("补丁区域格式无效，每个区域必须包含目标地址与字节数据")
            is_rel = region.get("vaddr") is None and region.get("address") is None and region.get("offset") is not None
            raw_va = _parse_int_address(region["offset"] if is_rel else (region.get("vaddr") if region.get("vaddr") is not None else region.get("address")))
            if raw_va is None:
                raise ToolInputError("补丁区域格式无效，每个区域必须包含目标地址与字节数据")
            data = _decode_patch_bytes(region)
            target_va = _translate_va_to_ghidra(raw_va, is_relative_offset=is_rel, segments=segments, module_base_int=module_base_int, ghidra_image_base=ghidra_base, blocks_meta=blocks_meta)
            start_addr = _offset_to_addr(api, program, target_va)
            end_addr = start_addr.add(len(data) - 1)
            if (block := memory.getBlock(start_addr)) is None or not block.contains(end_addr):
                raise ToolInputError("目标写入范围未完整落在已映射内存段内")
            resolved_patches.append({"target_va": target_va, "start_addr": start_addr, "end_addr": end_addr, "data": data, "data_b64": base64.b64encode(data).decode("ascii")})

        resolved_natives: list[dict[str, Any]] = []
        is_arm32 = _is_arm32_thumb_target(program)
        for native in raw_natives:
            if not isinstance(native, dict):
                raise ToolInputError("registered_natives 条目必须是对象")
            abs_raw = next((native[k] for k in ("fn_addr", "vaddr", "address") if native.get(k) is not None), None)
            is_rel = abs_raw is None and native.get("fn_offset") is not None
            if (raw_fn := _parse_int_address(native["fn_offset"] if is_rel else abs_raw)) is None:
                raise ToolInputError("registered_natives 条目缺少有效函数地址或偏移")
            thumb_bit = bool(is_arm32 and (raw_fn & 1) == 1)
            target_va = _translate_va_to_ghidra((raw_fn & ~1) if thumb_bit else raw_fn, is_relative_offset=is_rel, segments=segments, module_base_int=module_base_int, ghidra_image_base=ghidra_base, blocks_meta=blocks_meta)
            cls_name, method_name, sig = str(native.get("class") or ""), str(native.get("method") or ""), str(native.get("signature") or "")
            resolved_natives.append({"target_va": target_va, "fn_addr": _offset_to_addr(api, program, target_va), "clean_name": _clean_jni_symbol_name(cls_name, method_name), "plate_comment": f"JNI RegisterNatives: {cls_name}.{method_name}{sig}", "thumb_bit": thumb_bit})

        plan_hash = PatchJournal.compute_plan_hash("apply_unpack", {
            "patches": [{"address": str(p["start_addr"]), "data_b64": p["data_b64"]} for p in resolved_patches],
            "natives": [{"address": str(n["fn_addr"]), "name": n["clean_name"], "plate": n["plate_comment"]} for n in resolved_natives],
        })
        if dry_run:
            return {
                "dry_run": True,
                "planned_patches": [{"address": str(p["start_addr"]), "size": len(p["data"])} for p in resolved_patches],
                "planned_natives": [{"address": str(n["fn_addr"]), "name": n["clean_name"]} for n in resolved_natives],
                "plan_hash": plan_hash, "current_generation": current_generation,
            }

        journal = get_patch_journal(workspace)
        journal.ensure_no_unresolved_pending(program_id)
        program_instance_id = _ensure_program_instance_id(program, write_in_tx=False)
        final_patch_slices = _compute_final_patch_slices(resolved_patches)
        if (
            existing_op := journal.find_applied_by_plan_hash(
                program_id, plan_hash, program_instance_id=program_instance_id
            )
        ) is not None:
            already_in_db = bool(resolved_patches or resolved_natives)
            for patch_chk, expected_bytes in zip(resolved_patches, final_patch_slices, strict=True):
                blk_chk = memory.getBlock(patch_chk["start_addr"])
                if blk_chk is None or not _block_flags(blk_chk)[0]:
                    already_in_db = False
                    break
                try:
                    if _read_memory_bytes(api, memory, patch_chk["start_addr"], len(expected_bytes)) != expected_bytes:
                        already_in_db = False
                        break
                except Exception:
                    already_in_db = False
                    break
            if already_in_db:
                final_natives: dict[str, tuple[Any, str]] = {}
                for nat_chk in resolved_natives:
                    blk_nat = memory.getBlock(nat_chk["fn_addr"])
                    if blk_nat is None or not all(_block_flags(blk_nat)):
                        continue
                    final_natives[str(nat_chk["fn_addr"])] = (nat_chk["fn_addr"], nat_chk["clean_name"])
                for fn_addr_chk, expected_name in final_natives.values():
                    fn_chk = api.getFunctionAt(fn_addr_chk)
                    if fn_chk is None or str(fn_chk.getName()) != expected_name:
                        already_in_db = False
                        break
            if already_in_db:
                return {"ok": True, "status": "noop_already_applied", "op_id": existing_op["op_id"], "plan_hash": plan_hash, "generation": current_generation}

        memory_patches_recorded: list[dict[str, Any]] = []
        renamed_symbols_recorded: list[dict[str, Any]] = []
        total_patched_bytes = 0
        user_source, plate_type = _user_defined_source(), _comment_type("plate")
        op_id, provisional_generation = uuid.uuid4().hex, current_generation + 1

        unpack_save_failed = False

        def _persist_unpack() -> None:
            nonlocal unpack_save_failed
            journal.record_operation(
                program_id,
                action="apply_unpack",
                plan_hash=plan_hash,
                generation_before=current_generation,
                generation_after=provisional_generation,
                memory_patches=memory_patches_recorded,
                renamed_symbols=renamed_symbols_recorded,
                op_id=op_id,
                status="pending",
                program_instance_id=program_instance_id,
            )
            _call(workspace, "invalidate_xref_cache", program_id)
            try:
                _save_program(workspace, program_id)
            except BaseException:
                unpack_save_failed = True
                raise
            _invalidate(program_id, mirror=True)

        def _unpack_rolled_back() -> None:
            if unpack_save_failed:
                journal.mark_reverted(program_id, op_id)

        with program_transaction(
            program, "Apply unpack", persist=_persist_unpack, on_rollback=_unpack_rolled_back
        ):
            _ensure_program_instance_id(program, write_in_tx=True)
            with _suppress_program_events(program):
                for patch, expected_final_bytes in zip(resolved_patches, final_patch_slices, strict=True):
                    start_addr, end_addr, data = patch["start_addr"], patch["end_addr"], patch["data"]
                    block = memory.getBlock(start_addr)
                    if not _block_flags(block)[0]:
                        orig_bytes = b"\x00" * len(data)
                        if not callable(convert_fn := getattr(memory, "convertToInitialized", None)):
                            raise ToolInputError("当前内存管理器不支持初始化未初始化段")
                        convert_fn(block, 0)
                    else:
                        orig_bytes = _read_memory_bytes(api, memory, start_addr, len(data))
                    _clear_code_units_range(listing, start_addr, end_addr)
                    memory.setBytes(start_addr, data)
                    total_patched_bytes += len(data)
                    memory_patches_recorded.append({
                        "address": str(start_addr),
                        "original_b64": base64.b64encode(orig_bytes).decode("ascii"),
                        "patched_b64": base64.b64encode(expected_final_bytes).decode("ascii"),
                        "size": len(data),
                    })

                for native in resolved_natives:
                    fn_addr, clean_name = native["fn_addr"], native["clean_name"]
                    fn, created_fn, old_name = api.getFunctionAt(fn_addr), False, None
                    if fn is None:
                        if (block := memory.getBlock(fn_addr)) is None or not all(_block_flags(block)):
                            continue
                        if native["thumb_bit"]:
                            _set_thumb_tmode(program, fn_addr)
                        fn = api.createFunction(fn_addr, clean_name)
                        if fn is None and callable(getattr(api, "disassemble", None)):
                            api.disassemble(fn_addr)
                            fn = api.createFunction(fn_addr, clean_name)
                        if fn is None:
                            continue
                        created_fn = True
                    elif (old_name := str(fn.getName())) != clean_name:
                        fn.setName(clean_name, user_source)
                    previous_plate = _get_comment_text(listing, fn_addr, plate_type)
                    _call(listing, "setComment", fn_addr, plate_type, native["plate_comment"])
                    renamed_symbols_recorded.append({
                        "address": str(fn_addr),
                        "old_name": old_name,
                        "new_name": clean_name,
                        "created_function": created_fn,
                        "plate": native["plate_comment"],
                        "previous_plate": previous_plate,
                    })

        generation_after = _gen_bump(program_id)
        op = journal.mark_applied(program_id, op_id, generation_after=generation_after) or {"op_id": op_id}
        return {"ok": True, "op_id": op["op_id"], "patched_bytes": total_patched_bytes, "patched_regions": len(memory_patches_recorded), "renamed_natives": len(renamed_symbols_recorded), "plan_hash": plan_hash, "generation": generation_after}

    def revert_patch(program_id: str, op_id: str) -> dict[str, Any]:
        clean_op_id = op_id.strip() if isinstance(op_id, str) else ""
        if not clean_op_id:
            raise ToolInputError("op_id 不得为空")
        journal = get_patch_journal(workspace)
        if (op := journal.get_operation(program_id, clean_op_id)) is None:
            raise ToolInputError("未找到对应的补丁日志记录，请确认 op_id 是否正确")
        if op.get("reverted") or op.get("status") == "reverted":
            raise ToolInputError("该补丁记录已回滚，无需重复回滚")

        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        cur_instance_id = _ensure_program_instance_id(program, write_in_tx=False)
        op_instance_raw = op.get("program_instance_id")
        op_instance_id = (
            op_instance_raw.strip()
            if isinstance(op_instance_raw, str) and op_instance_raw.strip()
            else None
        )
        if op_instance_id is not None and op_instance_id != cur_instance_id:
            raise PatchJournalError(
                f"补丁日志操作记录属于不同的 ProgramDB 实例，拒绝跨实例回滚以免覆盖当前程序数据：program_id={program_id}"
            )
        memory, listing, ref_mgr, user_source = program.getMemory(), program.getListing(), program.getReferenceManager(), _user_defined_source()
        raw_memory_patches = op.get("memory_patches") or []
        if not isinstance(raw_memory_patches, list):
            raise PatchJournalError(f"补丁日志操作记录 memory_patches 结构损坏：program_id={program_id}")
        if not raw_memory_patches and op_instance_id is None:
            raise PatchJournalError(
                f"旧版补丁日志记录同时缺少 program_instance_id 与 patched_b64，无法校验目标程序实例，拒绝盲目回滚以免覆盖当前程序数据：program_id={program_id}"
            )

        parsed_patches: list[tuple[Any, int, int, bytes, bytes | None]] = []
        target_byte_spans: list[tuple[int, int]] = []
        for patch_rec in reversed(raw_memory_patches):
            if not isinstance(patch_rec, dict):
                raise PatchJournalError(f"补丁日志操作记录 memory_patches 结构损坏：program_id={program_id}")
            raw_addr = patch_rec.get("address")
            raw_size = patch_rec.get("size")
            raw_b64 = patch_rec.get("original_b64")
            raw_patched_b64 = patch_rec.get("patched_b64")
            if (
                not isinstance(raw_addr, str)
                or not raw_addr.strip()
                or isinstance(raw_size, bool)
                or not isinstance(raw_size, int)
                or raw_size <= 0
                or not isinstance(raw_b64, str)
                or not raw_b64.strip()
            ):
                raise PatchJournalError(f"补丁日志操作记录 memory_patches 字段缺失或无效：program_id={program_id}")
            try:
                orig_bytes = base64.b64decode(raw_b64.strip(), validate=True)
            except Exception as exc:
                raise PatchJournalError(
                    f"补丁日志操作记录 original_b64 解码失败：program_id={program_id}"
                ) from exc
            if len(orig_bytes) != raw_size:
                raise PatchJournalError(
                    f"补丁日志操作记录 original_b64 解码长度与 size 不一致：program_id={program_id}"
                )
            patched_bytes: bytes | None = None
            if raw_patched_b64 is not None:
                if not isinstance(raw_patched_b64, str) or not raw_patched_b64.strip():
                    raise PatchJournalError(f"补丁日志操作记录 patched_b64 字段无效：program_id={program_id}")
                try:
                    patched_bytes = base64.b64decode(raw_patched_b64.strip(), validate=True)
                except Exception as exc:
                    raise PatchJournalError(
                        f"补丁日志操作记录 patched_b64 解码失败：program_id={program_id}"
                    ) from exc
                if len(patched_bytes) != raw_size:
                    raise PatchJournalError(
                        f"补丁日志操作记录 patched_b64 解码长度与 size 不一致：program_id={program_id}"
                    )
            elif op_instance_id is None:
                raise PatchJournalError(
                    f"旧版补丁日志记录同时缺少 program_instance_id 与 patched_b64，无法校验目标程序实例或当前内存字节，拒绝盲目回滚以免覆盖当前程序数据：program_id={program_id}"
                )
            resolved_patch_addr = _address(api, raw_addr.strip())
            start_off = _address_offset(resolved_patch_addr)
            if start_off is None:
                raise PatchJournalError(f"无法解析补丁记录目标地址偏移，拒绝回滚：program_id={program_id}")
            target_byte_spans.append((start_off, start_off + raw_size))
            parsed_patches.append((resolved_patch_addr, start_off, raw_size, orig_bytes, patched_bytes))

        def _resource_keys(rec: dict[str, Any]) -> set[tuple[str, str]]:
            keys = {("sym", str(s.get("address"))) for s in rec.get("renamed_symbols") or () if isinstance(s, dict)}
            return keys | {
                ("body", str(r.get("from_addr")))
                for r in rec.get("added_refs") or ()
                if isinstance(r, dict) and r.get("ref_type") == _REC_BODY_EXPANSION
            }

        target_keys = _resource_keys(op)
        if target_byte_spans or target_keys:
            ordered_ops = journal.list_operations(program_id, include_reverted=True)
            ordered_ops.sort(
                key=lambda r: (
                    r["seq"] if type(r.get("seq")) is int else 0,
                    str(r.get("created_at") or ""),
                    int(r.get("generation_before", 0) or 0),
                    int(r.get("generation_after", 0) or 0),
                    str(r.get("op_id") or ""),
                )
            )
            seen_target = False
            for item_op in ordered_ops:
                item_id = str(item_op.get("op_id") or "")
                if item_id == clean_op_id:
                    seen_target = True
                    continue
                if not seen_target:
                    continue
                item_inst_raw = item_op.get("program_instance_id")
                item_inst_id = (
                    item_inst_raw.strip()
                    if isinstance(item_inst_raw, str) and item_inst_raw.strip()
                    else None
                )
                if item_inst_id is not None and item_inst_id != cur_instance_id:
                    continue
                is_reverted = bool(item_op.get("reverted") or item_op.get("status") == "reverted")
                if not is_reverted and item_op.get("status", "applied") in {"applied", "pending", "reverting"}:
                    if target_keys and (target_keys & _resource_keys(item_op)):
                        raise ToolInputError("存在后续未回滚的同一符号或函数体变更，请先按逆序回滚较新的操作")
                    for mp in item_op.get("memory_patches") or ():
                        if not isinstance(mp, dict):
                            continue
                        mp_addr_raw = mp.get("address")
                        mp_size = mp.get("size")
                        if (
                            not isinstance(mp_addr_raw, str)
                            or not mp_addr_raw.strip()
                            or isinstance(mp_size, bool)
                            or not isinstance(mp_size, int)
                            or mp_size <= 0
                        ):
                            continue
                        mp_off = _address_offset(_address(api, mp_addr_raw.strip()))
                        if mp_off is None:
                            raise ToolInputError("存在后续未回滚的补丁记录地址偏移无法解析，请先回滚较新的补丁操作")
                        mp_end = mp_off + mp_size
                        if any(max(t_lo, mp_off) < min(t_hi, mp_end) for t_lo, t_hi in target_byte_spans):
                            raise ToolInputError(
                                "存在后续未回滚的重叠补丁记录，请先按逆序回滚较新的重叠补丁后再回滚当前操作"
                            )
            if not seen_target:
                raise PatchJournalError(f"补丁日志状态不一致，未能定位待回滚操作顺序：program_id={program_id}")

        unresolved = op.get("status") in {"pending", "reverting"}
        baselines = (
            _compute_final_patch_slices([{"target_va": off, "data": orig} for _, off, _, orig, _ in parsed_patches])
            if parsed_patches
            else []
        )
        has_checked_bytes = any(p[4] is not None for p in parsed_patches)
        at_final = at_baseline = True
        for (resolved_patch_addr, _start_off, raw_size, _orig_bytes, patched_bytes), base_bytes in zip(
            parsed_patches, baselines, strict=True
        ):
            if patched_bytes is None:
                continue
            blk_live = memory.getBlock(resolved_patch_addr)
            is_init = blk_live is not None and _block_flags(blk_live)[0]
            if blk_live is None or (not is_init and not unresolved):
                raise PatchJournalError(
                    f"目标内存段当前未初始化或不存在，与补丁写入后状态不匹配，拒绝回滚：program_id={program_id}"
                )
            if not is_init:
                at_final = False
                at_baseline = at_baseline and not any(base_bytes)
                continue
            live_bytes = _read_memory_bytes(api, memory, resolved_patch_addr, raw_size)
            at_final = at_final and (live_bytes == patched_bytes)
            at_baseline = at_baseline and (live_bytes == base_bytes)
        if has_checked_bytes and not at_final and not (unresolved and at_baseline):
            raise PatchJournalError(
                f"当前内存字节与补丁写入后的期望字节不匹配，拒绝回滚以免覆盖无关数据：program_id={program_id}"
            )
        if has_checked_bytes and not at_final:
            _call(workspace, "invalidate_xref_cache", program_id)
            _save_program(workspace, program_id)
            _invalidate(program_id, mirror=True)
            generation_after = _gen_bump(program_id)
            journal.mark_reverted(program_id, clean_op_id)
            return {
                "ok": True,
                "op_id": clean_op_id,
                "status": "already_at_baseline",
                "reverted_refs": 0,
                "restored_bytes": 0,
                "reverted_symbols": 0,
                "reverted_notes": 0,
                "restored_bodies": 0,
                "cleared_disassembly": 0,
                "skipped_symbols": [],
                "generation": generation_after,
            }
        validated_memory_patches: list[tuple[Any, bytes]] = [
            (patch[0], base_bytes) for patch, base_bytes in zip(parsed_patches, baselines, strict=True)
        ]

        reverted_refs = restored_bytes = reverted_symbols = reverted_notes = restored_bodies = cleared_disassembly = 0
        skipped_symbols: list[str] = []
        revert_save_failed = False

        def _persist_revert() -> None:
            nonlocal revert_save_failed
            journal.mark_reverting(program_id, clean_op_id)
            _call(workspace, "invalidate_xref_cache", program_id)
            try:
                _save_program(workspace, program_id)
            except BaseException:
                revert_save_failed = True
                raise
            _invalidate(program_id, mirror=bool(op.get("memory_patches")))

        def _revert_rolled_back() -> None:
            if revert_save_failed:
                journal.abort_reverting(program_id, clean_op_id)

        with program_transaction(
            program, "Revert patch", persist=_persist_revert, on_rollback=_revert_rolled_back
        ):
            with _suppress_program_events(program):
                get_refs_from, delete_ref = getattr(ref_mgr, "getReferencesFrom", None), getattr(ref_mgr, "delete", None)
                computed_jump = _computed_jump_ref_type()
                for ref_rec in reversed(op.get("added_refs") or []):
                    rec_kind = str(ref_rec.get("ref_type") or _REC_COMPUTED_JUMP)
                    if rec_kind == _REC_LOGICAL_NOTE:
                        reverted_notes += int(_revert_logical_note(api, listing, ref_rec))
                    elif rec_kind == _REC_BODY_EXPANSION:
                        restored_bodies += int(_revert_body_expansion(api, ref_rec))
                    elif rec_kind == _REC_DISASSEMBLY:
                        if callable(clear_units := getattr(listing, "clearCodeUnits", None)):
                            clear_units(_address(api, str(ref_rec["from_addr"])), _address(api, str(ref_rec.get("end_addr") or ref_rec["from_addr"])), False)
                            cleared_disassembly += 1
                    elif callable(get_refs_from) and callable(delete_ref):
                        src_addr, dst_addr = _address(api, str(ref_rec["from_addr"])), _address(api, str(ref_rec["to_addr"]))
                        dst_str, dst_off = str(dst_addr), _address_offset(dst_addr)
                        for ex in list(get_refs_from(src_addr) or ()):
                            rt = _call(ex, "getReferenceType")
                            if _ref_matches_dst(ex, dst_str, dst_off) and (
                                rt is None or rt == computed_jump or "COMPUTED_JUMP" in str(rt)
                            ):
                                delete_ref(ex)
                                reverted_refs += 1
                                break

                for start_addr, orig_bytes in validated_memory_patches:
                    _clear_code_units_range(listing, start_addr, start_addr.add(len(orig_bytes) - 1))
                    memory.setBytes(start_addr, orig_bytes)
                    restored_bytes += len(orig_bytes)

                plate_type = _comment_type("plate")
                for sym_rec in reversed(op.get("renamed_symbols") or []):
                    sym_addr = _address(api, str(sym_rec["address"]))
                    if "plate" in sym_rec:
                        if _get_comment_text(listing, sym_addr, plate_type) == sym_rec["plate"]:
                            _call(listing, "setComment", sym_addr, plate_type, sym_rec.get("previous_plate"))
                    expected_new_name = sym_rec.get("new_name")
                    if sym_rec.get("created_function"):
                        fn = api.getFunctionAt(sym_addr)
                        if fn is None or (expected_new_name and str(fn.getName()) != expected_new_name):
                            skipped_symbols.append(str(sym_addr))
                            continue
                        api.removeFunction(fn)
                        reverted_symbols += 1
                    elif isinstance((old_name := sym_rec.get("old_name")), str) and old_name:
                        target = api.getFunctionAt(sym_addr) or (_call(_call(program, "getSymbolTable"), "getPrimarySymbol", sym_addr))
                        if target is None or (expected_new_name and str(target.getName()) != expected_new_name):
                            skipped_symbols.append(str(sym_addr))
                            continue
                        target.setName(old_name, user_source)
                        reverted_symbols += 1

        generation_after = _gen_bump(program_id)
        journal.mark_reverted(program_id, clean_op_id)
        return {
            "ok": True, "op_id": clean_op_id, "reverted_refs": reverted_refs, "restored_bytes": restored_bytes,
            "reverted_symbols": reverted_symbols, "reverted_notes": reverted_notes,
            "restored_bodies": restored_bodies, "cleared_disassembly": cleared_disassembly,
            "skipped_symbols": skipped_symbols, "generation": generation_after,
        }

    for definition in (
        ToolDefinition("function_rename", "重命名包含指定地址的函数（若地址位于可执行代码区但尚未建函数，默认 create_if_missing=True 自动建函数并命名）。\n\n输入输出与副作用：输入程序会话、函数内或入口地址、新名称与可选 create_if_missing（默认 True）；返回入口与新旧名称（自动建函数时额外返回 created_function=True）；在单个 Ghidra 事务中修改并在失败时回滚。\n\n何时使用：已确认函数语义后赋予稳定名称；只需改非函数标签时改用 symbol_rename。\n", function_rename),
        ToolDefinition("symbol_rename", "重命名指定地址的主符号。\n\n输入输出与副作用：输入程序会话、符号地址和新名称；返回地址与新旧名称；在单个事务中修改并在失败时回滚。\n\n何时使用：修改标签、数据或外部符号名称；目标是函数语义名称时优先使用 function_rename。\n", symbol_rename),
        ToolDefinition("comment_set", "设置或删除指定地址的一类注释。\n\n输入输出与副作用：输入程序会话、地址、可选注释类型 kind（默认 plate，可选 eol/pre/post/plate/repeatable）和文本 text（或别名 comment）；返回写入内容，text 为 null 时删除；事务失败自动回滚。\n\n何时使用：保存可验证分析结论；重命名实体时改用 function_rename 或 symbol_rename。\n", comment_set),
        ToolDefinition("function_create", "在尚无函数的入口地址创建单个或批量函数（name 可选，留空时自动生成 FUN_<addr>）。\n\n输入输出与副作用：输入程序会话、单个入口 address（及可选 name）或批量 addresses 列表（支持地址字符串或 {address, name} 项，也可将列表直接传给 address，可选 names 列表/字典）；单个模式返回新函数名称与入口，批量模式在单次写锁、单个事务与单次 save() 内完成并返回 {ok, created_count, failed_count, results}；持久化失败自动原子回滚。\n\n何时使用：分析遗漏但已确认代码入口（或需一次性批量恢复多个未建函数）时调用；入口已有函数时改用 function_rename。\n", function_create),
        ToolDefinition("function_delete", "删除入口地址精确匹配的函数定义。\n\n输入输出与副作用：输入程序会话和函数入口；返回删除的入口；事务失败自动回滚，不删除底层字节。\n\n何时使用：确认函数定义错误或误识别时调用；仅需改名时不要删除，改用 function_rename。\n", function_delete),
        ToolDefinition("function_body_add", "向入口地址精确匹配的函数体添加一个已确认的地址范围。\n\n输入输出与副作用：输入程序会话、函数入口和闭区间起止地址；返回新增范围及修改前后的完整函数体范围；在单个事务中修改并保存，范围与其他函数重叠时由 Ghidra 拒绝并回滚。\n\n何时使用：已用控制流证据确认 detached continuation 属于目标函数时调用；归属尚不确定时先用 function_get，不得凭邻近地址猜测。\n", function_body_add),
        ToolDefinition("apply_deobfuscation", "将静态或动态恢复的间接跳转目标边并发安全写回 Ghidra 数据库（支持 CAS 代际校验、幂等去重与可逆回滚日志）。\n\n输入输出与副作用：输入程序会话、edges/indirect_branches/observed_edges、可选 expected_generation、dry_run、disassemble_targets（默认 True）、expand_body（默认 False）与 annotate_logical_edges（默认 True）；仅对源指令为间接跳转（BR/BLR/BX/TBB 等）的物理目标写入 COMPUTED_JUMP 用户引用，逻辑 CFF 边（state_value/origin=static_cff 或源非间接跳转）只写 EOL 注释；ARM32 Thumb 奇地址先按 addr&~1 归一；可选反汇编新目标并以不重叠方式扩展函数体；回滚日志在事务提交后、保存前写入（失败自动撤销），记录 op_id 并递增代际；dry_run=True 只读预览。\n\n何时使用：已通过 inspect(kind='deobfuscate') 或 emulate(action='resolve_indirect') 拿到高置信间接跳转边、希望反编译器恢复清晰 CFG 时调用。\n", apply_deobfuscation),
        ToolDefinition("apply_unpack", "按段映射将动态脱壳脏页与 RegisterNatives 符号并发安全写回 Ghidra 数据库（支持 CAS、幂等与可逆回滚日志）。\n\n输入输出与副作用：输入程序会话、segments、dirty_regions/patches、registered_natives、可选 module_base/expected_generation/dry_run；写入前自动快照原始字节（含 .bss convertToInitialized），清空阻塞代码单元后原地写入 ram:，并为可执行入口建函数/命名与写 JNI 签名注释，记录 op_id 回滚日志。\n\n何时使用：已通过 emulate(action='unpack') 获取运行时解密后的脏页或动态注册的 JNI 函数表，需要永久回写到 Ghidra 数据库时调用。\n", apply_unpack),
        ToolDefinition("revert_patch", "按 op_id 精确回滚 apply_deobfuscation 或 apply_unpack 写入的引用、内存字节与符号变更。\n\n输入输出与副作用：输入程序会话与 op_id；从持久化 PatchJournal 读取原始快照，在单个写事务内删除新增引用、恢复原始内存字节并还原符号名/移除新建函数，标记日志已回滚并递增代际。\n\n何时使用：确认某次去混淆或脱壳写回不符合预期需要精确撤销时调用。\n", revert_patch),
    ):
        registry.register(definition)
