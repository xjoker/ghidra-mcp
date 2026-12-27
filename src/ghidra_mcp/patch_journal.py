"""Persistent, thread-safe, reversible patch journal for concurrent-safe write-back.

Stores per-program operation logs under ``<workspace_storage>/patch_journals/<program_id>.json``
using atomic writes (temp file + fsync + ``os.replace`` + parent dir fsync), with an automatic
in-memory fallback when the workspace does not expose a storage directory (e.g., lightweight
unit test mocks).
"""

from __future__ import annotations

import base64
import binascii
from contextlib import suppress
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import threading
from typing import Any
import uuid

_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")
_HEX_OFFSET_RE = re.compile(r"^(?:0[xX])?[0-9A-Fa-f]+$")
_SPACE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_GLOBAL_LOCK = threading.RLock()
_DISK_JOURNALS: dict[str, PatchJournal] = {}
_MEMORY_JOURNALS: dict[int, PatchJournal] = {}


class PatchJournalError(RuntimeError):
    """Raised when a persisted patch journal is unreadable, corrupt, or has an unresolved pending write."""


def _sanitize_program_id(program_id: str) -> str:
    cleaned = _SAFE_ID_RE.sub("_", str(program_id).strip())
    return cleaned or "unknown"


def _is_valid_journal_address(raw: Any) -> bool:
    if not isinstance(raw, str) or not (cleaned := raw.strip()):
        return False
    for sep in ("::", ":"):
        if sep in cleaned:
            space, _, offset = cleaned.rpartition(sep)
            if not space or not _SPACE_NAME_RE.fullmatch(space):
                return False
            cleaned = offset
            break
    return bool(cleaned and _HEX_OFFSET_RE.fullmatch(cleaned))


def _validate_patch_items(
    *,
    added_refs: Any,
    memory_patches: Any,
    renamed_symbols: Any,
    on_invalid: Any,
) -> None:
    if added_refs is not None:
        if not isinstance(added_refs, list) or not all(isinstance(item, dict) for item in added_refs):
            on_invalid("补丁日志操作记录 added_refs 字段结构无效")
        for item in added_refs:
            if not _is_valid_journal_address(item.get("from_addr")) or not _is_valid_journal_address(item.get("to_addr")):
                on_invalid("补丁日志操作记录 added_refs 包含无效的源地址或目标地址")
            if item.get("end_addr") is not None and not _is_valid_journal_address(item.get("end_addr")):
                on_invalid("补丁日志操作记录 added_refs 包含无效的 end_addr")
            ref_type = item.get("ref_type")
            if ref_type is not None and (not isinstance(ref_type, str) or not ref_type.strip()):
                on_invalid("补丁日志操作记录 added_refs 包含无效的 ref_type")

    if memory_patches is not None:
        if not isinstance(memory_patches, list) or not all(isinstance(item, dict) for item in memory_patches):
            on_invalid("补丁日志操作记录 memory_patches 字段结构无效")
        for item in memory_patches:
            if not _is_valid_journal_address(item.get("address")):
                on_invalid("补丁日志操作记录 memory_patches 包含无效的 address")
            size = item.get("size")
            if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
                on_invalid("补丁日志操作记录 memory_patches 包含无效的 size")
            raw_b64 = item.get("original_b64")
            if not isinstance(raw_b64, str) or not raw_b64.strip():
                on_invalid("补丁日志操作记录 memory_patches 缺少有效的 original_b64")
            try:
                decoded = base64.b64decode(raw_b64.strip(), validate=True)
            except (binascii.Error, ValueError):
                on_invalid("补丁日志操作记录 memory_patches original_b64 Base64 解码失败")
                return
            if len(decoded) != size:
                on_invalid("补丁日志操作记录 memory_patches original_b64 解码长度与 size 不一致")
            raw_patched_b64 = item.get("patched_b64")
            if raw_patched_b64 is not None:
                if not isinstance(raw_patched_b64, str) or not raw_patched_b64.strip():
                    on_invalid("补丁日志操作记录 memory_patches 包含无效的 patched_b64")
                try:
                    decoded_patched = base64.b64decode(raw_patched_b64.strip(), validate=True)
                except (binascii.Error, ValueError):
                    on_invalid("补丁日志操作记录 memory_patches patched_b64 Base64 解码失败")
                    return
                if len(decoded_patched) != size:
                    on_invalid("补丁日志操作记录 memory_patches patched_b64 解码长度与 size 不一致")

    if renamed_symbols is not None:
        if not isinstance(renamed_symbols, list) or not all(isinstance(item, dict) for item in renamed_symbols):
            on_invalid("补丁日志操作记录 renamed_symbols 字段结构无效")
        for item in renamed_symbols:
            if not _is_valid_journal_address(item.get("address")):
                on_invalid("补丁日志操作记录 renamed_symbols 包含无效的 address")
            new_name = item.get("new_name")
            if not isinstance(new_name, str) or not new_name.strip():
                on_invalid("补丁日志操作记录 renamed_symbols 缺少有效的 new_name")
            old_name = item.get("old_name")
            if old_name is not None and not isinstance(old_name, str):
                on_invalid("补丁日志操作记录 renamed_symbols old_name 类型无效")
            created_fn = item.get("created_function")
            if created_fn is not None and not isinstance(created_fn, bool):
                on_invalid("补丁日志操作记录 renamed_symbols created_function 类型无效")


def resolve_journal_dir(workspace: Any | None) -> Path | None:
    """Resolve the ``patch_journals`` directory from a workspace, or ``None`` if unavailable."""

    if workspace is None:
        return None
    for attr in ("project_location", "storage_root"):
        raw = getattr(workspace, attr, None)
        if isinstance(raw, Path):
            return raw / "patch_journals"
        if isinstance(raw, str) and raw.strip():
            return Path(raw) / "patch_journals"
    return None


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _fsync_directory(directory: Path) -> None:
    open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    with suppress(OSError):
        fd = os.open(str(directory), open_flags)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


class PatchJournal:
    """Thread-safe reversible patch journal with atomic JSON persistence and idempotency lookup."""

    def __init__(self, journal_dir: Path | None = None) -> None:
        self._dir: Path | None = journal_dir.resolve() if journal_dir is not None else None
        self._lock = threading.RLock()
        # In-memory store keyed by program_id -> {op_id: record}
        self._memory: dict[str, dict[str, dict[str, Any]]] = {}

    @property
    def journal_dir(self) -> Path | None:
        return self._dir

    @staticmethod
    def compute_plan_hash(action: str, canonical_payload: Any) -> str:
        """Compute a deterministic SHA-256 hash for a write-back plan."""

        encoded = json.dumps(
            {"action": action, "payload": canonical_payload},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def _file_path(self, program_id: str) -> Path | None:
        if self._dir is None:
            return None
        return self._dir / f"{_sanitize_program_id(program_id)}.json"

    def _quarantine_copy(self, path: Path) -> None:
        if self._dir is None:
            return
        existing = list(self._dir.glob(f"{path.name}.corrupt.*"))
        if existing:
            return
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup = self._dir / f"{path.name}.corrupt.{stamp}.{uuid.uuid4().hex[:8]}"
        with suppress(OSError):
            shutil.copy2(path, backup)

    def _load_locked(self, program_id: str) -> dict[str, dict[str, Any]]:
        path = self._file_path(program_id)
        if path is None:
            return self._memory.setdefault(program_id, {})
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}
        except UnicodeDecodeError as exc:
            self._quarantine_copy(path)
            raise PatchJournalError(
                f"补丁日志已损坏（UTF-8 解码失败），已保留副本并拒绝覆盖回滚历史：program_id={program_id}"
            ) from exc
        except OSError as exc:
            raise PatchJournalError(
                f"无法读取补丁日志（{type(exc).__name__}），拒绝在未读取历史记录时继续写入：program_id={program_id}"
            ) from exc
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as exc:
            self._quarantine_copy(path)
            raise PatchJournalError(
                f"补丁日志 JSON 格式损坏，已保留隔离副本并拒绝覆盖回滚历史：program_id={program_id}"
            ) from exc
        if not isinstance(raw, dict):
            self._quarantine_copy(path)
            raise PatchJournalError(
                f"补丁日志顶层结构无效（期望 JSON 对象），已保留隔离副本并拒绝覆盖：program_id={program_id}"
            )

        def _fail_corrupt(reason: str) -> None:
            self._quarantine_copy(path)
            raise PatchJournalError(f"{reason}，已保留隔离副本并拒绝覆盖：program_id={program_id}")

        def _validate_record(
            rec: Any, expected_op_id: str | None = None, *, require_status: bool = False
        ) -> tuple[str, dict[str, Any]]:
            if not isinstance(rec, dict):
                _fail_corrupt("补丁日志操作记录项无效")
            assert isinstance(rec, dict)
            op_id = rec.get("op_id")
            if not isinstance(op_id, str) or not op_id.strip():
                _fail_corrupt("补丁日志操作记录缺少有效的 op_id")
            assert isinstance(op_id, str)
            if expected_op_id is not None and op_id != expected_op_id:
                _fail_corrupt("补丁日志操作记录 op_id 与索引键不一致")
            action = rec.get("action")
            plan_hash = rec.get("plan_hash")
            if not isinstance(action, str) or not action.strip() or not isinstance(plan_hash, str) or not plan_hash.strip():
                _fail_corrupt("补丁日志操作记录缺少有效的 action 或 plan_hash")
            status = rec.get("status")
            if require_status and status is None:
                _fail_corrupt("版本化补丁日志操作记录缺少必填的 status 字段")
            if status is not None and status not in {"pending", "applied", "reverting", "reverted"}:
                _fail_corrupt("补丁日志操作记录 status 字段无效")
            reverted = rec.get("reverted")
            if reverted is not None and not isinstance(reverted, bool):
                _fail_corrupt("补丁日志操作记录 reverted 字段无效")
            if (status == "reverted" and reverted is False) or (
                reverted is True and status in {"pending", "applied", "reverting"}
            ):
                _fail_corrupt("补丁日志操作记录 status 与 reverted 状态冲突")
            inst_id = rec.get("program_instance_id")
            if inst_id is not None and (not isinstance(inst_id, str) or not inst_id.strip()):
                _fail_corrupt("补丁日志操作记录 program_instance_id 字段无效")
            raw_pid_field = rec.get("program_id")
            if raw_pid_field is not None and (
                not isinstance(raw_pid_field, str) or not raw_pid_field.strip() or raw_pid_field != program_id
            ):
                _fail_corrupt("补丁日志操作记录 program_id 与目标程序不匹配")
            _validate_patch_items(
                added_refs=rec.get("added_refs"),
                memory_patches=rec.get("memory_patches"),
                renamed_symbols=rec.get("renamed_symbols"),
                on_invalid=_fail_corrupt,
            )
            return op_id, dict(rec)

        is_versioned_envelope = any(k in raw for k in ("version", "operations", "program_id"))
        if is_versioned_envelope:
            ver = raw.get("version")
            if "version" not in raw or isinstance(ver, bool) or not isinstance(ver, int) or ver != 1:
                _fail_corrupt("补丁日志 version 字段缺失、不受支持或格式无效")
            unknown_keys = set(raw) - {"version", "program_id", "operations"}
            if unknown_keys:
                _fail_corrupt("补丁日志包含未知的顶层字段")
            raw_pid = raw.get("program_id")
            if "program_id" not in raw or not isinstance(raw_pid, str) or not raw_pid.strip() or raw_pid != program_id:
                _fail_corrupt("版本化补丁日志缺少有效的 program_id 或与目标程序不匹配")
            if "operations" not in raw:
                _fail_corrupt("版本化补丁日志缺少 operations 字段")
            records = raw.get("operations")
            parsed: dict[str, dict[str, Any]] = {}
            if isinstance(records, dict):
                for k, v in records.items():
                    key_str = str(k)
                    if not key_str.strip():
                        _fail_corrupt("补丁日志操作记录键为空")
                    _, clean_rec = _validate_record(v, expected_op_id=key_str, require_status=True)
                    parsed[key_str] = clean_rec
                return parsed
            if isinstance(records, list):
                for item in records:
                    op_id, clean_rec = _validate_record(item, require_status=True)
                    if op_id in parsed:
                        _fail_corrupt("补丁日志 operations 列表包含重复的 op_id")
                    parsed[op_id] = clean_rec
                return parsed
            _fail_corrupt("补丁日志 operations 字段结构无效")

        # Legacy unversioned flat dict keyed directly by op_id: validate every entry strictly
        # so malformed objects never silently filter down to {}, and normalize omitted v1 fields
        # (such as status / reverted / program_id) before any subsequent v1 envelope save.
        flat_parsed: dict[str, dict[str, Any]] = {}
        for k, v in raw.items():
            key_str = str(k)
            if not key_str.strip():
                _fail_corrupt("补丁日志操作记录键为空")
            _, clean_rec = _validate_record(v, expected_op_id=key_str)
            norm_reverted = bool(clean_rec.get("reverted", clean_rec.get("status") == "reverted"))
            clean_rec["reverted"] = norm_reverted
            if clean_rec.get("status") is None:
                clean_rec["status"] = "reverted" if norm_reverted else "applied"
            clean_rec.setdefault("program_id", program_id)
            if clean_rec.get("added_refs") is None:
                clean_rec["added_refs"] = []
            if clean_rec.get("memory_patches") is None:
                clean_rec["memory_patches"] = []
            if clean_rec.get("renamed_symbols") is None:
                clean_rec["renamed_symbols"] = []
            flat_parsed[key_str] = clean_rec
        return flat_parsed

    def _save_locked(self, program_id: str, records: dict[str, dict[str, Any]]) -> None:
        normalized_records: dict[str, dict[str, Any]] = {}
        for op_key, rec in records.items():
            item = dict(rec)
            norm_reverted = bool(item.get("reverted", item.get("status") == "reverted"))
            item["reverted"] = norm_reverted
            if item.get("status") is None:
                item["status"] = "reverted" if norm_reverted else "applied"
            item.setdefault("program_id", program_id)
            normalized_records[op_key] = item
        path = self._file_path(program_id)
        if path is None:
            self._memory[program_id] = normalized_records
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "program_id": program_id,
            "operations": normalized_records,
        }
        serialized = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True)
        tmp_name = f".{path.name}.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}.tmp"
        tmp_path = path.parent / tmp_name
        try:
            with open(tmp_path, "w", encoding="utf-8") as handle:
                handle.write(serialized)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, path)
            _fsync_directory(path.parent)
        finally:
            if tmp_path.exists():
                with suppress(OSError):
                    tmp_path.unlink()

    def record_operation(
        self,
        program_id: str,
        *,
        action: str,
        plan_hash: str,
        generation_before: int,
        generation_after: int,
        added_refs: list[dict[str, Any]] | None = None,
        memory_patches: list[dict[str, Any]] | None = None,
        renamed_symbols: list[dict[str, Any]] | None = None,
        op_id: str | None = None,
        status: str = "applied",
        program_instance_id: str | None = None,
    ) -> dict[str, Any]:
        """Persist a patch operation (``pending`` or ``applied``) and return the stored record."""

        if status not in {"pending", "applied"}:
            raise ValueError(f"Unsupported patch operation status: {status!r}")
        if program_instance_id is not None and (
            not isinstance(program_instance_id, str) or not program_instance_id.strip()
        ):
            raise ValueError("program_instance_id must be a non-empty string when provided")
        norm_refs = [dict(item) for item in (added_refs or [])]
        norm_patches = [dict(item) for item in (memory_patches or [])]
        norm_symbols = [dict(item) for item in (renamed_symbols or [])]

        def _raise_invalid(reason: str) -> None:
            raise PatchJournalError(f"{reason}：program_id={program_id}")

        _validate_patch_items(
            added_refs=norm_refs,
            memory_patches=norm_patches,
            renamed_symbols=norm_symbols,
            on_invalid=_raise_invalid,
        )
        resolved_op_id = op_id or uuid.uuid4().hex
        record: dict[str, Any] = {
            "op_id": resolved_op_id,
            "program_id": program_id,
            "action": str(action),
            "plan_hash": str(plan_hash),
            "status": status,
            "created_at": _utc_now_iso(),
            "generation_before": int(generation_before),
            "generation_after": int(generation_after),
            "added_refs": norm_refs,
            "memory_patches": norm_patches,
            "renamed_symbols": norm_symbols,
            "reverted": False,
        }
        if program_instance_id is not None:
            record["program_instance_id"] = program_instance_id.strip()
        with self._lock:
            records = self._load_locked(program_id)
            record["seq"] = 1 + max(
                (r["seq"] for r in records.values() if type(r.get("seq")) is int),
                default=0,
            )
            records[resolved_op_id] = record
            self._save_locked(program_id, records)
        return dict(record)

    def mark_applied(
        self,
        program_id: str,
        op_id: str,
        *,
        generation_after: int | None = None,
    ) -> dict[str, Any] | None:
        """Transition a ``pending`` operation to ``applied`` after database save succeeds."""

        with self._lock:
            records = self._load_locked(program_id)
            rec = records.get(op_id)
            if rec is None:
                return None
            rec = dict(rec)
            rec["status"] = "applied"
            rec["applied_at"] = _utc_now_iso()
            if generation_after is not None:
                rec["generation_after"] = int(generation_after)
            records[op_id] = rec
            self._save_locked(program_id, records)
            return dict(rec)

    def abort_pending(self, program_id: str, op_id: str) -> bool:
        """Remove an uncommitted ``pending`` operation when the in-process transaction rolled back."""

        with self._lock:
            records = self._load_locked(program_id)
            rec = records.get(op_id)
            if rec is None or rec.get("status") != "pending":
                return False
            del records[op_id]
            self._save_locked(program_id, records)
            return True

    def find_unresolved_pending(self, program_id: str) -> list[dict[str, Any]]:
        """Return all non-reverted ``pending`` or ``reverting`` operations for ``program_id``."""

        with self._lock:
            records = self._load_locked(program_id)
            items = [
                dict(rec)
                for rec in records.values()
                if not rec.get("reverted", False) and rec.get("status") in {"pending", "reverting"}
            ]
        items.sort(
            key=lambda r: (
                r["seq"] if type(r.get("seq")) is int else 0,
                str(r.get("created_at") or ""),
                str(r.get("op_id") or ""),
            )
        )
        return items

    def ensure_no_unresolved_pending(self, program_id: str) -> None:
        """Refuse new mutations if an interrupted ``pending`` patch record has not been reverted."""

        pending = self.find_unresolved_pending(program_id)
        if pending:
            ids = ", ".join(str(item.get("op_id") or "?") for item in pending[:5])
            raise PatchJournalError(
                f"程序 {program_id} 存在未完成的 pending 补丁日志（op_id={ids}），"
                "为保护原始字节不被覆盖，请先调用 revert_patch 回滚该 op_id 后再提交新补丁"
            )

    def get_operation(self, program_id: str, op_id: str) -> dict[str, Any] | None:
        """Fetch a single operation record by ``op_id``, or ``None`` if absent."""

        with self._lock:
            records = self._load_locked(program_id)
            rec = records.get(op_id)
            return dict(rec) if rec is not None else None

    def list_operations(
        self, program_id: str, *, include_reverted: bool = True
    ) -> list[dict[str, Any]]:
        """List operation records for ``program_id`` in creation order."""

        with self._lock:
            records = self._load_locked(program_id)
            items = [
                dict(rec)
                for rec in records.values()
                if include_reverted or not rec.get("reverted", False)
            ]
        items.sort(
            key=lambda r: (
                r["seq"] if type(r.get("seq")) is int else 0,
                str(r.get("created_at") or ""),
                str(r.get("op_id") or ""),
            )
        )
        return items

    def find_applied_by_plan_hash(
        self,
        program_id: str,
        plan_hash: str,
        *,
        program_instance_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Return an active (non-reverted, applied) operation matching ``plan_hash``, if any."""

        if not plan_hash:
            return None
        with self._lock:
            records = self._load_locked(program_id)
            matches = [
                dict(rec)
                for rec in records.values()
                if (
                    rec.get("plan_hash") == plan_hash
                    and not rec.get("reverted", False)
                    and rec.get("status", "applied") == "applied"
                    and (
                        program_instance_id is None
                        or rec.get("program_instance_id") is None
                        or rec.get("program_instance_id") == program_instance_id
                    )
                )
            ]
        if not matches:
            return None
        matches.sort(
            key=lambda r: (
                str(r.get("applied_at") or r.get("created_at") or ""),
                str(r.get("op_id") or ""),
            )
        )
        return matches[-1]

    def mark_reverting(self, program_id: str, op_id: str) -> dict[str, Any]:
        """Persist revert intent BEFORE the ProgramDB save."""

        with self._lock:
            records = self._load_locked(program_id)
            rec = records.get(op_id)
            if rec is None:
                raise PatchJournalError(f"补丁日志记录不存在：program_id={program_id}")
            rec = dict(rec)
            if rec.get("status") != "reverting":
                rec["revert_from"] = rec.get("status") or "applied"
            rec["status"] = "reverting"
            records[op_id] = rec
            self._save_locked(program_id, records)
            return dict(rec)

    def abort_reverting(self, program_id: str, op_id: str) -> bool:
        """Restore the prior status after a successful in-process revert undo."""

        with self._lock:
            records = self._load_locked(program_id)
            rec = records.get(op_id)
            if rec is None or rec.get("status") != "reverting":
                return False
            rec = dict(rec)
            rec["status"] = rec.pop("revert_from", "applied")
            records[op_id] = rec
            self._save_locked(program_id, records)
            return True

    def mark_reverted(self, program_id: str, op_id: str) -> dict[str, Any] | None:
        """Mark ``op_id`` as reverted and persist the updated journal."""

        with self._lock:
            records = self._load_locked(program_id)
            rec = records.get(op_id)
            if rec is None:
                return None
            rec = dict(rec)
            rec.pop("revert_from", None)
            rec["reverted"] = True
            rec["status"] = "reverted"
            rec["reverted_at"] = _utc_now_iso()
            records[op_id] = rec
            self._save_locked(program_id, records)
            return dict(rec)

    def has_applied_deobfuscation(self, program_id: str) -> bool:
        """Return True if at least one non-reverted applied deobfuscation patch is active."""

        with self._lock:
            records = self._load_locked(program_id)
            return any(
                rec.get("action") == "apply_deobfuscation"
                and not rec.get("reverted", False)
                and rec.get("status", "applied") == "applied"
                for rec in records.values()
            )

    def delete_program_detailed(self, program_id: str) -> tuple[list[str], int, list[str]]:
        """Remove all journal and quarantine files for ``program_id``, reporting any failed deletions."""

        removed: list[str] = []
        failed: list[str] = []
        freed = 0
        with self._lock:
            path = self._file_path(program_id)
            if path is None or self._dir is None or not self._dir.is_dir():
                self._memory.pop(program_id, None)
                return removed, freed, failed
            targets = [path, *sorted(self._dir.glob(f"{path.name}.corrupt.*"), key=lambda p: p.name)]
            for cand in targets:
                rel_name = f"patch_journals/{cand.name}"
                try:
                    exists = cand.is_symlink() or cand.exists()
                except OSError:
                    failed.append(rel_name)
                    continue
                if not exists:
                    continue
                try:
                    size = 0 if cand.is_symlink() else cand.stat().st_size
                except OSError:
                    size = 0
                try:
                    cand.unlink(missing_ok=True)
                except OSError:
                    failed.append(rel_name)
                    continue
                removed.append(rel_name)
                freed += size
            if not failed:
                self._memory.pop(program_id, None)
        return removed, freed, failed

    def delete_program(self, program_id: str) -> tuple[list[str], int]:
        """Remove all journal and quarantine files for ``program_id`` (called on program deletion)."""

        removed, freed, _ = self.delete_program_detailed(program_id)
        return removed, freed


def get_patch_journal(workspace: Any | None) -> PatchJournal:
    """Return the shared ``PatchJournal`` instance associated with ``workspace``."""

    journal_dir = resolve_journal_dir(workspace)
    with _GLOBAL_LOCK:
        if journal_dir is not None:
            key = str(journal_dir.resolve())
            existing = _DISK_JOURNALS.get(key)
            if existing is None:
                existing = PatchJournal(journal_dir)
                _DISK_JOURNALS[key] = existing
            return existing

        existing_attr = getattr(workspace, "_patch_journal", None) if workspace is not None else None
        if isinstance(existing_attr, PatchJournal):
            return existing_attr

        ws_key = id(workspace)
        existing_mem = _MEMORY_JOURNALS.get(ws_key)
        if existing_mem is None:
            existing_mem = PatchJournal(None)
            if workspace is not None:
                try:
                    setattr(workspace, "_patch_journal", existing_mem)
                    return existing_mem
                except Exception:
                    pass
            _MEMORY_JOURNALS[ws_key] = existing_mem
        return existing_mem


def delete_program_journal(workspace: Any | None, program_id: str) -> tuple[list[str], int]:
    """Delete persisted and in-memory patch journal state for ``program_id``."""

    return get_patch_journal(workspace).delete_program(program_id)


def delete_program_journal_detailed(workspace: Any | None, program_id: str) -> tuple[list[str], int, list[str]]:
    """Delete persisted and in-memory patch journal state for ``program_id``, reporting failed paths."""

    return get_patch_journal(workspace).delete_program_detailed(program_id)
