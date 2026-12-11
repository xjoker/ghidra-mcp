"""Persistent, thread-safe, reversible patch journal for concurrent-safe write-back.

Stores per-program operation logs under ``<workspace_storage>/patch_journals/<program_id>.json``
using atomic writes (temp file + fsync + ``os.replace``), with an automatic in-memory fallback
when the workspace does not expose a storage directory (e.g., lightweight unit test mocks).
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import threading
from typing import Any
import uuid

_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")
_GLOBAL_LOCK = threading.RLock()
_DISK_JOURNALS: dict[str, PatchJournal] = {}
_MEMORY_JOURNALS: dict[int, PatchJournal] = {}


def _sanitize_program_id(program_id: str) -> str:
    cleaned = _SAFE_ID_RE.sub("_", str(program_id).strip())
    return cleaned or "unknown"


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

    def _load_locked(self, program_id: str) -> dict[str, dict[str, Any]]:
        path = self._file_path(program_id)
        if path is None:
            return self._memory.setdefault(program_id, {})
        if not path.is_file():
            return {}
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        if not isinstance(raw, dict):
            return {}
        records = raw.get("operations")
        if isinstance(records, dict):
            return {
                str(k): dict(v)
                for k, v in records.items()
                if isinstance(v, dict)
            }
        # Support flat dict keyed directly by op_id if present.
        return {
            str(k): dict(v)
            for k, v in raw.items()
            if isinstance(v, dict) and "op_id" in v
        }

    def _save_locked(self, program_id: str, records: dict[str, dict[str, Any]]) -> None:
        path = self._file_path(program_id)
        if path is None:
            self._memory[program_id] = records
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "program_id": program_id,
            "operations": records,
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
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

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
    ) -> dict[str, Any]:
        """Persist a new applied patch operation and return the stored record."""

        resolved_op_id = op_id or uuid.uuid4().hex
        record: dict[str, Any] = {
            "op_id": resolved_op_id,
            "action": str(action),
            "plan_hash": str(plan_hash),
            "created_at": _utc_now_iso(),
            "generation_before": int(generation_before),
            "generation_after": int(generation_after),
            "added_refs": [dict(item) for item in (added_refs or [])],
            "memory_patches": [dict(item) for item in (memory_patches or [])],
            "renamed_symbols": [dict(item) for item in (renamed_symbols or [])],
            "reverted": False,
        }
        with self._lock:
            records = self._load_locked(program_id)
            records[resolved_op_id] = record
            self._save_locked(program_id, records)
        return dict(record)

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
        items.sort(key=lambda r: (str(r.get("created_at") or ""), str(r.get("op_id") or "")))
        return items

    def find_applied_by_plan_hash(
        self, program_id: str, plan_hash: str
    ) -> dict[str, Any] | None:
        """Return an active (non-reverted) operation matching ``plan_hash``, if any."""

        if not plan_hash:
            return None
        with self._lock:
            records = self._load_locked(program_id)
            for rec in records.values():
                if rec.get("plan_hash") == plan_hash and not rec.get("reverted", False):
                    return dict(rec)
        return None

    def mark_reverted(self, program_id: str, op_id: str) -> dict[str, Any] | None:
        """Mark ``op_id`` as reverted and persist the updated journal."""

        with self._lock:
            records = self._load_locked(program_id)
            rec = records.get(op_id)
            if rec is None:
                return None
            rec = dict(rec)
            rec["reverted"] = True
            rec["reverted_at"] = _utc_now_iso()
            records[op_id] = rec
            self._save_locked(program_id, records)
            return dict(rec)

    def has_applied_deobfuscation(self, program_id: str) -> bool:
        """Return True if at least one non-reverted deobfuscation patch is active."""

        with self._lock:
            records = self._load_locked(program_id)
            return any(
                rec.get("action") == "apply_deobfuscation" and not rec.get("reverted", False)
                for rec in records.values()
            )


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
