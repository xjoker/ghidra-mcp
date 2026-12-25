"""文件存储与短期传输票据；字节只经普通 HTTP，不经 MCP。"""
from __future__ import annotations
import asyncio
from collections.abc import AsyncIterable, Callable, Hashable, Iterable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import shutil
from threading import Lock
import time
from typing import Any, BinaryIO, Literal, NewType
from uuid import uuid4
from .formats import DetectedFormat, detect_path

FileId = NewType("FileId", str)
FileKind = Literal["upload", "export", "extracted"]
TicketScope = Literal["upload", "download"]
_FILE_ID = re.compile(r"[0-9a-f]{32}")
_FILE_ID_PREFIX = re.compile(r"[0-9a-f]{8,31}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_MAX_NAME_BYTES, _FLUSH_BYTES, _DATA_DIRECTORY, _STORE_ID_FILE = 255, 1024 * 1024, "data", ".store_id"

class FileStoreError(ValueError):
    """文件存储操作违反公开契约。"""
class InvalidFileIdError(FileStoreError):
    """file_id 不是服务生成的 32 位小写十六进制标识。"""
class FileNotFoundInStoreError(FileStoreError):
    """文件不存在，或上传尚未完成。"""
class FileConflictError(FileStoreError):
    """上传槽位已被填充或正在被另一个请求写入。"""
class UploadTooLargeError(FileStoreError):
    """上传字节数超过票据允许的上限。"""
class UploadIntegrityError(FileStoreError):
    """上传的大小或 sha256 与声明不一致。"""
class TicketError(PermissionError):
    """票据未知、过期、作用域或文件不匹配；对外不区分原因。"""
def _format_ambiguous_hex(matches: list[str], prefix: str) -> str:
    shown_len = min(32, max(12, len(prefix) + 4))
    shown = [m[:shown_len] for m in matches[:10]]
    if len(matches) > 10:
        shown.append(f"... 共 {len(matches)} 项")
    return ", ".join(shown)
def parse_file_id(value: str) -> FileId:
    if not isinstance(value, str) or _FILE_ID.fullmatch(value) is None:
        raise InvalidFileIdError("file_id 必须是 32 位小写十六进制标识")
    return FileId(value)
def parse_sha256(value: str) -> str:
    norm = value.strip().lower()
    if _SHA256.fullmatch(norm) is None:
        raise FileStoreError("sha256 必须是 64 位十六进制摘要")
    return norm
def sanitize_name(name: str) -> str:
    base = "".join(c for c in re.split(r"[\\/]", name)[-1] if c.isprintable()).strip().lstrip(".").strip()
    return base.encode("utf-8")[:_MAX_NAME_BYTES].decode("utf-8", errors="ignore").rstrip() or "file"

@dataclass(frozen=True, slots=True)
class StoredFile:
    file_id: FileId
    name: str
    kind: FileKind
    size_bytes: int
    sha256: str
    created_at: str
    format: DetectedFormat
    parent_file_id: FileId | None = None
    member: str | None = None
    def to_json(self) -> dict[str, object]:
        return {
            "file_id": self.file_id, "name": self.name, "kind": self.kind, "size_bytes": self.size_bytes,
            "sha256": self.sha256, "created_at": self.created_at, "format": self.format.to_json(),
            "parent_file_id": self.parent_file_id, "member": self.member,
        }
    @property
    def source(self) -> dict[str, object]:
        return {"file_id": self.parent_file_id, "member": self.member} if self.parent_file_id is not None else {"file_id": self.file_id, "member": None}

@dataclass(frozen=True, slots=True)
class Ticket:
    scope: TicketScope
    file_id: FileId
    expires_at: float
    max_bytes: int | None = None
    expected_sha256: str | None = None
    expected_size: int | None = None
def _now_iso() -> str: return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
def _chmod_best_effort(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass
def _fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
def _write_json_atomically(path: Path, payload: dict[str, object]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("wb") as stream:
        stream.write(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(tmp, path)
    _fsync_directory(path.parent)

class _KeyedLockEntry:
    __slots__ = ("lock", "waiters")
    def __init__(self) -> None: self.lock, self.waiters = Lock(), 0

class KeyedLock:
    """按 key 细粒度串行化的引用计数互斥锁；兼容无参 ``with lock:``。"""
    def __init__(self) -> None: self._guard, self._entries, self._global_lock = Lock(), {}, Lock()
    def _acquire_key(self, key: Hashable) -> _KeyedLockEntry:
        with self._guard:
            entry = self._entries.setdefault(key, _KeyedLockEntry())
            entry.waiters += 1
        entry.lock.acquire()
        return entry
    def _release_key(self, key: Hashable, entry: _KeyedLockEntry) -> None:
        with self._guard:
            entry.lock.release()
            entry.waiters -= 1
            if entry.waiters == 0 and self._entries.get(key) is entry:
                del self._entries[key]
    @contextmanager
    def for_key(self, key: Hashable) -> Iterator[None]:
        entry = self._acquire_key(key)
        try:
            yield
        finally:
            self._release_key(key, entry)
    @contextmanager
    def for_keys(self, keys: Iterable[Hashable]) -> Iterator[None]:
        acquired: list[tuple[Hashable, _KeyedLockEntry]] = []
        try:
            for key in sorted(set(keys), key=lambda k: (type(k).__qualname__, repr(k))):
                acquired.append((key, self._acquire_key(key)))
            yield
        finally:
            for key, entry in reversed(acquired):
                self._release_key(key, entry)
    def __call__(self, key: Hashable) -> AbstractContextManager[None]: return self.for_key(key)
    def __enter__(self) -> bool: return self._global_lock.acquire()
    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None: self._global_lock.release()
    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool: return self._global_lock.acquire(blocking, timeout)
    def release(self) -> None: self._global_lock.release()

@dataclass(slots=True)
class _InflightUpload:
    started_at: float
    deadline: float
    clock: Callable[[], float]
    aborted: bool = False
    cancel_cb: Callable[[], None] | None = None


class FileStore:
    """`<root>/<file_id>/{data/<name>,meta.json}`；meta.json 存在才表示文件存在。"""
    def __init__(self, root: Path, *, pending_ttl_seconds: int = 900, max_pending: int = 256) -> None:
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o755)
        _chmod_best_effort(self.root, 0o755)
        self.store_id: str = self._ensure_store_id()
        self._inflight: dict[str, _InflightUpload] = {}
        self._lock, self.extract_lock = Lock(), KeyedLock()
        self._pending_ttl_seconds, self._max_pending, self._detected = pending_ttl_seconds, max_pending, {}
        self._sweep_stale_pending()
    def _ensure_store_id(self) -> str:
        sentinel = self.root / _STORE_ID_FILE
        if sentinel.is_file():
            try:
                existing = sentinel.read_text(encoding="utf-8").strip()
            except OSError:
                existing = ""
            if existing:
                _chmod_best_effort(sentinel, 0o644)
                return existing
        sid = uuid4().hex
        try:
            fd = os.open(sentinel, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        except FileExistsError:
            try:
                existing = sentinel.read_text(encoding="utf-8").strip()
            except OSError:
                existing = ""
            if existing:
                _chmod_best_effort(sentinel, 0o644)
                return existing
            tmp = self.root / f"{_STORE_ID_FILE}.{uuid4().hex}.tmp"
            try:
                with tmp.open("wb") as stream:
                    stream.write(f"{sid}\n".encode("utf-8"))
                    stream.flush()
                    os.fsync(stream.fileno())
                _chmod_best_effort(tmp, 0o644)
                os.replace(tmp, sentinel)
                _chmod_best_effort(sentinel, 0o644)
                _fsync_directory(self.root)
            finally:
                tmp.unlink(missing_ok=True)
            return sid
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(f"{sid}\n".encode("utf-8"))
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException:
            sentinel.unlink(missing_ok=True)
            raise
        _chmod_best_effort(sentinel, 0o644)
        _fsync_directory(self.root)
        return sid
    def extract_lock_for(self, file_id: str, member: str | None = None) -> AbstractContextManager[None]:
        return self.extract_lock.for_key((file_id, member) if member is not None else file_id)
    def _sweep_stale_pending(self, *, now: float | None = None) -> int:
        now_ts = time.time() if now is None else float(now)
        cutoff, alive = now_ts - self._pending_ttl_seconds, 0
        to_remove: list[Path] = []
        try:
            entries = list(self.root.iterdir())
        except FileNotFoundError:
            return 0
        for d in entries:
            if d.name.startswith(".deleting-"):
                to_remove.append(d)
                continue
            if not d.is_dir():
                continue
            cancel_fn: Callable[[], None] | None = None
            with self._lock:
                if not d.is_dir():
                    continue
                pending = d / "pending.json"
                if (d / "meta.json").exists():
                    continue
                inf = self._inflight.get(d.name)
                if inf is not None:
                    inf_now = now_ts if now is not None else inf.clock()
                    if inf_now <= inf.deadline:
                        alive += 1
                        continue
                    inf.aborted = True
                    cancel_fn = inf.cancel_cb
                    self._inflight.pop(d.name, None)
                    stale = True
                else:
                    if not pending.exists():
                        continue
                    try:
                        st_mtime = pending.stat().st_mtime
                    except FileNotFoundError:
                        continue
                    stale = st_mtime < cutoff
                if not stale:
                    alive += 1
                    continue
                tombstone = self.root / f".deleting-{d.name}-{uuid4().hex}"
                try:
                    d.rename(tombstone)
                except FileNotFoundError:
                    continue
                self._detected.pop(d.name, None)
                to_remove.append(tombstone)
            if cancel_fn is not None:
                try:
                    cancel_fn()
                except Exception:
                    pass
        for tombstone in to_remove:
            shutil.rmtree(tombstone, ignore_errors=True)
        return alive
    def _directory(self, file_id: str) -> Path: return self.root / parse_file_id(file_id)
    def resolve_file_id(self, file_id: str) -> FileId:
        if not isinstance(file_id, str):
            raise InvalidFileIdError("file_id 必须是 32 位小写十六进制标识")
        if _FILE_ID.fullmatch(file_id) is not None:
            return FileId(file_id)
        if _FILE_ID_PREFIX.fullmatch(file_id) is None:
            raise InvalidFileIdError("file_id 必须是 32 位小写十六进制标识")
        try:
            entries = list(self.root.iterdir())
        except FileNotFoundError:
            entries = []
        matches = sorted(e.name for e in entries if _FILE_ID.fullmatch(e.name) and e.name.startswith(file_id) and e.is_dir() and ((e / "meta.json").is_file() or (e / "pending.json").is_file()))
        if len(matches) == 1:
            return FileId(matches[0])
        if len(matches) > 1:
            value, shown = file_id, _format_ambiguous_hex(matches, file_id)
            raise FileStoreError(f"file_id 前缀 {value!r} 存在歧义，匹配到多个文件：{shown}；请提供更长的前缀或完整 32 位 file_id")
        raise FileNotFoundInStoreError("文件不存在")
    def blob_path(self, file_id: str) -> Path:
        directory = self.root / self.resolve_file_id(file_id)
        for rec in ("meta.json", "pending.json"):
            try:
                return directory / _DATA_DIRECTORY / sanitize_name(json.loads((directory / rec).read_text(encoding="utf-8"))["name"])
            except (FileNotFoundError, NotADirectoryError):
                continue
        raise FileNotFoundInStoreError("文件不存在")
    def reserve_upload(self, name: str) -> FileId:
        if self._sweep_stale_pending() >= self._max_pending:
            raise FileStoreError(f"待上传槽位已达上限 {self._max_pending}；请先完成或删除未完成的上传")
        file_id = FileId(uuid4().hex)
        directory = self.root / file_id
        directory.mkdir(mode=0o755)
        _chmod_best_effort(directory, 0o755)
        _write_json_atomically(directory / "pending.json", {"name": sanitize_name(name)})
        return file_id
    def get(self, file_id: str) -> StoredFile:
        resolved = self.resolve_file_id(file_id)
        try:
            raw = json.loads((self.root / resolved / "meta.json").read_text(encoding="utf-8"))
        except (FileNotFoundError, NotADirectoryError) as err:
            raise FileNotFoundInStoreError("文件不存在或上传尚未完成") from err
        fmt = DetectedFormat.from_json(raw.pop("format", None)) or self._detect_once(resolved)
        return StoredFile(**raw, format=fmt)
    def _detect_once(self, file_id: str) -> DetectedFormat:
        with self._lock:
            cached = self._detected.get(file_id)
        if cached is None:
            cached = detect_path(self.blob_path(file_id))
            with self._lock:
                self._detected[file_id] = cached
        return cached
    def list(self) -> list[StoredFile]:
        found: list[StoredFile] = []
        for entry in self.root.iterdir():
            if entry.name.startswith("."):
                continue
            try:
                found.append(self.get(entry.name))
            except FileStoreError:
                continue
        return sorted(found, key=lambda i: (i.created_at, i.file_id), reverse=True)
    async def write_upload(
        self, file_id: str, chunks: AsyncIterable[bytes], *, max_bytes: int,
        expected_sha256: str | None = None, expected_size: int | None = None,
        deadline: float | None = None, clock: Callable[[], float] = time.time,
    ) -> StoredFile:
        now = clock()
        if deadline is not None and now > deadline:
            raise TicketError("上传票据已在传输过程中过期")
        eff_deadline = deadline if deadline is not None else (now + self._pending_ttl_seconds)
        directory = self._directory(file_id)
        with self._lock:
            if not directory.is_dir():
                raise FileNotFoundInStoreError("上传槽位不存在")
            if (directory / "meta.json").exists() or file_id in self._inflight:
                raise FileConflictError("该上传槽位已被使用")
            inf = _InflightUpload(started_at=now, deadline=eff_deadline, clock=clock)
            self._inflight[file_id] = inf
        partial = directory / "blob.partial"
        try:
            name = json.loads((directory / "pending.json").read_text(encoding="utf-8"))["name"]
            digest, total, pending = sha256(), 0, bytearray()
            stream = await asyncio.to_thread(partial.open, "wb")
            try:
                def _flush(buf: bytes) -> None:
                    digest.update(buf)
                    stream.write(buf)

                def _check_alive() -> float:
                    with self._lock:
                        if inf.aborted or self._inflight.get(file_id) is not inf:
                            raise TicketError("上传票据已在传输过程中过期")
                    rem_s = eff_deadline - clock()
                    if rem_s < 0 or (deadline is not None and clock() > deadline):
                        raise TicketError("上传票据已在传输过程中过期")
                    return rem_s

                aiter = chunks.__aiter__()
                while True:
                    rem = _check_alive()
                    next_task = asyncio.ensure_future(aiter.__anext__())
                    with self._lock:
                        if inf.aborted or self._inflight.get(file_id) is not inf:
                            next_task.cancel()
                            raise TicketError("上传票据已在传输过程中过期")
                        inf.cancel_cb = next_task.cancel
                    try:
                        chunk = await asyncio.wait_for(next_task, timeout=max(0.001, rem))
                    except StopAsyncIteration:
                        break
                    except (TimeoutError, asyncio.CancelledError) as exc:
                        with self._lock:
                            was_aborted = inf.aborted
                        if was_aborted or isinstance(exc, TimeoutError) or clock() > eff_deadline:
                            raise TicketError("上传票据已在传输过程中过期") from exc
                        raise
                    finally:
                        with self._lock:
                            inf.cancel_cb = None
                    _check_alive()
                    total += len(chunk)
                    if total > max_bytes:
                        raise UploadTooLargeError(f"上传超过上限 {max_bytes} 字节")
                    pending += chunk
                    if len(pending) >= _FLUSH_BYTES:
                        await asyncio.to_thread(_flush, bytes(pending))
                        pending.clear()
                _check_alive()
                if pending:
                    await asyncio.to_thread(_flush, bytes(pending))
                if expected_size is not None and total != expected_size:
                    raise UploadIntegrityError("上传大小与声明不一致")
                actual = digest.hexdigest()
                if expected_sha256 is not None and not hmac.compare_digest(actual, expected_sha256):
                    raise UploadIntegrityError("上传 sha256 与声明不一致")
                await asyncio.to_thread(self._sync, stream)
            finally:
                await asyncio.to_thread(stream.close)
            stored = StoredFile(FileId(file_id), name, "upload", total, actual, _now_iso(), await asyncio.to_thread(detect_path, partial))
            with self._lock:
                if inf.aborted or self._inflight.get(file_id) is not inf or not directory.is_dir():
                    raise TicketError("上传票据已在传输过程中过期")
            await asyncio.to_thread(self._publish, directory, stored)
            return stored
        except BaseException:
            partial.unlink(missing_ok=True)
            raise
        finally:
            with self._lock:
                if self._inflight.get(file_id) is inf:
                    self._inflight.pop(file_id, None)
    @staticmethod
    def _sync(stream: BinaryIO) -> None:
        stream.flush()
        os.fsync(stream.fileno())
    @staticmethod
    def _publish(directory: Path, stored: StoredFile) -> None:
        data = directory / _DATA_DIRECTORY
        data.mkdir(mode=0o755, exist_ok=True)
        _chmod_best_effort(data, 0o755)
        blob = data / stored.name
        os.replace(directory / "blob.partial", blob)
        _chmod_best_effort(blob, 0o644)
        _fsync_directory(data)
        meta = directory / "meta.json"
        _write_json_atomically(meta, stored.to_json())
        _chmod_best_effort(meta, 0o644)
        (directory / "pending.json").unlink(missing_ok=True)
    def add_export(
        self, name: str, writer: Callable[[BinaryIO], None], *,
        kind: FileKind = "export", parent_file_id: FileId | None = None, member: str | None = None,
    ) -> StoredFile:
        file_id = FileId(uuid4().hex)
        directory = self.root / file_id
        directory.mkdir(mode=0o755)
        _chmod_best_effort(directory, 0o755)
        try:
            digest, partial = sha256(), directory / "blob.partial"
            with partial.open("wb") as stream:
                writer(_HashingWriter(stream, digest))
                self._sync(stream)
            stored = StoredFile(file_id, sanitize_name(name), kind, partial.stat().st_size, digest.hexdigest(), _now_iso(), detect_path(partial), parent_file_id, member)
            self._publish(directory, stored)
            return stored
        except BaseException:
            shutil.rmtree(directory, ignore_errors=True)
            raise
    def link_beside(self, base_id: str, sibling_id: str) -> str:
        self.get(base_id)
        self.get(sibling_id)
        base_blob, sib_blob = self.blob_path(base_id), self.blob_path(sibling_id)
        link = base_blob.parent / sib_blob.name
        if link == base_blob:
            raise FileStoreError("不能把文件链接到自身旁边")
        target = os.path.relpath(sib_blob, base_blob.parent)
        if link.is_symlink():
            if os.readlink(link) == target:
                return link.name
            link.unlink()
        elif link.exists():
            raise FileStoreError(f"{link.name} 已作为独立文件存在于基础文件旁")
        os.symlink(target, link)
        return link.name
    def find_extracted(self, parent_file_id: str, member: str) -> StoredFile | None:
        try:
            parent = self.resolve_file_id(parent_file_id)
        except FileNotFoundInStoreError:
            return None
        return next((i for i in self.list() if i.parent_file_id == parent and i.member == member), None)
    def delete(self, file_id: str) -> None:
        resolved = self.resolve_file_id(file_id)
        directory = self.root / resolved
        if not directory.is_dir():
            raise FileNotFoundInStoreError("文件不存在")
        tombstone = self.root / f".deleting-{directory.name}-{uuid4().hex}"
        with self._lock:
            if resolved in self._inflight:
                raise FileConflictError("文件正在上传")
            directory.rename(tombstone)
            self._detected.pop(resolved, None)
        shutil.rmtree(tombstone)

class _HashingWriter:
    def __init__(self, stream: BinaryIO, digest: Any) -> None: self._stream, self._digest = stream, digest
    def write(self, data: bytes) -> int:
        self._digest.update(data)
        return self._stream.write(data)

class TransferTickets:
    def __init__(self, *, ttl_seconds: int, clock: Callable[[], float] = time.time) -> None:
        self.ttl_seconds, self.clock, self._entries, self._lock = ttl_seconds, clock, {}, Lock()
    @staticmethod
    def _key(token: str) -> str: return sha256(token.encode("utf-8")).hexdigest()
    def _prune(self, now: float) -> None:
        for k in [k for k, t in self._entries.items() if t.expires_at <= now]:
            del self._entries[k]
    def issue(self, scope: TicketScope, file_id: str, *, max_bytes: int | None = None, expected_sha256: str | None = None, expected_size: int | None = None) -> tuple[str, Ticket]:
        token, now = secrets.token_urlsafe(32), self.clock()
        ticket = Ticket(scope, parse_file_id(file_id), now + self.ttl_seconds, max_bytes, expected_sha256, expected_size)
        with self._lock:
            self._prune(now)
            self._entries[self._key(token)] = ticket
        return token, ticket
    def resolve(self, token: str, scope: TicketScope, file_id: str) -> Ticket:
        with self._lock:
            self._prune(self.clock())
            ticket = self._entries.get(self._key(token))
        if ticket is None or ticket.scope != scope or ticket.file_id != file_id:
            raise TicketError("票据无效或已过期")
        return ticket

@dataclass(frozen=True, slots=True)
class FileTransfer:
    store: FileStore
    tickets: TransferTickets
    public_url: str
    max_upload_bytes: int
