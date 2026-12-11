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
_MAX_NAME_BYTES = 255
_FLUSH_BYTES = 1024 * 1024
_DATA_DIRECTORY = "data"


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
    normalized = value.strip().lower()
    if _SHA256.fullmatch(normalized) is None:
        raise FileStoreError("sha256 必须是 64 位十六进制摘要")
    return normalized


def sanitize_name(name: str) -> str:
    """只保留安全的单段文件名：无分隔符、无控制字符、无前导点、不超过 255 字节。"""

    base = re.split(r"[\\/]", name)[-1]
    base = "".join(character for character in base if character.isprintable())
    base = base.strip().lstrip(".").strip()
    encoded = base.encode("utf-8")[:_MAX_NAME_BYTES]
    base = encoded.decode("utf-8", errors="ignore").rstrip()
    return base or "file"


@dataclass(frozen=True, slots=True)
class StoredFile:
    """一个已完成的存储文件；extracted 文件记录它来自哪个压缩包的哪个成员。"""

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
            "file_id": self.file_id,
            "name": self.name,
            "kind": self.kind,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "created_at": self.created_at,
            "format": self.format.to_json(),
            "parent_file_id": self.parent_file_id,
            "member": self.member,
        }

    @property
    def source(self) -> dict[str, object]:
        """客户端可见的来源：提取所得的文件指回压缩包与成员，其余指向自身。"""

        if self.parent_file_id is not None:
            return {"file_id": self.parent_file_id, "member": self.member}
        return {"file_id": self.file_id, "member": None}


@dataclass(frozen=True, slots=True)
class Ticket:
    scope: TicketScope
    file_id: FileId
    expires_at: float
    max_bytes: int | None = None
    expected_sha256: str | None = None
    expected_size: int | None = None


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_json_atomically(path: Path, payload: dict[str, object]) -> None:
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("wb") as stream:
        stream.write(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    _fsync_directory(path.parent)


class _KeyedLockEntry:
    __slots__ = ("lock", "waiters")

    def __init__(self) -> None:
        self.lock = Lock()
        self.waiters = 0


class KeyedLock:
    """按 key 细粒度串行化的引用计数互斥锁；不同 key 完全并行，释放后自动回收无引用条目。

    同时实现无参上下文管理器协议（``with lock:``）以向后兼容既有全局调用方；
    按归档/成员细粒度加锁请使用 ``with lock(key):`` / ``with lock.for_key(key):`` /
    ``with lock.for_keys(keys):``。
    """

    def __init__(self) -> None:
        self._guard = Lock()
        self._entries: dict[Hashable, _KeyedLockEntry] = {}
        self._global_lock = Lock()

    def _acquire_key(self, key: Hashable) -> _KeyedLockEntry:
        with self._guard:
            entry = self._entries.get(key)
            if entry is None:
                entry = _KeyedLockEntry()
                self._entries[key] = entry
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
        unique_keys = sorted(set(keys), key=lambda k: (type(k).__qualname__, repr(k)))
        acquired: list[tuple[Hashable, _KeyedLockEntry]] = []
        try:
            for key in unique_keys:
                entry = self._acquire_key(key)
                acquired.append((key, entry))
            yield
        finally:
            for key, entry in reversed(acquired):
                self._release_key(key, entry)

    def __call__(self, key: Hashable) -> AbstractContextManager[None]:
        return self.for_key(key)

    def __enter__(self) -> bool:
        return self._global_lock.acquire()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._global_lock.release()

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        return self._global_lock.acquire(blocking, timeout)

    def release(self) -> None:
        self._global_lock.release()


class FileStore:
    """`<root>/<file_id>/{data/<name>,meta.json}`；meta.json 存在才表示文件存在。"""

    def __init__(
        self, root: Path, *, pending_ttl_seconds: int = 900, max_pending: int = 256
    ) -> None:
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._inflight: set[str] = set()
        self._lock = Lock()
        # 按 (file_id, member) / 路径细粒度串行化提取，使无关归档/成员的并发提取真正并行；
        # 同时保留无参上下文管理器协议以兼容既有 ``with store.extract_lock:`` 调用方。
        self.extract_lock = KeyedLock()
        self._pending_ttl_seconds = pending_ttl_seconds
        self._max_pending = max_pending
        # 本改动之前存储的文件没有记录格式：首次读取时识别并缓存在内存里，不改写 meta.json。
        self._detected: dict[str, DetectedFormat] = {}
        self._sweep_stale_pending()

    def extract_lock_for(
        self, file_id: str, member: str | None = None
    ) -> AbstractContextManager[None]:
        """返回按 ``(file_id, member)``（或 ``file_id``）划分的细粒度提取锁上下文管理器。"""

        key: tuple[str, str] | str = (file_id, member) if member is not None else file_id
        return self.extract_lock.for_key(key)

    def _sweep_stale_pending(self) -> int:
        """删除超过票据有效期仍未完成的上传槽位，返回仍存活的槽位数。"""

        cutoff = time.time() - self._pending_ttl_seconds
        alive = 0
        for directory in self.root.iterdir():
            if directory.name.startswith(".deleting-"):
                shutil.rmtree(directory, ignore_errors=True)
                continue
            pending = directory / "pending.json"
            if (directory / "meta.json").exists() or not pending.exists():
                continue
            with self._lock:
                if directory.name in self._inflight:
                    alive += 1
                    continue
            try:
                stale = pending.stat().st_mtime < cutoff
            except FileNotFoundError:
                continue
            if stale:
                shutil.rmtree(directory, ignore_errors=True)
            else:
                alive += 1
        return alive

    def _directory(self, file_id: str) -> Path:
        return self.root / parse_file_id(file_id)

    def resolve_file_id(self, file_id: str) -> FileId:
        """解析完整 32 位 file_id 或 >=8 位小写十六进制无歧义前缀。"""

        if not isinstance(file_id, str):
            raise InvalidFileIdError("file_id 必须是 32 位小写十六进制标识")
        if _FILE_ID.fullmatch(file_id) is not None:
            return FileId(file_id)
        if _FILE_ID_PREFIX.fullmatch(file_id) is None:
            raise InvalidFileIdError("file_id 必须是 32 位小写十六进制标识")
        matches: list[str] = []
        try:
            entries = list(self.root.iterdir())
        except FileNotFoundError:
            entries = []
        for entry in entries:
            name = entry.name
            if (
                _FILE_ID.fullmatch(name) is None
                or not name.startswith(file_id)
                or not entry.is_dir()
            ):
                continue
            if (entry / "meta.json").is_file() or (entry / "pending.json").is_file():
                matches.append(name)
        matches.sort()
        if len(matches) == 1:
            return FileId(matches[0])
        if len(matches) > 1:
            value = file_id
            shown = _format_ambiguous_hex(matches, file_id)
            raise FileStoreError(
                f"file_id 前缀 {value!r} 存在歧义，匹配到多个文件：{shown}；"
                "请提供更长的前缀或完整 32 位 file_id"
            )
        raise FileNotFoundInStoreError("文件不存在")

    def blob_path(self, file_id: str) -> Path:
        """字节所在路径，保留净化后的原文件名；待上传槽位返回其将来的路径。"""

        directory = self.root / self.resolve_file_id(file_id)
        for record in ("meta.json", "pending.json"):
            try:
                name = json.loads((directory / record).read_text(encoding="utf-8"))["name"]
            except (FileNotFoundError, NotADirectoryError):
                continue
            return directory / _DATA_DIRECTORY / sanitize_name(name)
        raise FileNotFoundInStoreError("文件不存在")

    def reserve_upload(self, name: str) -> FileId:
        if self._sweep_stale_pending() >= self._max_pending:
            raise FileStoreError(
                f"待上传槽位已达上限 {self._max_pending}；请先完成或删除未完成的上传"
            )
        file_id = FileId(uuid4().hex)
        directory = self.root / file_id
        directory.mkdir(mode=0o700)
        _write_json_atomically(directory / "pending.json", {"name": sanitize_name(name)})
        return file_id

    def get(self, file_id: str) -> StoredFile:
        resolved = self.resolve_file_id(file_id)
        meta = self.root / resolved / "meta.json"
        try:
            raw = json.loads(meta.read_text(encoding="utf-8"))
        except (FileNotFoundError, NotADirectoryError) as error:
            raise FileNotFoundInStoreError("文件不存在或上传尚未完成") from error
        detected = DetectedFormat.from_json(raw.pop("format", None))
        if detected is None:
            detected = self._detect_once(resolved)
        return StoredFile(**raw, format=detected)

    def _detect_once(self, file_id: str) -> DetectedFormat:
        with self._lock:
            cached = self._detected.get(file_id)
        if cached is None:
            cached = detect_path(self.blob_path(file_id))
            with self._lock:
                self._detected[file_id] = cached
        return cached

    def list(self) -> list[StoredFile]:
        """已完成的文件，按创建时间从新到旧；忽略待上传槽位与非法目录。"""

        found: list[StoredFile] = []
        for entry in self.root.iterdir():
            try:
                found.append(self.get(entry.name))
            except FileStoreError:
                continue
        return sorted(found, key=lambda item: (item.created_at, item.file_id), reverse=True)

    async def write_upload(
        self,
        file_id: str,
        chunks: AsyncIterable[bytes],
        *,
        max_bytes: int,
        expected_sha256: str | None = None,
        expected_size: int | None = None,
        deadline: float | None = None,
        clock: Callable[[], float] = time.time,
    ) -> StoredFile:
        directory = self._directory(file_id)
        with self._lock:
            if not directory.is_dir():
                raise FileNotFoundInStoreError("上传槽位不存在")
            if (directory / "meta.json").exists() or file_id in self._inflight:
                raise FileConflictError("该上传槽位已被使用")
            self._inflight.add(file_id)
        partial = directory / "blob.partial"
        try:
            name = json.loads((directory / "pending.json").read_text(encoding="utf-8"))["name"]
            digest = sha256()
            total = 0
            pending = bytearray()
            stream = await asyncio.to_thread(partial.open, "wb")
            try:

                def flush(buffer: bytes) -> None:
                    digest.update(buffer)
                    stream.write(buffer)

                async for chunk in chunks:
                    if deadline is not None and clock() > deadline:
                        raise TicketError("上传票据已在传输过程中过期")
                    total += len(chunk)
                    if total > max_bytes:
                        raise UploadTooLargeError(f"上传超过上限 {max_bytes} 字节")
                    pending += chunk
                    if len(pending) >= _FLUSH_BYTES:
                        await asyncio.to_thread(flush, bytes(pending))
                        pending.clear()
                if pending:
                    await asyncio.to_thread(flush, bytes(pending))
                if expected_size is not None and total != expected_size:
                    raise UploadIntegrityError("上传大小与声明不一致")
                actual = digest.hexdigest()
                if expected_sha256 is not None and not hmac.compare_digest(actual, expected_sha256):
                    raise UploadIntegrityError("上传 sha256 与声明不一致")
                await asyncio.to_thread(self._sync, stream)
            finally:
                await asyncio.to_thread(stream.close)
            stored = StoredFile(
                file_id=FileId(file_id),
                name=name,
                kind="upload",
                size_bytes=total,
                sha256=actual,
                created_at=_now_iso(),
                format=await asyncio.to_thread(detect_path, partial),
            )
            await asyncio.to_thread(self._publish, directory, stored)
            return stored
        except BaseException:
            partial.unlink(missing_ok=True)
            raise
        finally:
            with self._lock:
                self._inflight.discard(file_id)

    @staticmethod
    def _sync(stream: BinaryIO) -> None:
        stream.flush()
        os.fsync(stream.fileno())

    @staticmethod
    def _publish(directory: Path, stored: StoredFile) -> None:
        data = directory / _DATA_DIRECTORY
        data.mkdir(mode=0o700, exist_ok=True)
        os.replace(directory / "blob.partial", data / stored.name)
        _fsync_directory(data)
        _write_json_atomically(directory / "meta.json", stored.to_json())
        (directory / "pending.json").unlink(missing_ok=True)

    def add_export(
        self,
        name: str,
        writer: Callable[[BinaryIO], None],
        *,
        kind: FileKind = "export",
        parent_file_id: FileId | None = None,
        member: str | None = None,
    ) -> StoredFile:
        file_id = FileId(uuid4().hex)
        directory = self.root / file_id
        directory.mkdir(mode=0o700)
        try:
            digest = sha256()
            partial = directory / "blob.partial"
            with partial.open("wb") as stream:
                writer(_HashingWriter(stream, digest))
                stream.flush()
                os.fsync(stream.fileno())
            size = partial.stat().st_size
            stored = StoredFile(
                file_id=file_id,
                name=sanitize_name(name),
                kind=kind,
                size_bytes=size,
                sha256=digest.hexdigest(),
                created_at=_now_iso(),
                format=detect_path(partial),
                parent_file_id=parent_file_id,
                member=member,
            )
            self._publish(directory, stored)
        except BaseException:
            shutil.rmtree(directory, ignore_errors=True)
            raise
        return stored

    def link_beside(self, base_id: str, sibling_id: str) -> str:
        """把 sibling 以原文件名链接进 base 的 data 目录，使 base 旁边有完整的兄弟文件集；幂等。

        用相对符号链接：兄弟被删除后链接悬空，调用方按“不存在”处理。返回链接文件名。
        """

        self.get(base_id)
        self.get(sibling_id)
        base_blob, sibling_blob = self.blob_path(base_id), self.blob_path(sibling_id)
        link = base_blob.parent / sibling_blob.name
        if link == base_blob:
            raise FileStoreError("不能把文件链接到自身旁边")
        target = os.path.relpath(sibling_blob, base_blob.parent)
        if link.is_symlink():
            if os.readlink(link) == target:
                return link.name
            link.unlink()
        elif link.exists():
            raise FileStoreError(f"{link.name} 已作为独立文件存在于基础文件旁")
        os.symlink(target, link)
        return link.name

    def find_extracted(self, parent_file_id: str, member: str) -> StoredFile | None:
        """该压缩包成员此前提取出的文件；用来让重复提取返回同一个文件。"""

        try:
            resolved_parent = self.resolve_file_id(parent_file_id)
        except FileNotFoundInStoreError:
            return None
        return next(
            (
                item
                for item in self.list()
                if item.parent_file_id == resolved_parent and item.member == member
            ),
            None,
        )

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
    def __init__(self, stream: BinaryIO, digest: Any) -> None:
        self._stream = stream
        self._digest = digest

    def write(self, data: bytes) -> int:
        self._digest.update(data)
        return self._stream.write(data)


class TransferTickets:
    """内存票据表：只保存 token 的 sha256；票据在有效期内可重试。"""

    def __init__(self, *, ttl_seconds: int, clock: Callable[[], float] = time.time) -> None:
        self.ttl_seconds = ttl_seconds
        self.clock = clock
        self._entries: dict[str, Ticket] = {}
        self._lock = Lock()

    @staticmethod
    def _key(token: str) -> str:
        return sha256(token.encode("utf-8")).hexdigest()

    def _prune(self, now: float) -> None:
        for key in [key for key, ticket in self._entries.items() if ticket.expires_at <= now]:
            del self._entries[key]

    def issue(
        self,
        scope: TicketScope,
        file_id: str,
        *,
        max_bytes: int | None = None,
        expected_sha256: str | None = None,
        expected_size: int | None = None,
    ) -> tuple[str, Ticket]:
        token = secrets.token_urlsafe(32)
        now = self.clock()
        ticket = Ticket(
            scope=scope,
            file_id=parse_file_id(file_id),
            expires_at=now + self.ttl_seconds,
            max_bytes=max_bytes,
            expected_sha256=expected_sha256,
            expected_size=expected_size,
        )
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
    """传输功能的全部协作对象；传给 HTTP 路由与 MCP 工具。"""

    store: FileStore
    tickets: TransferTickets
    public_url: str
    max_upload_bytes: int
