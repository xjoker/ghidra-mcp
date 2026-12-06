"""IPA 解析：纯 Python，不依赖 JVM；只读 zip 成员，Mach-O 头部按需流式读取。"""

from __future__ import annotations

from collections.abc import Callable
from datetime import date, datetime
from pathlib import Path, PurePosixPath
import plistlib
import re
from typing import Any, BinaryIO
import zipfile

from . import macho
from .files import FileStore, StoredFile, sanitize_name

MAX_ZIP_MEMBERS = 200_000
MAX_EXTRACT_PATHS = 32
_MAX_COMPONENTS = 2000
_MAX_PLIST_BYTES = 8 * 1024 * 1024
_MIN_MACHO_BYTES = 32
_COPY_CHUNK = 1024 * 1024
_APP_DIR = re.compile(r"Payload/[^/]+\.app/")
_BUNDLE_SUFFIXES = (".app", ".appex", ".framework")
_THIN_MAGICS = {b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"}
_FAT_MAGICS = {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"}
_DEVICE_FAMILIES = {1: "iPhone", 2: "iPad", 3: "Apple TV", 4: "Apple Watch", 7: "Apple Vision"}
_ENTITLEMENT_CHARS = 200_000


class IpaError(ValueError):
    """输入不是可解析的 IPA，或超出资源上限。"""


def _open_zip(path: Path) -> zipfile.ZipFile:
    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as error:
        raise IpaError("文件不是有效的 zip/IPA 压缩包") from error
    if len(archive.infolist()) > MAX_ZIP_MEMBERS:
        archive.close()
        raise IpaError(f"压缩包成员数超过上限 {MAX_ZIP_MEMBERS}")
    return archive


def _app_dir(names: list[str]) -> str:
    """主 .app 目录，如 `Payload/X.app`；优先选自带 Info.plist 的那个。"""

    candidates = sorted({match.group(0)[:-1] for name in names if (match := _APP_DIR.match(name))})
    for candidate in candidates:
        if f"{candidate}/Info.plist" in names:
            return candidate
    if candidates:
        raise IpaError(f"{candidates[0]} 缺少 Info.plist")
    raise IpaError("压缩包内没有 Payload/*.app/；这不是 IPA")


def _read_member(archive: zipfile.ZipFile, name: str, limit: int) -> bytes:
    info = archive.getinfo(name)
    if info.file_size > limit:
        raise IpaError(f"{name} 解压后 {info.file_size} 字节，超过读取上限 {limit}")
    try:
        with archive.open(info) as stream:
            data = stream.read(limit + 1)
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError) as error:
        raise IpaError(f"无法读取 {name}：{type(error).__name__}") from error
    if len(data) > limit:
        raise IpaError(f"{name} 实际内容超过读取上限 {limit}")
    return data


def _plist(archive: zipfile.ZipFile, name: str, limit: int) -> dict[str, Any]:
    try:
        value = plistlib.loads(_read_member(archive, name, limit))
    except (plistlib.InvalidFileException, ValueError, OverflowError) as error:
        raise IpaError(f"{name} 不是有效的 plist") from error
    return value if isinstance(value, dict) else {}


def _plain(value: Any) -> Any:
    """plist 值转 JSON 安全结构。"""

    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray)):
        return f"<{len(value)} bytes>"
    return value


def main_executable(path: Path) -> str | None:
    """IPA 主可执行文件在 zip 内的路径；不是 IPA 返回 None。供 program_open 快速提示用。"""

    try:
        with zipfile.ZipFile(path) as archive:
            names = [info.filename for info in archive.infolist()[:MAX_ZIP_MEMBERS]]
            app = _app_dir(names)
            executable = _plist(archive, f"{app}/Info.plist", _MAX_PLIST_BYTES).get(
                "CFBundleExecutable"
            )
    except (IpaError, zipfile.BadZipFile, OSError):
        return None
    return f"{app}/{executable}" if isinstance(executable, str) else app


# ---- 应用配置 -----------------------------------------------------------------------------------


def _strings(value: Any) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _app_summary(info: dict[str, Any], app: str) -> dict[str, Any]:
    family = info.get("UIDeviceFamily")
    families = (
        [item for item in family if isinstance(item, int)] if isinstance(family, list) else []
    )
    return {
        "bundle_id": info.get("CFBundleIdentifier"),
        "name": info.get("CFBundleDisplayName") or info.get("CFBundleName"),
        "version": info.get("CFBundleShortVersionString"),
        "build": info.get("CFBundleVersion"),
        "executable": info.get("CFBundleExecutable"),
        "minimum_os": info.get("MinimumOSVersion"),
        "supported_platforms": _strings(info.get("CFBundleSupportedPlatforms")),
        "device_family": [_DEVICE_FAMILIES.get(item, str(item)) for item in families],
        "app_path": app,
    }


def _url_schemes(info: dict[str, Any]) -> list[dict[str, Any]]:
    declared = info.get("CFBundleURLTypes")
    entries = (
        [item for item in declared if isinstance(item, dict)] if isinstance(declared, list) else []
    )
    return [
        {
            "name": item.get("CFBundleURLName"),
            "role": item.get("CFBundleTypeRole"),
            "schemes": _strings(item.get("CFBundleURLSchemes")),
        }
        for item in entries
    ]


def _provisioning(archive: zipfile.ZipFile, app: str) -> dict[str, Any] | None:
    name = f"{app}/embedded.mobileprovision"
    try:
        blob = _read_member(archive, name, _MAX_PLIST_BYTES)
    except KeyError:
        return None
    start, end = blob.find(b"<?xml"), blob.rfind(b"</plist>")
    if start < 0 or end < start:
        return {"error": "embedded.mobileprovision 中没有找到 plist"}
    try:
        profile = plistlib.loads(blob[start : end + len(b"</plist>")])
    except (plistlib.InvalidFileException, ValueError):
        return {"error": "embedded.mobileprovision 的 plist 无法解析"}
    entitlements = profile.get("Entitlements") if isinstance(profile, dict) else None
    entitlements = entitlements if isinstance(entitlements, dict) else {}
    teams = _strings(profile.get("TeamIdentifier"))
    devices = profile.get("ProvisionedDevices")
    return {
        "name": profile.get("Name"),
        "team_id": teams[0] if teams else entitlements.get("com.apple.developer.team-identifier"),
        "creation_date": _plain(profile.get("CreationDate")),
        "expiration_date": _plain(profile.get("ExpirationDate")),
        "get_task_allow": entitlements.get("get-task-allow"),
        "provisions_all_devices": bool(profile.get("ProvisionsAllDevices")),
        "provisioned_devices": len(devices) if isinstance(devices, list) else 0,
        "entitlements": _plain(entitlements),
    }


def _binary_entitlements(signature: dict[str, Any] | None) -> dict[str, Any] | None:
    text = signature.get("entitlements") if signature else None
    if not isinstance(text, str):
        return None
    try:
        value = plistlib.loads(text.encode("utf-8"))
    except (plistlib.InvalidFileException, ValueError):
        return {"raw": text}
    return _plain(value) if isinstance(value, dict) else None


# ---- Mach-O 组件 --------------------------------------------------------------------------------


def _image_reader(stream: BinaryIO) -> macho.Reader:
    def read(offset: int, length: int) -> bytes:
        stream.seek(offset)
        return stream.read(length)

    return read


def _images(read: macho.Reader, size: int) -> list[macho.MachoImage]:
    head = read(0, 4)
    if head in _THIN_MAGICS:
        image = macho.read_macho_image(read, 0, size)
        return [image] if image else []
    if head not in _FAT_MAGICS:
        return []
    try:
        slices = macho.parse_fat_table(read, size) or []
    except macho.MachoError:
        return []
    found = (
        macho.read_macho_image(read, item.offset, item.size)
        for item in sorted(slices, key=lambda item: item.offset)
    )
    return [image for image in found if image is not None]


def _enclosing_bundle(path: str) -> tuple[str, str] | None:
    """文件所在的最近 .app/.appex/.framework 目录及其后缀；`(目录, 后缀)`。"""

    parts = PurePosixPath(path).parts[:-1]
    for index in range(len(parts) - 1, 0, -1):
        if parts[index].endswith(_BUNDLE_SUFFIXES):
            return "/".join(parts[: index + 1]), PurePosixPath(parts[index]).suffix
    return None


class _Bundles:
    """按目录缓存嵌套 bundle 的 Info.plist。"""

    def __init__(self, archive: zipfile.ZipFile, names: set[str]) -> None:
        self._archive = archive
        self._names = names
        self._cache: dict[str, dict[str, Any]] = {}

    def info(self, directory: str) -> dict[str, Any]:
        if directory not in self._cache:
            name = f"{directory}/Info.plist"
            try:
                self._cache[directory] = (
                    _plist(self._archive, name, _MAX_PLIST_BYTES) if name in self._names else {}
                )
            except IpaError:
                self._cache[directory] = {}
        return self._cache[directory]


def _kind(path: str, app: str, bundles: _Bundles) -> tuple[str, str | None]:
    """(组件类别, 所属 bundle 的 CFBundleIdentifier)。"""

    enclosing = _enclosing_bundle(path)
    if enclosing is not None:
        directory, suffix = enclosing
        info = bundles.info(directory)
        relative = path[len(directory) + 1 :]
        stem = PurePosixPath(directory).stem
        if relative == info.get("CFBundleExecutable", stem) and "/" not in relative:
            bundle_id = info.get("CFBundleIdentifier")
            bundle_id = bundle_id if isinstance(bundle_id, str) else None
            if suffix == ".framework":
                return "framework", bundle_id
            if suffix == ".appex":
                return "app_extension", bundle_id
            if directory == app:
                return "main", bundle_id
            if "/Watch/" in f"/{directory}/":
                return "watch_app", bundle_id
    return ("dylib" if path.endswith(".dylib") else "other"), None


def _component(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, app: str, bundles: _Bundles
) -> tuple[dict[str, Any], dict[str, Any] | None] | None:
    try:
        with archive.open(info) as stream:
            read = _image_reader(stream)
            images = _images(read, info.file_size)
            if not images:
                return None
            kind, bundle_id = _kind(info.filename, app, bundles)
            signature = None
            if kind == "main":
                signature = _main_signature(read, images)
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, EOFError):
        return None
    encrypted_archs = [image.arch for image in images if image.encrypted]
    component = {
        "path": info.filename,
        "kind": kind,
        "bundle_id": bundle_id,
        "size_bytes": info.file_size,
        "archs": [image.arch for image in images],
        "encrypted": bool(encrypted_archs),
        "encrypted_archs": encrypted_archs,
    }
    return component, signature


def _main_signature(read: macho.Reader, images: list[macho.MachoImage]) -> dict[str, Any] | None:
    for image in images:
        if image.signature is None:
            continue
        base = image.base
        offset, size = image.signature

        def shifted(position: int, length: int, base: int = base) -> bytes:
            return read(base + position, length)

        return macho.read_code_signature(
            shifted, offset, size, max_entitlement_chars=_ENTITLEMENT_CHARS
        )
    return None


def inspect_ipa(path: Path) -> dict[str, Any]:
    with _open_zip(path) as archive:
        infos = archive.infolist()
        names = {info.filename for info in infos}
        app = _app_dir(list(names))
        info = _plist(archive, f"{app}/Info.plist", _MAX_PLIST_BYTES)
        bundles = _Bundles(archive, names)
        components: list[dict[str, Any]] = []
        signature: dict[str, Any] | None = None
        total = 0
        for member in infos:
            if member.is_dir() or member.file_size < _MIN_MACHO_BYTES:
                continue
            if not member.filename.startswith(f"{app}/"):
                continue
            found = _component(archive, member, app, bundles)
            if found is None:
                continue
            total += 1
            if len(components) < _MAX_COMPONENTS:
                components.append(found[0])
            if found[1] is not None and signature is None:
                signature = found[1]
        provisioning = _provisioning(archive, app)
    entitlements = _binary_entitlements(signature)
    domains: list[str] = []
    for source in (entitlements, provisioning.get("entitlements") if provisioning else None):
        if isinstance(source, dict):
            domains = _strings(source.get("com.apple.developer.associated-domains")) or domains
    ats = info.get("NSAppTransportSecurity")
    ats = ats if isinstance(ats, dict) else None
    usage = {
        key: value
        for key, value in info.items()
        if key.startswith("NS") and key.endswith("UsageDescription")
    }
    encrypted = [item["path"] for item in components if item["encrypted"]]
    warning = (
        f"{len(encrypted)} 个组件仍被 FairPlay 加密（cryptid 非 0），例如 {encrypted[0]}；"
        "加密的 __TEXT 无法有意义地反汇编，请使用已解密的 IPA"
        if encrypted
        else None
    )
    return {
        "app": _app_summary(info, app),
        "security": {
            "url_schemes": _url_schemes(info),
            "queried_schemes": _strings(info.get("LSApplicationQueriesSchemes")),
            "ats": {
                "config": _plain(ats),
                "allows_arbitrary_loads": bool(ats and ats.get("NSAllowsArbitraryLoads") is True),
            },
            "background_modes": _strings(info.get("UIBackgroundModes")),
            "usage_descriptions": _plain(usage),
            "entitlements": entitlements,
            "associated_domains": domains,
            "provisioning": provisioning,
        },
        "encrypted": bool(encrypted),
        "warning": warning,
        "components": components,
        "component_count": total,
        "components_truncated": total > len(components),
    }


# ---- 提取 ---------------------------------------------------------------------------------------


def extract_members(
    path: Path,
    members: list[str],
    store: FileStore,
    *,
    max_bytes: int,
) -> list[dict[str, Any]]:
    """把 zip 成员复制成新的存储文件；任何一个成员失败前已写入的文件会被回收。"""

    if not 1 <= len(members) <= MAX_EXTRACT_PATHS:
        raise IpaError(f"paths 必须包含 1 到 {MAX_EXTRACT_PATHS} 个路径")
    created: list[StoredFile] = []
    try:
        with _open_zip(path) as archive:
            names = {info.filename for info in archive.infolist()}
            app = _app_dir(list(names))
            infos = []
            for member in dict.fromkeys(members):
                if member not in names or member.endswith("/"):
                    raise IpaError(f"压缩包内没有该成员：{member}；请先用 ipa_inspect 取得路径")
                infos.append(archive.getinfo(member))
            if sum(info.file_size for info in infos) > max_bytes:
                raise IpaError(f"所选成员解压后总大小超过上限 {max_bytes} 字节")
            for info in infos:
                created.append(
                    store.add_export(
                        _extracted_name(info.filename, app),
                        _copier(archive, info),
                        kind="extracted",
                    )
                )
    except BaseException:
        for stored in created:
            store.delete(stored.file_id)
        raise
    return [
        {
            "path": info.filename,
            "file_id": stored.file_id,
            "name": stored.name,
            "size_bytes": stored.size_bytes,
            "sha256": stored.sha256,
        }
        for info, stored in zip(infos, created, strict=True)
    ]


def _extracted_name(member: str, app: str) -> str:
    enclosing = _enclosing_bundle(member)
    owner = PurePosixPath(enclosing[0] if enclosing else app).name
    return sanitize_name(f"{owner}_{PurePosixPath(member).name}")


def _copier(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> Callable[[Any], None]:
    def copy(stream: Any) -> None:
        written = 0
        try:
            with archive.open(info) as source:
                while chunk := source.read(_COPY_CHUNK):
                    written += len(chunk)
                    if written > info.file_size:
                        raise IpaError(f"{info.filename} 的实际内容超过声明大小 {info.file_size}")
                    stream.write(chunk)
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError) as error:
            raise IpaError(f"无法读取 {info.filename}：{type(error).__name__}") from error
        if written != info.file_size:
            raise IpaError(f"{info.filename} 的实际内容短于声明大小")

    return copy
