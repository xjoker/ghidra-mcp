"""IPA 解析：纯 Python，不依赖 JVM；只读 zip 成员，Mach-O 头部按需流式读取。"""

from __future__ import annotations

from datetime import date, datetime
from pathlib import Path, PurePosixPath
import plistlib
import re
from typing import Any, BinaryIO
import zipfile

from . import macho
from .ipa_facts import ats_facts, entitlement_facts, identify_sdks
from .archives import (
    MEMBER_READ_ERRORS,
    ArchiveError,
    enclosing_bundle,
    open_zip,
    read_member,
)

_MAX_COMPONENTS = 2000
_MAX_PLIST_BYTES = 8 * 1024 * 1024
_MIN_MACHO_BYTES = 32
_APP_DIR = re.compile(r"Payload/[^/]+\.app/")
_THIN_MAGICS = {b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"}
_FAT_MAGICS = {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"}
_DEVICE_FAMILIES = {1: "iPhone", 2: "iPad", 3: "Apple TV", 4: "Apple Watch", 7: "Apple Vision"}
_ENTITLEMENT_CHARS = 200_000
_MAX_SIGNATURE_BUFFER_BYTES = 16 * 1024 * 1024
_SIGNED_KINDS = frozenset({"main", "app_extension", "watch_app"})
_BUNDLE_SUFFIX_KINDS = {
    ".app": "app",
    ".appex": "app_extension",
    ".framework": "framework",
    ".xpc": "xpc_service",
}
_MAX_BUNDLES = 500
# 二进制 plist 允许多处共享同一个对象：几百字节就能描述 2^60 个节点的树。转成 JSON 结构时
# 节点数、字符数与深度都有上限，超出的部分换成 _TRUNCATED。
_PLIST_MAX_NODES = 50_000
_PLIST_MAX_CHARS = 4 * 1024 * 1024
_PLIST_MAX_DEPTH = 64
_TRUNCATED = "<truncated>"


class IpaError(ArchiveError):
    """输入不是可解析的 IPA，或超出资源上限。"""


def _app_dir(names: list[str]) -> str:
    """主 .app 目录，如 `Payload/X.app`；优先选自带 Info.plist 的那个。"""

    candidates = sorted({match.group(0)[:-1] for name in names if (match := _APP_DIR.match(name))})
    for candidate in candidates:
        if f"{candidate}/Info.plist" in names:
            return candidate
    if candidates:
        raise IpaError(f"{candidates[0]} 缺少 Info.plist")
    raise IpaError("压缩包内没有 Payload/*.app/；这不是 IPA")


def _plist(archive: zipfile.ZipFile, name: str, limit: int) -> dict[str, Any]:
    """读成员并解析为有界的 JSON 安全字典（见 _PlainWalk）；不是字典时返回空字典。"""

    value = _load_plist(read_member(archive, name, limit))
    if value is None:
        raise IpaError(f"{name} 不是有效的 plist")
    return value if isinstance(value, dict) else {}


def _load_plist(blob: bytes) -> Any:
    """plist 的唯一入口：解析失败返回 None，成功时经 _PlainWalk 变成有界的 JSON 安全结构。"""

    try:
        value = plistlib.loads(blob)
    except (plistlib.InvalidFileException, ValueError, OverflowError, TypeError, RecursionError):
        return None
    return _PlainWalk().walk(value, 0)


class _PlainWalk:
    """plist 值转 JSON 安全结构：键一律为字符串，日期为 ISO 文本，字节只报长度；有上限。"""

    def __init__(self) -> None:
        self.nodes = _PLIST_MAX_NODES
        self.chars = _PLIST_MAX_CHARS

    def walk(self, value: Any, depth: int) -> Any:
        self.nodes -= 1
        if self.nodes < 0 or depth > _PLIST_MAX_DEPTH:
            return _TRUNCATED
        if isinstance(value, dict):
            mapping: dict[str, Any] = {}
            for key, item in value.items():
                if self.nodes <= 0:
                    mapping[_TRUNCATED] = _TRUNCATED
                    break
                mapping[self.text(str(key))] = self.walk(item, depth + 1)
            return mapping
        if isinstance(value, (list, tuple)):
            items: list[Any] = []
            for item in value:
                if self.nodes <= 0:
                    items.append(_TRUNCATED)
                    break
                items.append(self.walk(item, depth + 1))
            return items
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, (datetime, date)):
            return value.isoformat()
        if isinstance(value, (bytes, bytearray)):
            return f"<{len(value)} bytes>"
        return value

    def text(self, value: str) -> str:
        self.chars -= len(value)
        return value if self.chars >= 0 else _TRUNCATED


def main_executable(path: Path) -> str | None:
    """IPA 主可执行文件在 zip 内的路径；不是 IPA 返回 None。供 program_open 快速提示用。"""

    try:
        with open_zip(path) as archive:
            app = _app_dir(archive.namelist())
            executable = _plist(archive, f"{app}/Info.plist", _MAX_PLIST_BYTES).get(
                "CFBundleExecutable"
            )
    except ArchiveError:
        return None
    return f"{app}/{executable}" if isinstance(executable, str) else app


# ---- 应用配置 -----------------------------------------------------------------------------------


def _strings(value: Any) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _app_summary(info: dict[str, Any], app: str) -> dict[str, Any]:
    family = info.get("UIDeviceFamily")
    families = (
        [item for item in family if isinstance(item, int)] if isinstance(family, list) else []
    )
    return {
        "bundle_id": _text(info.get("CFBundleIdentifier")),
        "name": _text(info.get("CFBundleDisplayName")) or _text(info.get("CFBundleName")),
        "version": _text(info.get("CFBundleShortVersionString")),
        "build": _text(info.get("CFBundleVersion")),
        "executable": _text(info.get("CFBundleExecutable")),
        "minimum_os": _text(info.get("MinimumOSVersion")),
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
        blob = read_member(archive, name, _MAX_PLIST_BYTES)
    except KeyError:
        return None
    start, end = blob.find(b"<?xml"), blob.rfind(b"</plist>")
    if start < 0 or end < start:
        return {"error": "embedded.mobileprovision 中没有找到 plist"}
    profile = _load_plist(blob[start : end + len(b"</plist>")])
    if not isinstance(profile, dict):
        return {"error": "embedded.mobileprovision 的 plist 无法解析"}
    entitlements = profile.get("Entitlements")
    entitlements = entitlements if isinstance(entitlements, dict) else {}
    teams = _strings(profile.get("TeamIdentifier"))
    devices = profile.get("ProvisionedDevices")
    return {
        "name": _text(profile.get("Name")),
        "team_id": teams[0] if teams else entitlements.get("com.apple.developer.team-identifier"),
        "creation_date": _text(profile.get("CreationDate")),
        "expiration_date": _text(profile.get("ExpirationDate")),
        "get_task_allow": entitlements.get("get-task-allow"),
        "provisions_all_devices": bool(profile.get("ProvisionsAllDevices")),
        "provisioned_devices": len(devices) if isinstance(devices, list) else 0,
        "entitlements": entitlements,
    }


def _binary_entitlements(signature: dict[str, Any] | None) -> dict[str, Any] | None:
    text = signature.get("entitlements") if signature else None
    if not isinstance(text, str):
        return None
    value = _load_plist(text.encode("utf-8"))
    if value is None:
        return {"raw": text}
    return value if isinstance(value, dict) else None


# ---- Mach-O 组件 --------------------------------------------------------------------------------


class _ForwardReader:
    """对 ZipExtFile 的顺序读取封装：缓存开头字节，避免回退 seek(0) 触发整文件重解压。"""

    def __init__(self, stream: BinaryIO, prefix: bytes = b"") -> None:
        self._stream = stream
        self._prefix = bytearray(prefix)
        self._pos = len(prefix)

    def read(self, offset: int, length: int) -> bytes:
        if length <= 0:
            return b""
        end = offset + length
        if offset < len(self._prefix):
            if end > len(self._prefix):
                if self._pos != len(self._prefix):
                    self._stream.seek(len(self._prefix))
                    self._pos = len(self._prefix)
                chunk = self._stream.read(end - len(self._prefix))
                self._prefix.extend(chunk)
                self._pos += len(chunk)
            return bytes(self._prefix[offset:end])
        if offset != self._pos:
            self._stream.seek(offset)
            self._pos = offset
        data = self._stream.read(length)
        self._pos += len(data)
        return data


def _read_signature(read: macho.Reader, image: macho.MachoImage) -> dict[str, Any] | None:
    if image.signature is None:
        return None
    base = image.base
    offset, size = image.signature
    if 0 < size <= _MAX_SIGNATURE_BUFFER_BYTES:
        blob = read(base + offset, size)

        def buffered(position: int, length: int) -> bytes:
            start = position - offset
            if start < 0 or length <= 0:
                return b""
            return blob[start : start + length]

        return macho.read_code_signature(
            buffered, offset, size, max_entitlement_chars=_ENTITLEMENT_CHARS
        )

    def shifted(position: int, length: int) -> bytes:
        return read(base + position, length)

    return macho.read_code_signature(
        shifted, offset, size, max_entitlement_chars=_ENTITLEMENT_CHARS
    )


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
            except ArchiveError:
                self._cache[directory] = {}
        return self._cache[directory]


def _kind(path: str, app: str, bundles: _Bundles) -> tuple[str, str | None]:
    """(组件类别, 所属 bundle 的 CFBundleIdentifier)。"""

    enclosing = enclosing_bundle(path)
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
            head = stream.read(4)
            thin = head in _THIN_MAGICS
            fat = head in _FAT_MAGICS
            if not thin and not fat:
                return None
            reader = _ForwardReader(stream, head)
            kind, bundle_id = _kind(info.filename, app, bundles)
            want_signature = kind in _SIGNED_KINDS
            images: list[macho.MachoImage] = []
            signature: dict[str, Any] | None = None
            if thin:
                image = macho.read_macho_image(reader.read, 0, info.file_size)
                if image is None:
                    return None
                images.append(image)
                if want_signature and image.signature is not None:
                    signature = _read_signature(reader.read, image)
            else:
                try:
                    slices = macho.parse_fat_table(reader.read, info.file_size) or []
                except macho.MachoError:
                    return None
                for item in sorted(slices, key=lambda item: item.offset):
                    image = macho.read_macho_image(reader.read, item.offset, item.size)
                    if image is None:
                        continue
                    images.append(image)
                    if want_signature and signature is None and image.signature is not None:
                        signature = _read_signature(reader.read, image)
                if not images:
                    return None
    except MEMBER_READ_ERRORS:
        return None
    encrypted_archs = [image.arch for image in images if image.encrypted]
    component = {
        "path": info.filename,
        "kind": kind,
        "bundle_id": bundle_id,
        "size_bytes": info.file_size,
        "format": "macho_fat" if len(images) > 1 or fat else "macho",
        "archs": [image.arch for image in images],
        "cryptids": {image.arch: image.cryptid for image in images},
        "encrypted": bool(encrypted_archs),
        "encrypted_archs": encrypted_archs,
    }
    return component, signature


def _bundle_kind(directory: str, app: str) -> str:
    """bundle 目录的类别：主应用、框架、扩展、watch 应用/扩展、App Clip、XPC 服务或其他。"""

    if directory == app:
        return "app"
    suffix = PurePosixPath(directory).suffix
    base = _BUNDLE_SUFFIX_KINDS.get(suffix, "bundle")
    padded = f"/{directory}/"
    if "/Watch/" in padded and base in {"app", "app_extension"}:
        return "watch_app" if base == "app" else "watch_extension"
    if "/AppClips/" in padded and base == "app":
        return "app_clip"
    return base


def _bundle_row(
    directory: str,
    kind: str,
    info: dict[str, Any],
    names: set[str],
    components: dict[str, dict[str, Any]],
    signatures: dict[str, dict[str, Any] | None],
) -> dict[str, Any]:
    stem = PurePosixPath(directory).stem
    executable = info.get("CFBundleExecutable")
    executable = executable if isinstance(executable, str) else stem
    member = f"{directory}/{executable}"
    binary = components.get(member)
    row: dict[str, Any] = {
        "kind": kind,
        "path": directory,
        "name_on_disk": stem,
        "bundle_id": _text(info.get("CFBundleIdentifier")),
        "name": _text(info.get("CFBundleDisplayName")) or _text(info.get("CFBundleName")),
        "version": _text(info.get("CFBundleShortVersionString")),
        "build": _text(info.get("CFBundleVersion")),
        "minimum_os": _text(info.get("MinimumOSVersion")),
        "executable": executable,
        "executable_path": member if member in names else None,
        "binary": None
        if binary is None
        else {
            key: binary[key] for key in ("format", "archs", "cryptids", "encrypted", "size_bytes")
        },
    }
    point = info.get("NSExtension")
    if isinstance(point, dict) and isinstance(point.get("NSExtensionPointIdentifier"), str):
        row["extension_point"] = point["NSExtensionPointIdentifier"]
    if kind in {"app", "app_extension", "watch_app", "watch_extension"}:
        entitlements = _binary_entitlements(signatures.get(member))
        row["entitlements"] = None if entitlements is None else entitlement_facts(entitlements)
    return row


def _bundles(
    names: set[str],
    app: str,
    bundles: _Bundles,
    components: dict[str, dict[str, Any]],
    signatures: dict[str, dict[str, Any] | None],
) -> tuple[list[dict[str, Any]], int]:
    """主应用及其中每个带 Info.plist 的 bundle；返回（行，总数）。"""

    directories = sorted(
        name[: -len("/Info.plist")]
        for name in names
        if name.endswith("/Info.plist")
        and name.startswith(f"{app}/")
        and PurePosixPath(name[: -len("/Info.plist")]).suffix in _BUNDLE_SUFFIX_KINDS
    )
    directories = [app] + [item for item in directories if item != app]
    rows = [
        _bundle_row(
            directory,
            _bundle_kind(directory, app),
            bundles.info(directory),
            names,
            components,
            signatures,
        )
        for directory in directories[:_MAX_BUNDLES]
    ]
    return rows, len(directories)


def inspect_ipa(path: Path) -> dict[str, Any]:
    with open_zip(path) as archive:
        infos = archive.infolist()
        names = {info.filename for info in infos}
        app = _app_dir(list(names))
        info = _plist(archive, f"{app}/Info.plist", _MAX_PLIST_BYTES)
        bundles = _Bundles(archive, names)
        components: list[dict[str, Any]] = []
        by_path: dict[str, dict[str, Any]] = {}
        signatures: dict[str, dict[str, Any] | None] = {}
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
            by_path[member.filename] = found[0]
            signatures[member.filename] = found[1]
            if len(components) < _MAX_COMPONENTS:
                components.append(found[0])
            if found[0]["kind"] == "main" and found[1] is not None and signature is None:
                signature = found[1]
        provisioning = _provisioning(archive, app)
        bundle_rows, bundle_total = _bundles(names, app, bundles, by_path, signatures)
    entitlements = _binary_entitlements(signature)
    provisioning_entitlements = provisioning.get("entitlements") if provisioning else None
    domains: list[str] = []
    for source in (entitlements, provisioning.get("entitlements") if provisioning else None):
        if isinstance(source, dict):
            domains = _strings(source.get("com.apple.developer.associated-domains")) or domains
    ats = info.get("NSAppTransportSecurity")
    ats = ats if isinstance(ats, dict) else None
    facts = ats_facts(ats)
    usage = {
        key: value
        for key, value in info.items()
        if key.startswith("NS") and key.endswith("UsageDescription")
    }
    encrypted = [item["path"] for item in by_path.values() if item["encrypted"]]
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
            "ats": {"config": ats, **facts},
            "background_modes": _strings(info.get("UIBackgroundModes")),
            "usage_descriptions": usage,
            "entitlements": entitlements,
            "entitlement_facts": entitlement_facts(entitlements or provisioning_entitlements),
            "associated_domains": domains,
            "provisioning": provisioning,
        },
        "encrypted": bool(encrypted),
        "warning": warning,
        "bundles": bundle_rows,
        "bundle_count": bundle_total,
        "bundles_truncated": bundle_total > len(bundle_rows),
        "sdks": identify_sdks(bundle_rows),
        "components": components,
        "component_count": total,
        "components_truncated": total > len(components),
    }
