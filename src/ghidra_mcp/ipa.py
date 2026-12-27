"""IPA 解析：纯 Python，不依赖 JVM；只读 zip 成员，Mach-O 头部按需流式读取。"""
from __future__ import annotations
from datetime import date, datetime
from pathlib import Path, PurePosixPath
import plistlib
import re
from time import monotonic
from typing import Any, BinaryIO
from xml.parsers import expat
import zipfile
from . import macho
from .archives import MEMBER_READ_ERRORS, ArchiveError, enclosing_bundle, open_member, open_zip, read_member
from .ipa_facts import ats_facts, entitlement_facts, identify_sdks

_MAX_COMPONENTS, _MAX_PLIST_BYTES, _MIN_MACHO_BYTES = 2000, 8 * 1024 * 1024, 32
_MAX_IPA_READ_BYTES, _IPA_INSPECT_BUDGET_SECONDS = 128 * 1024 * 1024, 30.0
_ENTITLEMENT_CHARS, _MAX_SIGNATURE_BUFFER_BYTES, _MAX_BUNDLES = 200_000, 16 * 1024 * 1024, 500
_PLIST_MAX_NODES, _PLIST_MAX_CHARS, _PLIST_MAX_DEPTH, _TRUNCATED = 50_000, 4 * 1024 * 1024, 64, "<truncated>"
_APP_DIR = re.compile(r"Payload/[^/]+\.app/")
_THIN_MAGICS, _FAT_MAGICS = {b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"}, {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"}
_DEVICE_FAMILIES = {1: "iPhone", 2: "iPad", 3: "Apple TV", 4: "Apple Watch", 7: "Apple Vision"}
_SIGNED_KINDS = frozenset({"main", "app_extension", "watch_app"})
_BUNDLE_SUFFIX_KINDS = {".app": "app", ".appex": "app_extension", ".framework": "framework", ".xpc": "xpc_service"}

class IpaError(ArchiveError):
    """输入不是可解析的 IPA，或超出资源上限。"""

def _app_dir(names: list[str]) -> str:
    name_set = set(names)
    candidates = sorted({m.group(0)[:-1] for n in names if (m := _APP_DIR.match(n))})
    for c in candidates:
        if f"{c}/Info.plist" in name_set:
            return c
    if candidates:
        raise IpaError(f"{candidates[0]} 缺少 Info.plist")
    raise IpaError("压缩包内没有 Payload/*.app/；这不是 IPA")

def _load_plist(blob: bytes) -> Any:
    try:
        value = plistlib.loads(blob)
    except (plistlib.InvalidFileException, expat.ExpatError, AttributeError, ValueError, OverflowError, TypeError, RecursionError):
        return None
    budget = [_PLIST_MAX_NODES, _PLIST_MAX_CHARS]
    def text(s: str) -> str:
        budget[1] -= len(s)
        return s if budget[1] >= 0 else _TRUNCATED
    def walk(v: Any, depth: int) -> Any:
        budget[0] -= 1
        if budget[0] < 0 or depth > _PLIST_MAX_DEPTH:
            return _TRUNCATED
        if isinstance(v, dict):
            out: dict[str, Any] = {}
            for k, item in v.items():
                if budget[0] <= 0:
                    out[_TRUNCATED] = _TRUNCATED
                    break
                out[text(str(k))] = walk(item, depth + 1)
            return out
        if isinstance(v, (list, tuple)):
            items: list[Any] = []
            for item in v:
                if budget[0] <= 0:
                    items.append(_TRUNCATED)
                    break
                items.append(walk(item, depth + 1))
            return items
        if isinstance(v, str):
            return text(v)
        if isinstance(v, (datetime, date)):
            return v.isoformat()
        return f"<{len(v)} bytes>" if isinstance(v, (bytes, bytearray)) else v
    return walk(value, 0)

def _plist(archive: zipfile.ZipFile, name: str, limit: int) -> dict[str, Any]:
    val = _load_plist(read_member(archive, name, limit))
    if val is None:
        raise IpaError(f"{name} 不是有效的 plist")
    return val if isinstance(val, dict) else {}

def _strings(val: Any) -> list[str]:
    return [x for x in val if isinstance(x, str)] if isinstance(val, list) else []

def _text(val: Any) -> str | None:
    return val if isinstance(val, str) else None

def main_executable(path: Path) -> str | None:
    try:
        with open_zip(path) as archive:
            app = _app_dir(archive.namelist())
            exe = _plist(archive, f"{app}/Info.plist", _MAX_PLIST_BYTES).get("CFBundleExecutable")
    except ArchiveError:
        return None
    return f"{app}/{exe}" if isinstance(exe, str) else app

def _provisioning(archive: zipfile.ZipFile, app: str) -> dict[str, Any] | None:
    try:
        blob = read_member(archive, f"{app}/embedded.mobileprovision", _MAX_PLIST_BYTES)
    except KeyError:
        return None
    start, end = blob.find(b"<?xml"), blob.rfind(b"</plist>")
    if start < 0 or end < start:
        return {"error": "embedded.mobileprovision 中没有找到 plist"}
    profile = _load_plist(blob[start : end + 8])
    if not isinstance(profile, dict):
        return {"error": "embedded.mobileprovision 的 plist 无法解析"}
    ent = profile.get("Entitlements") if isinstance(profile.get("Entitlements"), dict) else {}
    teams, devices = _strings(profile.get("TeamIdentifier")), profile.get("ProvisionedDevices")
    return {
        "name": _text(profile.get("Name")),
        "team_id": teams[0] if teams else ent.get("com.apple.developer.team-identifier"),
        "creation_date": _text(profile.get("CreationDate")), "expiration_date": _text(profile.get("ExpirationDate")),
        "get_task_allow": ent.get("get-task-allow"), "provisions_all_devices": bool(profile.get("ProvisionsAllDevices")),
        "provisioned_devices": len(devices) if isinstance(devices, list) else 0, "entitlements": ent,
    }

def _binary_entitlements(sig: dict[str, Any] | None) -> dict[str, Any] | None:
    text = sig.get("entitlements") if sig else None
    if not isinstance(text, str):
        return None
    val = _load_plist(text.encode("utf-8"))
    return {"raw": text} if val is None else (val if isinstance(val, dict) else None)

class _IpaReadBudget:
    __slots__ = ("remaining_bytes", "deadline")
    def __init__(self, max_bytes: int = _MAX_IPA_READ_BYTES, budget_seconds: float = _IPA_INSPECT_BUDGET_SECONDS) -> None:
        self.remaining_bytes = max_bytes
        self.deadline = monotonic() + budget_seconds
    def expired(self) -> bool:
        return self.remaining_bytes <= 0 or monotonic() >= self.deadline
    def consume(self, n: int) -> None:
        self.remaining_bytes -= n
        if self.remaining_bytes < 0 or monotonic() >= self.deadline:
            raise IpaError("IPA 解析超过读取字节或时间上限")

class _ForwardReader:
    def __init__(self, stream: BinaryIO, prefix: bytes = b"", budget: _IpaReadBudget | None = None) -> None:
        self._stream, self._prefix, self._pos, self._budget = stream, bytearray(prefix), len(prefix), budget
    def read(self, offset: int, length: int) -> bytes:
        if length <= 0:
            return b""
        end = offset + length
        if offset < len(self._prefix):
            if end > len(self._prefix):
                if self._pos != len(self._prefix):
                    self._stream.seek(len(self._prefix))
                    self._pos = len(self._prefix)
                need = end - len(self._prefix)
                if self._budget is not None:
                    self._budget.consume(need)
                chunk = self._stream.read(need)
                self._prefix.extend(chunk)
                self._pos += len(chunk)
            return bytes(self._prefix[offset:end])
        if offset != self._pos:
            if self._budget is not None and offset > self._pos:
                self._budget.consume(offset - self._pos)
            self._stream.seek(offset)
            self._pos = offset
        if self._budget is not None:
            self._budget.consume(length)
        data = self._stream.read(length)
        self._pos += len(data)
        return data

def _read_signature(read: macho.Reader, image: macho.MachoImage) -> dict[str, Any] | None:
    if image.signature is None:
        return None
    base, (off, sz) = image.base, image.signature
    blob = read(base + off, sz) if 0 < sz <= _MAX_SIGNATURE_BUFFER_BYTES else None
    def reader(p: int, n: int) -> bytes:
        return (b"" if p < off or n <= 0 else blob[p - off : p - off + n]) if blob is not None else read(base + p, n)
    return macho.read_code_signature(reader, off, sz, max_entitlement_chars=_ENTITLEMENT_CHARS)

def _kind(path: str, app: str, bundle_info: Any) -> tuple[str, str | None]:
    enc = enclosing_bundle(path)
    if enc is not None:
        directory, suffix = enc
        info, rel = bundle_info(directory), path[len(directory) + 1 :]
        if rel == info.get("CFBundleExecutable", PurePosixPath(directory).stem) and "/" not in rel:
            bid = _text(info.get("CFBundleIdentifier"))
            if suffix in {".framework", ".appex"}:
                return ("framework" if suffix == ".framework" else "app_extension"), bid
            if directory == app or "/Watch/" in f"/{directory}/":
                return ("main" if directory == app else "watch_app"), bid
    return ("dylib" if path.endswith(".dylib") else "other"), None

def _component(archive: zipfile.ZipFile, info: zipfile.ZipInfo, app: str, bundle_info: Any, budget: _IpaReadBudget | None = None):
    if budget is not None and budget.expired():
        return None
    try:
        with open_member(archive, info) as stream:
            head = stream.read(4)
            if budget is not None:
                budget.consume(len(head))
            thin, fat = head in _THIN_MAGICS, head in _FAT_MAGICS
            if not thin and not fat:
                return None
            reader = _ForwardReader(stream, head, budget=budget)
            kind, bundle_id = _kind(info.filename, app, bundle_info)
            want_sig, images, sig = kind in _SIGNED_KINDS, [], None
            if thin:
                ranges = [(0, info.file_size)]
            else:
                try:
                    slices = macho.parse_fat_table(reader.read, info.file_size) or []
                except macho.MachoError:
                    return None
                ranges = [(s.offset, s.size) for s in sorted(slices, key=lambda s: s.offset)]
            for off, sz in ranges:
                if budget is not None and budget.expired():
                    break
                img = macho.read_macho_image(reader.read, off, sz)
                if img is None:
                    continue
                images.append(img)
                if want_sig and sig is None and img.signature is not None:
                    sig = _read_signature(reader.read, img)
            if not images:
                return None
    except (ArchiveError, *MEMBER_READ_ERRORS):
        return None
    enc = [img.arch for img in images if img.encrypted]
    return {
        "path": info.filename, "kind": kind, "bundle_id": bundle_id, "size_bytes": info.file_size,
        "format": "macho_fat" if len(images) > 1 or fat else "macho",
        "archs": [img.arch for img in images], "cryptids": {img.arch: img.cryptid for img in images},
        "encrypted": bool(enc), "encrypted_archs": enc,
    }, sig

def _bundle_kind(directory: str, app: str) -> str:
    if directory == app:
        return "app"
    base, padded = _BUNDLE_SUFFIX_KINDS.get(PurePosixPath(directory).suffix, "bundle"), f"/{directory}/"
    if "/Watch/" in padded and base in {"app", "app_extension"}:
        return "watch_app" if base == "app" else "watch_extension"
    return "app_clip" if "/AppClips/" in padded and base == "app" else base

def inspect_ipa(path: Path) -> dict[str, Any]:
    with open_zip(path) as archive:
        infos = archive.infolist()
        names = {i.filename for i in infos}
        app = _app_dir(list(names))
        info = _plist(archive, f"{app}/Info.plist", _MAX_PLIST_BYTES)
        cache: dict[str, dict[str, Any]] = {}
        def binfo(d: str) -> dict[str, Any]:
            if d not in cache:
                n = f"{d}/Info.plist"
                try:
                    cache[d] = _plist(archive, n, _MAX_PLIST_BYTES) if n in names else {}
                except ArchiveError:
                    cache[d] = {}
            return cache[d]
        components, by_path, sigs, sig, total = [], {}, {}, None, 0
        read_budget = _IpaReadBudget()
        for member in infos:
            if read_budget.expired():
                break
            if member.is_dir() or member.file_size < _MIN_MACHO_BYTES or not member.filename.startswith(f"{app}/"):
                continue
            found = _component(archive, member, app, binfo, budget=read_budget)
            if found is None:
                continue
            total += 1
            by_path[member.filename], sigs[member.filename] = found
            if len(components) < _MAX_COMPONENTS:
                components.append(found[0])
            if found[0]["kind"] == "main" and found[1] is not None and sig is None:
                sig = found[1]
        provisioning = _provisioning(archive, app)
        dirs = [app] + sorted(
            n[:-11] for n in names
            if n.endswith("/Info.plist") and n.startswith(f"{app}/") and n[:-11] != app
            and PurePosixPath(n[:-11]).suffix in _BUNDLE_SUFFIX_KINDS
        )
        bundle_rows = []
        for d in dirs[:_MAX_BUNDLES]:
            bi, kind, stem = binfo(d), _bundle_kind(d, app), PurePosixPath(d).stem
            exe = bi.get("CFBundleExecutable") if isinstance(bi.get("CFBundleExecutable"), str) else stem
            member, binary = f"{d}/{exe}", by_path.get(f"{d}/{exe}")
            row: dict[str, Any] = {
                "kind": kind, "path": d, "name_on_disk": stem, "bundle_id": _text(bi.get("CFBundleIdentifier")),
                "name": _text(bi.get("CFBundleDisplayName")) or _text(bi.get("CFBundleName")),
                "version": _text(bi.get("CFBundleShortVersionString")), "build": _text(bi.get("CFBundleVersion")),
                "minimum_os": _text(bi.get("MinimumOSVersion")), "executable": exe,
                "executable_path": member if member in names else None,
                "binary": None if binary is None else {k: binary[k] for k in ("format", "archs", "cryptids", "encrypted", "size_bytes")},
            }
            if isinstance(pt := bi.get("NSExtension"), dict) and isinstance(pt.get("NSExtensionPointIdentifier"), str):
                row["extension_point"] = pt["NSExtensionPointIdentifier"]
            if kind in {"app", "app_extension", "watch_app", "watch_extension"}:
                ent = _binary_entitlements(sigs.get(member))
                row["entitlements"] = None if ent is None else entitlement_facts(ent)
            bundle_rows.append(row)
    entitlements, prov_ent = _binary_entitlements(sig), provisioning.get("entitlements") if provisioning else None
    domains: list[str] = []
    for src in (entitlements, prov_ent):
        if isinstance(src, dict):
            domains = _strings(src.get("com.apple.developer.associated-domains")) or domains
    ats = info.get("NSAppTransportSecurity") if isinstance(info.get("NSAppTransportSecurity"), dict) else None
    fam = info.get("UIDeviceFamily")
    families = [_DEVICE_FAMILIES.get(x, str(x)) for x in fam if isinstance(x, int)] if isinstance(fam, list) else []
    urls = [
        {"name": x.get("CFBundleURLName"), "role": x.get("CFBundleTypeRole"), "schemes": _strings(x.get("CFBundleURLSchemes"))}
        for x in (info.get("CFBundleURLTypes") if isinstance(info.get("CFBundleURLTypes"), list) else []) if isinstance(x, dict)
    ]
    encrypted = [item["path"] for item in by_path.values() if item["encrypted"]]
    warning = f"{len(encrypted)} 个组件仍被 FairPlay 加密（cryptid 非 0），例如 {encrypted[0]}；加密的 __TEXT 无法有意义地反汇编，请使用已解密的 IPA" if encrypted else None
    return {
        "app": {
            "bundle_id": _text(info.get("CFBundleIdentifier")),
            "name": _text(info.get("CFBundleDisplayName")) or _text(info.get("CFBundleName")),
            "version": _text(info.get("CFBundleShortVersionString")), "build": _text(info.get("CFBundleVersion")),
            "executable": _text(info.get("CFBundleExecutable")), "minimum_os": _text(info.get("MinimumOSVersion")),
            "supported_platforms": _strings(info.get("CFBundleSupportedPlatforms")),
            "device_family": families, "app_path": app,
        },
        "security": {
            "url_schemes": urls, "queried_schemes": _strings(info.get("LSApplicationQueriesSchemes")),
            "ats": {"config": ats, **ats_facts(ats)}, "background_modes": _strings(info.get("UIBackgroundModes")),
            "usage_descriptions": {k: v for k, v in info.items() if k.startswith("NS") and k.endswith("UsageDescription")},
            "entitlements": entitlements, "entitlement_facts": entitlement_facts(entitlements or prov_ent),
            "associated_domains": domains, "provisioning": provisioning,
        },
        "encrypted": bool(encrypted), "warning": warning, "bundles": bundle_rows, "bundle_count": len(dirs),
        "bundles_truncated": len(dirs) > len(bundle_rows), "sdks": identify_sdks(bundle_rows),
        "components": components, "component_count": total, "components_truncated": total > len(components),
    }
