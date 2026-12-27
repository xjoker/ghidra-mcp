"""APK 解析：纯 Python，不依赖 JVM；只读 zip 成员与签名块，二进制 AndroidManifest.xml 自行解码。"""
from __future__ import annotations
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
import struct
from typing import Any
import zipfile
from .archives import MEMBER_READ_ERRORS, ArchiveError, open_member, open_zip, read_member

_MAX_MANIFEST_BYTES, _MAX_STRINGS, _MAX_NODES, _MAX_DEPTH = 8 * 1024 * 1024, 500_000, 200_000, 256
_MAX_ATTRIBUTES, _MAX_STRING_CHARS, _MAX_REFERENCED_CHARS = 4096, 1 << 20, 8 * 1024 * 1024
_MAX_COMPONENTS, _MAX_PERMISSIONS, _MAX_META_DATA, _MAX_LIBRARIES = 1000, 1000, 200, 2000
_MAX_HASH_BYTES, _MAX_HASH_TOTAL, _HASH_PREFIX, _HASH_CHUNK = 128 * 1024 * 1024, 512 * 1024 * 1024, 16, 1024 * 1024
_EOCD_SCAN, _MAX_SIGNING_PAIRS, _LEGACY_PROVIDER_SDK, _CLEARTEXT_DEFAULT_SDK = 65_557, 64, 17, 28
RES_STRING_POOL, RES_XML, RES_XML_START_NAMESPACE, RES_XML_START_ELEMENT, RES_XML_END_ELEMENT, RES_XML_RESOURCE_MAP = 0x0001, 0x0003, 0x0100, 0x0102, 0x0103, 0x0180
UTF8_FLAG, NO_INDEX = 0x100, 0xFFFFFFFF
TYPE_REFERENCE, TYPE_ATTRIBUTE, TYPE_STRING, TYPE_FLOAT, TYPE_DIMENSION, TYPE_FRACTION, TYPE_INT_DEC, TYPE_INT_HEX, TYPE_BOOLEAN = 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x10, 0x11, 0x12
_ANDROID_NS = "http://schemas.android.com/apk/res/android"
_ATTRIBUTE_IDS = {
    0x01010001: "label", 0x01010003: "name", 0x01010006: "permission", 0x01010007: "readPermission",
    0x01010008: "writePermission", 0x01010009: "protectionLevel", 0x0101000C: "hasCode", 0x0101000E: "enabled",
    0x0101000F: "debuggable", 0x01010010: "exported", 0x01010011: "process", 0x01010018: "authorities",
    0x0101001B: "grantUriPermissions", 0x0101001C: "priority", 0x01010024: "value", 0x01010025: "resource",
    0x01010026: "mimeType", 0x01010027: "scheme", 0x01010028: "host", 0x01010029: "port", 0x0101002A: "path",
    0x0101002B: "pathPrefix", 0x0101002C: "pathPattern", 0x01010202: "targetActivity", 0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode", 0x0101021C: "versionName", 0x01010270: "targetSdkVersion", 0x01010272: "testOnly",
    0x01010280: "allowBackup", 0x010102B7: "installLocation", 0x010104EA: "extractNativeLibs",
    0x010104EB: "fullBackupContent", 0x010104EC: "usesCleartextTraffic", 0x010104EE: "autoVerify",
    0x01010527: "networkSecurityConfig", 0x01010572: "compileSdkVersion", 0x01010573: "compileSdkVersionCodename",
    0x0101057A: "appComponentFactory", 0x01010603: "requestLegacyExternalStorage", 0x0101063E: "dataExtractionRules",
}
_COMPONENT_TAGS = {"activity": "activities", "activity-alias": "activities", "service": "services", "receiver": "receivers", "provider": "providers"}
_NATIVE_LIBRARY, _DEX = re.compile(r"lib/([^/]+)/([^/]+\.so)"), re.compile(r"classes\d*\.dex")
_V1_SIGNER, _SIGNING_MAGIC = re.compile(r"META-INF/[^/]+\.(RSA|DSA|EC)", re.IGNORECASE), b"APK Sig Block 42"
_SIGNING_IDS = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1", 0x6DFF800D: "source_stamp_v2", 0x2B09189E: "source_stamp_v1", 0x42726577: "verity_padding", 0x71777777: "google_play_frosting"}
_SPLIT_HINT_META = ("com.android.vending.splits.required", "com.android.dynamic.apk.fused.modules")

class AxmlError(ValueError):
    """二进制 XML 结构非法或超出资源上限。"""

class ApkError(ArchiveError):
    """输入不是可解析的 APK，或超出资源上限。"""

@dataclass(slots=True)
class Element:
    name: str
    attributes: dict[str, Any] = field(default_factory=dict)
    children: list[Element] = field(default_factory=list)
    def find_all(self, name: str) -> list[Element]:
        return [c for c in self.children if c.name == name]

class _StringPool:
    def __init__(self, data: bytes, start: int, end: int) -> None:
        if end - start < 28:
            raise AxmlError("字符串池头部被截断")
        count, _, flags, strings_start, _ = struct.unpack_from("<IIIII", data, start + 8)
        hdr_sz = struct.unpack_from("<H", data, start + 2)[0]
        if count > _MAX_STRINGS:
            raise AxmlError("字符串池条目过多")
        offs_at = start + hdr_sz
        if offs_at + count * 4 > end:
            raise AxmlError("字符串偏移表超出块范围")
        self._data, self._end, self._utf8, self._base = data, end, bool(flags & UTF8_FLAG), start + strings_start
        if self._base > end:
            raise AxmlError("字符串区起点超出块范围")
        self._offsets = struct.unpack_from(f"<{count}I", data, offs_at) if count else ()
        self._decoded: dict[int, str] = {}
        self._referenced_chars = 0

    def get(self, index: int) -> str | None:
        if index == NO_INDEX:
            return None
        if (text := self._decoded.get(index)) is None:
            text = self._decoded[index] = self._decode(index)
        self._referenced_chars += len(text)
        if self._referenced_chars > _MAX_REFERENCED_CHARS:
            raise AxmlError("清单引用的字符串总量超过上限")
        return text

    def _length(self, pos: int, wide: bool) -> tuple[int, int]:
        unit, high, shift = (2, 0x8000, 16) if wide else (1, 0x80, 8)
        if pos + unit > self._end:
            raise AxmlError("字符串长度被截断")
        first = struct.unpack_from("<H", self._data, pos)[0] if wide else self._data[pos]
        if first & high:
            if pos + unit * 2 > self._end:
                raise AxmlError("字符串长度被截断")
            second = struct.unpack_from("<H", self._data, pos + 2)[0] if wide else self._data[pos + 1]
            return ((first & (high - 1)) << shift) | second, unit * 2
        return first, unit

    def _decode(self, index: int) -> str:
        if not 0 <= index < len(self._offsets):
            raise AxmlError("字符串索引越界")
        pos = self._base + self._offsets[index]
        if pos >= self._end:
            raise AxmlError("字符串偏移超出块范围")
        if self._utf8:
            _, p1 = self._length(pos, False)
            sz, p2 = self._length(pos + p1, False)
            if sz > _MAX_STRING_CHARS:
                raise AxmlError("字符串过长")
            start, enc, byte_len = pos + p1 + p2, "utf-8", sz
        else:
            length, p1 = self._length(pos, True)
            if length > _MAX_STRING_CHARS:
                raise AxmlError("字符串过长")
            start, enc, byte_len = pos + p1, "utf-16-le", length * 2
        if start + byte_len > self._end:
            raise AxmlError("字符串超出块范围")
        return self._data[start : start + byte_len].decode(enc, errors="replace")

def _attribute_value(pool: _StringPool, raw: int, kind: int, data: int) -> Any:
    if kind == TYPE_STRING:
        return pool.get(data)
    if kind == TYPE_BOOLEAN:
        return data != 0
    if kind in (TYPE_INT_DEC, TYPE_INT_HEX):
        return data - (1 << 32) if data >= 1 << 31 else data
    if kind in (TYPE_REFERENCE, TYPE_ATTRIBUTE, TYPE_DIMENSION, TYPE_FRACTION) or 0x1C <= kind <= 0x1F:
        pfx = "@" if kind == TYPE_REFERENCE else ("?" if kind == TYPE_ATTRIBUTE else ("#" if 0x1C <= kind <= 0x1F else ""))
        return f"{pfx}{data:08x}" if pfx == "#" else f"{pfx}0x{data:08x}"
    if kind == TYPE_FLOAT:
        return struct.unpack("<f", struct.pack("<I", data))[0]
    return text if (text := pool.get(raw)) is not None else data

def parse_axml(data: bytes) -> Element:
    if len(data) < 8:
        raise AxmlError("数据过短，不是二进制 XML")
    kind, hdr_sz, end = struct.unpack_from("<HHI", data, 0)
    if kind != RES_XML or hdr_sz < 8:
        raise AxmlError("文件头不是二进制 XML（缺少 RES_XML 标记）")
    if end > len(data):
        raise AxmlError("文件声明的大小超过实际数据")
    pool: _StringPool | None = None
    res_ids: tuple[int, ...] = ()
    root: Element | None = None
    stack: list[Element] = []
    nodes, pos = 0, hdr_sz
    while pos + 8 <= end:
        ctype, chdr, csz = struct.unpack_from("<HHI", data, pos)
        if chdr < 8 or csz < chdr or pos + csz > end:
            raise AxmlError("块头或块大小非法，或块超出文件范围")
        cend = pos + csz
        if ctype == RES_STRING_POOL:
            pool = _StringPool(data, pos, cend)
        elif ctype == RES_XML_RESOURCE_MAP:
            res_ids = struct.unpack_from(f"<{(csz - chdr) // 4}I", data, pos + chdr)
        elif ctype == RES_XML_START_ELEMENT:
            if pool is None:
                raise AxmlError("元素出现在字符串池之前")
            nodes += 1
            if nodes > _MAX_NODES or len(stack) >= _MAX_DEPTH:
                raise AxmlError("元素数量或嵌套深度超过上限")
            body = pos + 16
            if body + 20 > cend:
                raise AxmlError("元素头被截断")
            _, ename, astart, asize, acount, _, _, _ = struct.unpack_from("<IIHHHHHH", data, body)
            if acount > _MAX_ATTRIBUTES or (acount and asize < 20):
                raise AxmlError("属性数量或属性大小非法")
            first = body + astart
            if first + acount * asize > cend:
                raise AxmlError("属性表超出块范围")
            el = Element(pool.get(ename) or "")
            for i in range(acount):
                ns, aname, raw, _, _, akind, aval = struct.unpack_from("<IIIHBBI", data, first + i * asize)
                known = _ATTRIBUTE_IDS.get(res_ids[aname]) if aname < len(res_ids) else None
                label, uri = known or pool.get(aname) or "", pool.get(ns)
                el.attributes[label if uri in (None, _ANDROID_NS) else f"{uri}:{label}"] = _attribute_value(pool, raw, akind, aval)
            if stack:
                stack[-1].children.append(el)
            elif root is not None:
                raise AxmlError("存在多个根元素")
            else:
                root = el
            stack.append(el)
        elif ctype == RES_XML_END_ELEMENT:
            if not stack:
                raise AxmlError("结束标签没有对应的开始标签")
            stack.pop()
        pos = cend
    if root is None:
        raise AxmlError("没有任何元素")
    if stack:
        raise AxmlError("元素没有闭合（文件被截断）")
    return root

def _text(v: Any) -> str | None:
    return v if isinstance(v, str) else None

def _qualified(pkg: str | None, name: str | None) -> str | None:
    if name is None or pkg is None:
        return name
    return pkg + name if name.startswith(".") else (name if "." in name else f"{pkg}.{name}")

def _int(v: Any) -> int | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    return int(v) if isinstance(v, str) and v.isascii() and v.isdigit() and len(v) <= 20 else None

def _flag(el: Element, name: str) -> bool | None:
    v = el.attributes.get(name)
    return v if isinstance(v, bool) else (v == "true" if isinstance(v, str) and v in ("true", "false") else None)

def _plain(v: Any) -> Any:
    return v if isinstance(v, (str, int, float, bool)) or v is None else str(v)

def _component_exported(tag: str, el: Element, target_sdk: int, has_filters: bool) -> tuple[bool, str]:
    if (exp := _flag(el, "exported")) is not None:
        return exp, "explicit"
    if tag == "provider":
        exp = target_sdk < _LEGACY_PROVIDER_SDK
        return exp, "legacy_provider_default" if exp else "provider_default"
    return has_filters, "intent_filter" if has_filters else "default"

def _component(tag: str, el: Element, pkg: str | None, target_sdk: int) -> dict[str, Any]:
    data_keys = ("scheme", "host", "port", "path", "pathPrefix", "pathPattern", "mimeType")
    filters = [
        {
            "actions": [a for c in f.find_all("action") if (a := _text(c.attributes.get("name")))],
            "categories": [a for c in f.find_all("category") if (a := _text(c.attributes.get("name")))],
            "data": [{k: c.attributes[k] for k in data_keys if k in c.attributes} for c in f.find_all("data")],
            "auto_verify": _flag(f, "autoVerify"), "priority": _int(f.attributes.get("priority")),
        }
        for f in el.find_all("intent-filter")
    ]
    exported, source = _component_exported(tag, el, target_sdk, bool(filters))
    row: dict[str, Any] = {
        "type": tag, "name": _qualified(pkg, _text(el.attributes.get("name"))),
        "exported": exported, "exported_source": source, "enabled": _flag(el, "enabled") is not False,
        "permission": _text(el.attributes.get("permission")), "process": _text(el.attributes.get("process")),
        "intent_filters": filters,
    }
    if tag == "activity-alias":
        row["target"] = _qualified(pkg, _text(el.attributes.get("targetActivity")))
    if tag == "provider":
        row.update({
            "authorities": _text(el.attributes.get("authorities")),
            "grant_uri_permissions": _flag(el, "grantUriPermissions"),
            "read_permission": _text(el.attributes.get("readPermission")),
            "write_permission": _text(el.attributes.get("writePermission")),
        })
    if tag in ("activity", "activity-alias"):
        row["launcher"] = any("android.intent.action.MAIN" in f["actions"] and "android.intent.category.LAUNCHER" in f["categories"] for f in filters)
    return row

def summarize_manifest(root: Element) -> dict[str, Any]:
    pkg = _text(root.attributes.get("package"))
    sdk = next(iter(root.find_all("uses-sdk")), None)
    min_sdk, target_sdk = (_int(sdk.attributes.get("minSdkVersion")) if sdk else None), (_int(sdk.attributes.get("targetSdkVersion")) if sdk else None)
    eff_target = target_sdk if target_sdk is not None else (min_sdk or 1)
    app = next(iter(root.find_all("application")), Element("application"))
    perms = [n for tag in ("uses-permission", "uses-permission-sdk-23") for x in root.find_all(tag) if (n := _text(x.attributes.get("name")))]
    comps: dict[str, list[dict[str, Any]]] = {k: [] for k in dict.fromkeys(_COMPONENT_TAGS.values())}
    totals, exp_counts = dict.fromkeys(comps, 0), dict.fromkeys(comps, 0)
    for child in app.children:
        if (grp := _COMPONENT_TAGS.get(child.name)) is None:
            continue
        totals[grp] += 1
        if len(comps[grp]) < _MAX_COMPONENTS:
            row = _component(child.name, child, pkg, eff_target)
            comps[grp].append(row)
            exp_counts[grp] += int(row["exported"])
        elif _component_exported(child.name, child, eff_target, any(x.name == "intent-filter" for x in child.children))[0]:
            exp_counts[grp] += 1
    cleartext = _flag(app, "usesCleartextTraffic")
    meta = [{"name": _text(x.attributes.get("name")), "value": _plain(x.attributes.get("value", x.attributes.get("resource")))} for x in app.find_all("meta-data")]
    return {
        "package": pkg, "version_code": _int(root.attributes.get("versionCode")),
        "version_code_major": _int(root.attributes.get("versionCodeMajor")),
        "version_name": _text(root.attributes.get("versionName")),
        "compile_sdk": _int(root.attributes.get("compileSdkVersion")),
        "min_sdk": min_sdk, "target_sdk": target_sdk,
        "max_sdk": _int(sdk.attributes.get("maxSdkVersion")) if sdk else None,
        "debuggable": _flag(app, "debuggable") is True,
        "allow_backup": _flag(app, "allowBackup") is not False,
        "uses_cleartext_traffic": cleartext if cleartext is not None else eff_target < _CLEARTEXT_DEFAULT_SDK,
        "network_security_config": _plain(app.attributes.get("networkSecurityConfig")),
        "test_only": _flag(app, "testOnly") is True, "extract_native_libs": _flag(app, "extractNativeLibs"),
        "has_code": _flag(app, "hasCode") is not False,
        "application_class": _qualified(pkg, _text(app.attributes.get("name"))),
        "app_component_factory": _text(app.attributes.get("appComponentFactory")),
        "permissions": perms[:_MAX_PERMISSIONS], "permissions_truncated": len(perms) > _MAX_PERMISSIONS,
        "custom_permissions": [{"name": _text(x.attributes.get("name")), "protection_level": _plain(x.attributes.get("protectionLevel"))} for x in root.find_all("permission")],
        "components": comps, "component_counts": totals, "exported_counts": exp_counts,
        "components_truncated": any(totals[k] > len(rows) for k, rows in comps.items()),
        "meta_data": meta[:_MAX_META_DATA], "meta_data_truncated": len(meta) > _MAX_META_DATA,
        "split": {"split": _text(root.attributes.get("split")), "config_for_split": _text(root.attributes.get("configForSplit")), "is_feature_split": _flag(root, "isFeatureSplit") is True},
    }

def _hash_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> str | None:
    digest = hashlib.sha256()
    try:
        with open_member(archive, info) as s:
            while chunk := s.read(_HASH_CHUNK):
                digest.update(chunk)
    except (ArchiveError, *MEMBER_READ_ERRORS):
        return None
    return digest.hexdigest()[:_HASH_PREFIX]

def _native_libraries(archive: zipfile.ZipFile) -> dict[str, Any]:
    by_abi: dict[str, list[dict[str, Any]]] = {}
    total, budget = 0, _MAX_HASH_TOTAL
    for info in archive.infolist():
        if info.is_dir() or (m := _NATIVE_LIBRARY.fullmatch(info.filename)) is None:
            continue
        total += 1
        if total > _MAX_LIBRARIES:
            continue
        digest = None
        if info.file_size <= _MAX_HASH_BYTES and info.file_size <= budget:
            budget -= info.file_size
            digest = _hash_member(archive, info)
        by_abi.setdefault(m.group(1), []).append({"path": info.filename, "name": m.group(2), "size_bytes": info.file_size, "stored": info.compress_type == zipfile.ZIP_STORED, "sha256_prefix": digest})
    return {"by_abi": by_abi, "abis": sorted(by_abi), "total": total, "truncated": total > _MAX_LIBRARIES}

def _dex_files(archive: zipfile.ZipFile) -> list[dict[str, Any]]:
    found = []
    for info in archive.infolist():
        if info.is_dir() or not _DEX.fullmatch(info.filename):
            continue
        row: dict[str, Any] = {"path": info.filename, "size_bytes": info.file_size}
        try:
            with open_member(archive, info) as s:
                head = s.read(0x70)
        except (ArchiveError, *MEMBER_READ_ERRORS):
            head = b""
        if len(head) >= 0x70 and head[:4] == b"dex\n":
            row["version"] = head[4:7].decode("ascii", errors="replace")
            row["strings"], _, _, _, row["methods"], row["classes"] = (struct.unpack_from("<I", head, o)[0] for o in (0x38, 0x40, 0x48, 0x50, 0x58, 0x60))
        found.append(row)
    return found

def _signing_block(path: Path) -> dict[str, Any]:
    absent: dict[str, Any] = {"present": False, "schemes": [], "ids": []}
    try:
        with path.open("rb") as s:
            size = s.seek(0, 2)
            s.seek(max(0, size - _EOCD_SCAN))
            tail = s.read()
            eocd = tail.rfind(b"PK\x05\x06")
            if eocd < 0 or eocd + 22 > len(tail):
                return absent
            directory = struct.unpack_from("<I", tail, eocd + 16)[0]
            if not 32 <= directory <= size:
                return absent
            s.seek(directory - 24)
            footer = s.read(24)
            if footer[8:] != _SIGNING_MAGIC:
                return absent
            block_size = struct.unpack_from("<Q", footer, 0)[0]
            start = directory - block_size - 8
            if block_size < 24 or start < 0:
                return absent
            ids, cursor, limit = [], start + 8, directory - 24
            while cursor + 12 <= limit and len(ids) < _MAX_SIGNING_PAIRS:
                s.seek(cursor)
                head = s.read(12)
                if len(head) < 12:
                    break
                length, pid = struct.unpack("<QI", head)
                if length < 4 or cursor + 8 + length > limit:
                    break
                ids.append(pid)
                cursor += 8 + length
    except OSError:
        return absent
    return {
        "present": True,
        "schemes": [n for pid in ids if (n := _SIGNING_IDS.get(pid)) and n.startswith("v")],
        "ids": [_SIGNING_IDS.get(pid, f"0x{pid:08x}") for pid in ids],
    }

def _split_hints(archive: zipfile.ZipFile, manifest: dict[str, Any] | None) -> list[str]:
    hints = []
    if nested := [n for n in archive.namelist() if "/" not in n and n.endswith(".apk")]:
        hints.append(f"压缩包根目录含 {len(nested)} 个嵌套 .apk（拆分 APK 或 .apks/.xapk 合集）")
    if manifest is not None:
        if manifest["split"]["split"] or manifest["split"]["config_for_split"]:
            hints.append("清单带 split 属性：这是拆分 APK 的一部分，原生库与代码可能在其他拆分里")
        if any(item["name"] in _SPLIT_HINT_META for item in manifest["meta_data"]):
            hints.append("清单声明了 Play 拆分元数据：完整应用由 base 与多个拆分组成")
        if not manifest["has_code"]:
            hints.append("hasCode=false：没有 DEX 代码，逻辑可能全在原生库里")
    return hints

def inspect_apk(path: Path) -> dict[str, Any]:
    with open_zip(path) as archive:
        names = archive.namelist()
        if "AndroidManifest.xml" not in names:
            raise ApkError("压缩包内没有 AndroidManifest.xml；这不是 APK")
        manifest, manifest_error = None, None
        try:
            manifest = summarize_manifest(parse_axml(read_member(archive, "AndroidManifest.xml", _MAX_MANIFEST_BYTES)))
        except (AxmlError, ArchiveError, struct.error, RecursionError) as err:
            manifest_error = "结构字段被截断" if isinstance(err, struct.error) else str(err)
        block = _signing_block(path)
        signers = [n for n in names if _V1_SIGNER.fullmatch(n)]
        return {
            "manifest": manifest, "manifest_error": manifest_error,
            "native_libraries": _native_libraries(archive), "dex_files": _dex_files(archive),
            "signing": {
                "v1": {"present": bool(signers), "signer_files": signers[:16], "manifest": "META-INF/MANIFEST.MF" in names},
                "signing_block": block, "v2": "v2" in block["schemes"],
                "v3": "v3" in block["schemes"] or "v3.1" in block["schemes"],
                "note": "只检查签名文件与签名块是否存在，不校验证书与摘要",
            },
            "split_hints": _split_hints(archive, manifest),
            "has_resources_arsc": "resources.arsc" in names, "member_count": len(names),
        }
