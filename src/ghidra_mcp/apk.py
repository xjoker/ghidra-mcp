"""APK 解析：纯 Python，不依赖 JVM；只读 zip 成员与签名块，二进制 AndroidManifest.xml 自行解码。

选择自带解码器而不用 Ghidra 的 AndroidXmlConvertor：apk_inspect 与 ipa_inspect 一样走控制通道，
不占用 JVM，也不会因为 Ghidra 对畸形输入的行为而卡住；解码器对每个块做边界校验，所有循环有上限。
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
import struct
from typing import Any
import zipfile

from .archives import MEMBER_READ_ERRORS, ArchiveError, open_zip, read_member

_MAX_MANIFEST_BYTES = 8 * 1024 * 1024
_MAX_STRINGS = 500_000
_MAX_NODES = 200_000
_MAX_DEPTH = 256
_MAX_ATTRIBUTES = 4096
_MAX_STRING_CHARS = 1 << 20
# 整个清单里所有字符串引用的总字符数：同一个长字符串被几万个属性引用时，解码树与输出都按引用计。
_MAX_REFERENCED_CHARS = 8 * 1024 * 1024
_MAX_COMPONENTS = 1000
_MAX_PERMISSIONS = 1000
_MAX_META_DATA = 200
_MAX_LIBRARIES = 2000
_MAX_HASH_BYTES = 128 * 1024 * 1024
_MAX_HASH_TOTAL = 512 * 1024 * 1024
_HASH_PREFIX = 16
_HASH_CHUNK = 1024 * 1024
_EOCD_SCAN = 65_557
_MAX_SIGNING_PAIRS = 64

RES_STRING_POOL = 0x0001
RES_XML = 0x0003
RES_XML_START_NAMESPACE = 0x0100
RES_XML_START_ELEMENT = 0x0102
RES_XML_END_ELEMENT = 0x0103
RES_XML_RESOURCE_MAP = 0x0180
UTF8_FLAG = 0x100
NO_INDEX = 0xFFFFFFFF

TYPE_REFERENCE, TYPE_ATTRIBUTE, TYPE_STRING, TYPE_FLOAT = 0x01, 0x02, 0x03, 0x04
TYPE_DIMENSION, TYPE_FRACTION, TYPE_INT_DEC, TYPE_INT_HEX, TYPE_BOOLEAN = (
    0x05,
    0x06,
    0x10,
    0x11,
    0x12,
)
_ANDROID_NS = "http://schemas.android.com/apk/res/android"

# 属性资源 ID 到名称：混淆过的清单可能把字符串池里的属性名改乱，资源 ID 仍然可信。
_ATTRIBUTE_IDS = {
    0x01010001: "label",
    0x01010003: "name",
    0x01010006: "permission",
    0x01010007: "readPermission",
    0x01010008: "writePermission",
    0x01010009: "protectionLevel",
    0x0101000C: "hasCode",
    0x0101000E: "enabled",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010011: "process",
    0x01010018: "authorities",
    0x0101001B: "grantUriPermissions",
    0x0101001C: "priority",
    0x01010024: "value",
    0x01010025: "resource",
    0x01010026: "mimeType",
    0x01010027: "scheme",
    0x01010028: "host",
    0x01010029: "port",
    0x0101002A: "path",
    0x0101002B: "pathPrefix",
    0x0101002C: "pathPattern",
    0x01010202: "targetActivity",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010272: "testOnly",
    0x01010280: "allowBackup",
    0x010102B7: "installLocation",
    0x010104EA: "extractNativeLibs",
    0x010104EB: "fullBackupContent",
    0x010104EC: "usesCleartextTraffic",
    0x010104EE: "autoVerify",
    0x01010527: "networkSecurityConfig",
    0x01010572: "compileSdkVersion",
    0x01010573: "compileSdkVersionCodename",
    0x0101057A: "appComponentFactory",
    0x01010603: "requestLegacyExternalStorage",
    0x0101063E: "dataExtractionRules",
}
_COMPONENT_TAGS = {
    "activity": "activities",
    "activity-alias": "activities",
    "service": "services",
    "receiver": "receivers",
    "provider": "providers",
}
_LEGACY_PROVIDER_SDK = 17
_CLEARTEXT_DEFAULT_SDK = 28


class AxmlError(ValueError):
    """二进制 XML 结构非法或超出资源上限。"""


class ApkError(ArchiveError):
    """输入不是可解析的 APK，或超出资源上限。"""


# ---- 二进制 XML ---------------------------------------------------------------------------------


@dataclass(slots=True)
class Element:
    name: str
    attributes: dict[str, Any] = field(default_factory=dict)
    children: list[Element] = field(default_factory=list)

    def find_all(self, name: str) -> list[Element]:
        return [child for child in self.children if child.name == name]


class _StringPool:
    def __init__(self, data: bytes, start: int, end: int) -> None:
        """`data[start:end]` 是字符串池块。"""

        if end - start < 28:
            raise AxmlError("字符串池头部被截断")
        count, _styles, flags, strings_start, _styles_start = struct.unpack_from(
            "<IIIII", data, start + 8
        )
        header_size = struct.unpack_from("<H", data, start + 2)[0]
        if count > _MAX_STRINGS:
            raise AxmlError("字符串池条目过多")
        offsets_at = start + header_size
        if offsets_at + count * 4 > end:
            raise AxmlError("字符串偏移表超出块范围")
        self._data = data
        self._end = end
        self._utf8 = bool(flags & UTF8_FLAG)
        self._base = start + strings_start
        if self._base > end:
            raise AxmlError("字符串区起点超出块范围")
        self._offsets = struct.unpack_from(f"<{count}I", data, offsets_at) if count else ()
        self._decoded: dict[int, str] = {}
        self._referenced_chars = 0

    def get(self, index: int) -> str | None:
        """第 index 个字符串；每个下标只解码一次，所有引用的总字符数有上限。"""

        if index == NO_INDEX:
            return None
        text = self._decoded.get(index)
        if text is None:
            text = self._decoded[index] = self._decode(index)
        self._referenced_chars += len(text)
        if self._referenced_chars > _MAX_REFERENCED_CHARS:
            raise AxmlError("清单引用的字符串总量超过上限")
        return text

    def _decode(self, index: int) -> str:
        if not 0 <= index < len(self._offsets):
            raise AxmlError("字符串索引越界")
        position = self._base + self._offsets[index]
        if position >= self._end:
            raise AxmlError("字符串偏移超出块范围")
        return self._utf8_at(position) if self._utf8 else self._utf16_at(position)

    def _length(self, position: int, wide: bool) -> tuple[int, int]:
        """变长长度前缀：高位置位时用两个单位表示。返回 (长度, 前缀字节数)。"""

        if wide:
            if position + 2 > self._end:
                raise AxmlError("字符串长度被截断")
            first = struct.unpack_from("<H", self._data, position)[0]
            if first & 0x8000:
                if position + 4 > self._end:
                    raise AxmlError("字符串长度被截断")
                second = struct.unpack_from("<H", self._data, position + 2)[0]
                return ((first & 0x7FFF) << 16) | second, 4
            return first, 2
        if position + 1 > self._end:
            raise AxmlError("字符串长度被截断")
        first = self._data[position]
        if first & 0x80:
            if position + 2 > self._end:
                raise AxmlError("字符串长度被截断")
            return ((first & 0x7F) << 8) | self._data[position + 1], 2
        return first, 1

    def _utf16_at(self, position: int) -> str:
        length, prefix = self._length(position, True)
        if length > _MAX_STRING_CHARS:
            raise AxmlError("字符串过长")
        start = position + prefix
        if start + length * 2 > self._end:
            raise AxmlError("字符串超出块范围")
        return self._data[start : start + length * 2].decode("utf-16-le", errors="replace")

    def _utf8_at(self, position: int) -> str:
        _chars, first = self._length(position, False)
        size, second = self._length(position + first, False)
        if size > _MAX_STRING_CHARS:
            raise AxmlError("字符串过长")
        start = position + first + second
        if start + size > self._end:
            raise AxmlError("字符串超出块范围")
        return self._data[start : start + size].decode("utf-8", errors="replace")


def _attribute_value(pool: _StringPool, raw: int, kind: int, data: int) -> Any:
    if kind == TYPE_STRING:
        return pool.get(data)
    if kind == TYPE_BOOLEAN:
        return data != 0
    if kind in (TYPE_INT_DEC, TYPE_INT_HEX):
        return data - (1 << 32) if data >= 1 << 31 else data
    if kind == TYPE_REFERENCE:
        return f"@0x{data:08x}"
    if kind == TYPE_ATTRIBUTE:
        return f"?0x{data:08x}"
    if kind == TYPE_FLOAT:
        return struct.unpack("<f", struct.pack("<I", data))[0]
    if kind in (TYPE_DIMENSION, TYPE_FRACTION):
        return f"0x{data:08x}"
    if 0x1C <= kind <= 0x1F:
        return f"#{data:08x}"
    text = pool.get(raw)
    return text if text is not None else data


def parse_axml(data: bytes) -> Element:
    """解码二进制 AndroidManifest.xml 为元素树；任何结构问题抛 AxmlError。"""

    if len(data) < 8:
        raise AxmlError("数据过短，不是二进制 XML")
    kind, header_size, size = struct.unpack_from("<HHI", data, 0)
    if kind != RES_XML or header_size < 8:
        raise AxmlError("文件头不是二进制 XML（缺少 RES_XML 标记）")
    if size > len(data):
        raise AxmlError("文件声明的大小超过实际数据")
    end = size
    pool: _StringPool | None = None
    resource_ids: tuple[int, ...] = ()
    root: Element | None = None
    stack: list[Element] = []
    nodes = 0
    position = header_size
    while position + 8 <= end:
        chunk_type, chunk_header, chunk_size = struct.unpack_from("<HHI", data, position)
        if chunk_header < 8 or chunk_size < chunk_header or position + chunk_size > end:
            raise AxmlError("块头或块大小非法，或块超出文件范围")
        chunk_end = position + chunk_size
        if chunk_type == RES_STRING_POOL:
            pool = _StringPool(data, position, chunk_end)
        elif chunk_type == RES_XML_RESOURCE_MAP:
            count = (chunk_size - chunk_header) // 4
            resource_ids = struct.unpack_from(f"<{count}I", data, position + chunk_header)
        elif chunk_type == RES_XML_START_ELEMENT:
            if pool is None:
                raise AxmlError("元素出现在字符串池之前")
            nodes += 1
            if nodes > _MAX_NODES or len(stack) >= _MAX_DEPTH:
                raise AxmlError("元素数量或嵌套深度超过上限")
            element = _start_element(data, position, chunk_header, chunk_end, pool, resource_ids)
            if stack:
                stack[-1].children.append(element)
            elif root is not None:
                raise AxmlError("存在多个根元素")
            else:
                root = element
            stack.append(element)
        elif chunk_type == RES_XML_END_ELEMENT:
            if not stack:
                raise AxmlError("结束标签没有对应的开始标签")
            stack.pop()
        position = chunk_end
    if root is None:
        raise AxmlError("没有任何元素")
    if stack:
        raise AxmlError("元素没有闭合（文件被截断）")
    return root


def _start_element(
    data: bytes,
    position: int,
    header_size: int,
    end: int,
    pool: _StringPool,
    resource_ids: tuple[int, ...],
) -> Element:
    body = position + 16  # 节点头：块头 8 字节 + 行号 4 + 注释 4
    if body + 20 > end:
        raise AxmlError("元素头被截断")
    _ns, name, attribute_start, attribute_size, count, _id, _class, _style = struct.unpack_from(
        "<IIHHHHHH", data, body
    )
    if count > _MAX_ATTRIBUTES or (count and attribute_size < 20):
        raise AxmlError("属性数量或属性大小非法")
    first = body + attribute_start
    if first + count * attribute_size > end:
        raise AxmlError("属性表超出块范围")
    element = Element(pool.get(name) or "")
    for index in range(count):
        at = first + index * attribute_size
        namespace, attr_name, raw, _size, _res, kind, value = struct.unpack_from(
            "<IIIHBBI", data, at
        )
        known = (
            _ATTRIBUTE_IDS.get(resource_ids[attr_name]) if attr_name < len(resource_ids) else None
        )
        label = known or pool.get(attr_name) or ""
        uri = pool.get(namespace)
        key = label if uri in (None, _ANDROID_NS) else f"{uri}:{label}"
        element.attributes[key] = _attribute_value(pool, raw, kind, value)
    return element


# ---- 清单语义 -----------------------------------------------------------------------------------


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _qualified(package: str | None, name: str | None) -> str | None:
    if name is None or package is None:
        return name
    if name.startswith("."):
        return package + name
    return name if "." in name else f"{package}.{name}"


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def _flag(element: Element, name: str) -> bool | None:
    value = element.attributes.get(name)
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value in ("true", "false"):
        return value == "true"
    return None


def _intent_filters(component: Element) -> list[dict[str, Any]]:
    filters = []
    for item in component.find_all("intent-filter"):
        data = [
            {
                key: child.attributes[key]
                for key in (
                    "scheme",
                    "host",
                    "port",
                    "path",
                    "pathPrefix",
                    "pathPattern",
                    "mimeType",
                )
                if key in child.attributes
            }
            for child in item.find_all("data")
        ]
        filters.append(
            {
                "actions": [
                    a for c in item.find_all("action") if (a := _text(c.attributes.get("name")))
                ],
                "categories": [
                    a for c in item.find_all("category") if (a := _text(c.attributes.get("name")))
                ],
                "data": data,
                "auto_verify": _flag(item, "autoVerify"),
                "priority": _int(item.attributes.get("priority")),
            }
        )
    return filters


def _component_exported(
    tag: str, element: Element, target_sdk: int, has_filters: bool
) -> tuple[bool, str]:
    explicit = _flag(element, "exported")
    if explicit is not None:
        return explicit, "explicit"
    if tag == "provider":
        exported = target_sdk < _LEGACY_PROVIDER_SDK
        return exported, "legacy_provider_default" if exported else "provider_default"
    return has_filters, "intent_filter" if has_filters else "default"


def _component(tag: str, element: Element, package: str | None, target_sdk: int) -> dict[str, Any]:
    filters = _intent_filters(element)
    exported, source = _component_exported(tag, element, target_sdk, bool(filters))
    row: dict[str, Any] = {
        "type": tag,
        "name": _qualified(package, _text(element.attributes.get("name"))),
        "exported": exported,
        "exported_source": source,
        "enabled": _flag(element, "enabled") is not False,
        "permission": _text(element.attributes.get("permission")),
        "process": _text(element.attributes.get("process")),
        "intent_filters": filters,
    }
    if tag == "activity-alias":
        row["target"] = _qualified(package, _text(element.attributes.get("targetActivity")))
    if tag == "provider":
        row["authorities"] = _text(element.attributes.get("authorities"))
        row["grant_uri_permissions"] = _flag(element, "grantUriPermissions")
        row["read_permission"] = _text(element.attributes.get("readPermission"))
        row["write_permission"] = _text(element.attributes.get("writePermission"))
    if tag in ("activity", "activity-alias"):
        row["launcher"] = any(
            "android.intent.action.MAIN" in item["actions"]
            and "android.intent.category.LAUNCHER" in item["categories"]
            for item in filters
        )
    return row


def summarize_manifest(root: Element) -> dict[str, Any]:
    """清单元素树转成 JSON 友好的摘要；缺省值按 Android 的规则解析。"""

    package = _text(root.attributes.get("package"))
    sdk = next(iter(root.find_all("uses-sdk")), None)
    min_sdk = _int(sdk.attributes.get("minSdkVersion")) if sdk else None
    target_sdk = _int(sdk.attributes.get("targetSdkVersion")) if sdk else None
    effective_target = target_sdk if target_sdk is not None else (min_sdk or 1)
    application = next(iter(root.find_all("application")), Element("application"))
    permissions = [
        name
        for tag in ("uses-permission", "uses-permission-sdk-23")
        for item in root.find_all(tag)
        if (name := _text(item.attributes.get("name")))
    ]
    components: dict[str, list[dict[str, Any]]] = {
        kind: [] for kind in dict.fromkeys(_COMPONENT_TAGS.values())
    }
    totals = dict.fromkeys(components, 0)
    exported_counts = dict.fromkeys(components, 0)
    for child in application.children:
        group = _COMPONENT_TAGS.get(child.name)
        if group is None:
            continue
        totals[group] += 1
        if len(components[group]) < _MAX_COMPONENTS:
            row = _component(child.name, child, package, effective_target)
            components[group].append(row)
            if row["exported"]:
                exported_counts[group] += 1
        else:
            has_filters = any(item.name == "intent-filter" for item in child.children)
            if _component_exported(child.name, child, effective_target, has_filters)[0]:
                exported_counts[group] += 1
    cleartext = _flag(application, "usesCleartextTraffic")
    backup = _flag(application, "allowBackup")
    meta = [
        {
            "name": _text(item.attributes.get("name")),
            "value": _plain(item.attributes.get("value", item.attributes.get("resource"))),
        }
        for item in application.find_all("meta-data")
    ]
    return {
        "package": package,
        "version_code": _int(root.attributes.get("versionCode")),
        "version_code_major": _int(root.attributes.get("versionCodeMajor")),
        "version_name": _text(root.attributes.get("versionName")),
        "compile_sdk": _int(root.attributes.get("compileSdkVersion")),
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "max_sdk": _int(sdk.attributes.get("maxSdkVersion")) if sdk else None,
        "debuggable": _flag(application, "debuggable") is True,
        "allow_backup": backup is not False,
        "uses_cleartext_traffic": (
            cleartext if cleartext is not None else effective_target < _CLEARTEXT_DEFAULT_SDK
        ),
        "network_security_config": _plain(application.attributes.get("networkSecurityConfig")),
        "test_only": _flag(application, "testOnly") is True,
        "extract_native_libs": _flag(application, "extractNativeLibs"),
        "has_code": _flag(application, "hasCode") is not False,
        "application_class": _qualified(package, _text(application.attributes.get("name"))),
        "app_component_factory": _text(application.attributes.get("appComponentFactory")),
        "permissions": permissions[:_MAX_PERMISSIONS],
        "permissions_truncated": len(permissions) > _MAX_PERMISSIONS,
        "custom_permissions": [
            {
                "name": _text(item.attributes.get("name")),
                "protection_level": _plain(item.attributes.get("protectionLevel")),
            }
            for item in root.find_all("permission")
        ],
        "components": components,
        "component_counts": totals,
        "exported_counts": exported_counts,
        "components_truncated": any(totals[kind] > len(rows) for kind, rows in components.items()),
        "meta_data": meta[:_MAX_META_DATA],
        "meta_data_truncated": len(meta) > _MAX_META_DATA,
        "split": {
            "split": _text(root.attributes.get("split")),
            "config_for_split": _text(root.attributes.get("configForSplit")),
            "is_feature_split": _flag(root, "isFeatureSplit") is True,
        },
    }


def _plain(value: Any) -> Any:
    return value if isinstance(value, (str, int, float, bool)) or value is None else str(value)


# ---- zip 层 -------------------------------------------------------------------------------------

_NATIVE_LIBRARY = re.compile(r"lib/([^/]+)/([^/]+\.so)")
_DEX = re.compile(r"classes\d*\.dex")
_V1_SIGNER = re.compile(r"META-INF/[^/]+\.(RSA|DSA|EC)", re.IGNORECASE)
_SIGNING_MAGIC = b"APK Sig Block 42"
_SIGNING_IDS = {
    0x7109871A: "v2",
    0xF05368C0: "v3",
    0x1B93AD61: "v3.1",
    0x6DFF800D: "source_stamp_v2",
    0x2B09189E: "source_stamp_v1",
    0x42726577: "verity_padding",
    0x71777777: "google_play_frosting",
}
_SPLIT_HINT_META = ("com.android.vending.splits.required", "com.android.dynamic.apk.fused.modules")


def _hash_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> str | None:
    digest = hashlib.sha256()
    try:
        with archive.open(info) as stream:
            while chunk := stream.read(_HASH_CHUNK):
                digest.update(chunk)
    except MEMBER_READ_ERRORS:
        return None
    return digest.hexdigest()[:_HASH_PREFIX]


def _native_libraries(archive: zipfile.ZipFile) -> dict[str, Any]:
    by_abi: dict[str, list[dict[str, Any]]] = {}
    total = 0
    budget = _MAX_HASH_TOTAL
    for info in archive.infolist():
        match = _NATIVE_LIBRARY.fullmatch(info.filename)
        if match is None or info.is_dir():
            continue
        total += 1
        if total > _MAX_LIBRARIES:
            continue
        digest = None
        if info.file_size <= _MAX_HASH_BYTES and info.file_size <= budget:
            budget -= info.file_size
            digest = _hash_member(archive, info)
        by_abi.setdefault(match.group(1), []).append(
            {
                "path": info.filename,
                "name": match.group(2),
                "size_bytes": info.file_size,
                "stored": info.compress_type == zipfile.ZIP_STORED,
                "sha256_prefix": digest,
            }
        )
    return {
        "by_abi": by_abi,
        "abis": sorted(by_abi),
        "total": total,
        "truncated": total > _MAX_LIBRARIES,
    }


def _dex_files(archive: zipfile.ZipFile) -> list[dict[str, Any]]:
    found = []
    for info in archive.infolist():
        if not _DEX.fullmatch(info.filename) or info.is_dir():
            continue
        row: dict[str, Any] = {"path": info.filename, "size_bytes": info.file_size}
        try:
            with archive.open(info) as stream:
                head = stream.read(0x70)
        except MEMBER_READ_ERRORS:
            head = b""
        if len(head) >= 0x70 and head[:4] == b"dex\n":
            row["version"] = head[4:7].decode("ascii", errors="replace")
            row["strings"], _t, _p, _f, row["methods"], row["classes"] = (
                struct.unpack_from("<I", head, offset)[0]
                for offset in (0x38, 0x40, 0x48, 0x50, 0x58, 0x60)
            )
        found.append(row)
    return found


def _signing_block(path: Path) -> dict[str, Any]:
    """APK 签名块里的条目 ID；不校验证书。找不到签名块时 present 为 False。"""

    absent: dict[str, Any] = {"present": False, "schemes": [], "ids": []}
    try:
        with path.open("rb") as stream:
            stream.seek(0, 2)
            size = stream.tell()
            stream.seek(max(0, size - _EOCD_SCAN))
            tail = stream.read()
            eocd = tail.rfind(b"PK\x05\x06")
            if eocd < 0 or eocd + 22 > len(tail):
                return absent
            directory = struct.unpack_from("<I", tail, eocd + 16)[0]
            if directory < 32 or directory > size:
                return absent
            stream.seek(directory - 24)
            footer = stream.read(24)
            if footer[8:] != _SIGNING_MAGIC:
                return absent
            block_size = struct.unpack_from("<Q", footer, 0)[0]
            start = directory - block_size - 8
            if block_size < 24 or start < 0:
                return absent
            ids: list[int] = []
            cursor, limit = start + 8, directory - 24
            while cursor + 12 <= limit and len(ids) < _MAX_SIGNING_PAIRS:
                stream.seek(cursor)
                head = stream.read(12)
                if len(head) < 12:
                    break
                length, pair_id = struct.unpack("<QI", head)
                if length < 4 or cursor + 8 + length > limit:
                    break
                ids.append(pair_id)
                cursor += 8 + length
    except OSError:
        return absent
    schemes = [
        name for pair_id in ids if (name := _SIGNING_IDS.get(pair_id)) and name.startswith("v")
    ]
    return {
        "present": True,
        "schemes": schemes,
        "ids": [_SIGNING_IDS.get(pair_id, f"0x{pair_id:08x}") for pair_id in ids],
    }


def _signing(archive: zipfile.ZipFile, path: Path) -> dict[str, Any]:
    names = archive.namelist()
    block = _signing_block(path)
    return {
        "v1": {
            "present": any(_V1_SIGNER.fullmatch(name) for name in names),
            "signer_files": [name for name in names if _V1_SIGNER.fullmatch(name)][:16],
            "manifest": "META-INF/MANIFEST.MF" in names,
        },
        "signing_block": block,
        "v2": "v2" in block["schemes"],
        "v3": "v3" in block["schemes"] or "v3.1" in block["schemes"],
        "note": "只检查签名文件与签名块是否存在，不校验证书与摘要",
    }


def _split_hints(archive: zipfile.ZipFile, manifest: dict[str, Any] | None) -> list[str]:
    hints = []
    nested = [name for name in archive.namelist() if "/" not in name and name.endswith(".apk")]
    if nested:
        hints.append(f"压缩包根目录含 {len(nested)} 个嵌套 .apk（拆分 APK 或 .apks/.xapk 合集）")
    if manifest is not None:
        split = manifest["split"]
        if split["split"] or split["config_for_split"]:
            hints.append("清单带 split 属性：这是拆分 APK 的一部分，原生库与代码可能在其他拆分里")
        if any(item["name"] in _SPLIT_HINT_META for item in manifest["meta_data"]):
            hints.append("清单声明了 Play 拆分元数据：完整应用由 base 与多个拆分组成")
        if not manifest["has_code"]:
            hints.append("hasCode=false：没有 DEX 代码，逻辑可能全在原生库里")
    return hints


def inspect_apk(path: Path) -> dict[str, Any]:
    """APK 的清单摘要、原生库、DEX、签名与拆分提示。清单损坏时返回 manifest_error 而不是整体失败。"""

    with open_zip(path) as archive:
        if "AndroidManifest.xml" not in archive.namelist():
            raise ApkError("压缩包内没有 AndroidManifest.xml；这不是 APK")
        manifest: dict[str, Any] | None = None
        manifest_error: str | None = None
        try:
            manifest = summarize_manifest(
                parse_axml(read_member(archive, "AndroidManifest.xml", _MAX_MANIFEST_BYTES))
            )
        except (AxmlError, ArchiveError, struct.error, RecursionError) as error:
            manifest_error = str(error) if not isinstance(error, struct.error) else "结构字段被截断"
        report = {
            "manifest": manifest,
            "manifest_error": manifest_error,
            "native_libraries": _native_libraries(archive),
            "dex_files": _dex_files(archive),
            "signing": _signing(archive, path),
            "split_hints": _split_hints(archive, manifest),
            "has_resources_arsc": "resources.arsc" in archive.namelist(),
            "member_count": len(archive.infolist()),
        }
    return report
