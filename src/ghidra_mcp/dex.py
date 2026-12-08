"""从 DEX 里找出 Java 端声明的 native 方法：类、方法名、描述符、是否 static。

只读 header、string/type/proto/method 表与 class_data，不解析字节码。DEX 来自用户上传的 APK，
按恶意输入处理：每个表先核对边界，class_data 偏移去重，并给逐项解析设总工作量上限，
所以耗时与内存都随文件大小线性增长，越界或超限时抛 DexError。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
import struct
import tempfile

from . import archives, jni

MAX_DEX_BYTES = 64 * 1024 * 1024
MAX_NATIVE_METHODS = 50_000
MAX_DEX_FILES = 64
MAX_DEX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_SET_APKS = 64  # APK 合集里最多读几个 APK
MAX_SET_APK_BYTES = 1024 * 1024 * 1024  # 合集里单个 APK 解压后的上限
MAX_CLASS_DATA_ENTRIES = 4_000_000  # 所有 class_data 里逐项读过的字段与方法总数
_MAX_STRING_BYTES = 4096
# magic、file_size、header_size、endian_tag，然后是 link、map 与六张表的 (size, off)
_HEADER = struct.Struct("<8s24xIII16I")
_ENDIAN_TAG = 0x12345678
_ACC_STATIC = 0x0008
_ACC_NATIVE = 0x0100
_DEX_MEMBER = re.compile(r"classes\d*\.dex")
_BUNDLE_DEX_MEMBER = re.compile(r"[^/]+/dex/classes\d*\.dex")  # AAB：<模块>/dex/classes*.dex
_NESTED_APK = re.compile(r"(?:[^/]+/)?[^/]+\.apk")


class DexError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class NativeDeclaration:
    java_class: str  # a.b.Outer$Inner
    method: str
    descriptor: jni.MethodDescriptor
    static: bool


@dataclass(slots=True)
class JavaNatives:
    """一个 APK 里所有 classes*.dex 的 native 声明；读不了的 DEX 记在 errors 里，其余照用。"""

    dex_files: list[str] = field(default_factory=list)
    declarations: list[NativeDeclaration] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    truncated: bool = False  # DEX 个数、总字节数或声明数超限，后面的没读
    dex_bytes: int = 0
    dex_seen: int = 0
    _index: dict[tuple[str, str], list[NativeDeclaration]] | None = None

    def lookup(self, java_class: str, method: str) -> list[NativeDeclaration]:
        if self._index is None:
            self._index = {}
            for item in self.declarations:
                self._index.setdefault((item.java_class, item.method), []).append(item)
        return self._index.get((java_class, method), [])

    def summary(self) -> dict[str, object]:
        return {
            "dex_files": self.dex_files,
            "native_declarations": len(self.declarations),
            "errors": self.errors,
            "truncated": self.truncated,
        }


def natives_in_archive(
    path: Path, *, bundle: bool = False, found: JavaNatives | None = None, prefix: str = ""
) -> JavaNatives:
    """读 APK 的 classes*.dex，或 AAB 各模块的 dex/classes*.dex。

    found 跨多个压缩包累计：合计最多 MAX_DEX_FILES 个 DEX、MAX_DEX_TOTAL_BYTES 字节、
    MAX_NATIVE_METHODS 个声明；prefix 加在记下的 DEX 路径前，如 "base.apk!/"。
    """

    found = JavaNatives() if found is None else found
    pattern = _BUNDLE_DEX_MEMBER if bundle else _DEX_MEMBER
    with archives.open_zip(path) as archive:
        members = [
            info
            for info in archive.infolist()
            if pattern.fullmatch(info.filename) and not info.is_dir()
        ]
        # base 模块在前，再按 classes、classes2 … 的顺序
        members.sort(
            key=lambda info: (
                not info.filename.startswith(("classes", "base/")),
                len(info.filename),
                info.filename,
            )
        )
        for info in members:
            if found.truncated:
                break
            remaining = MAX_DEX_TOTAL_BYTES - found.dex_bytes
            if found.dex_seen >= MAX_DEX_FILES or info.file_size > remaining:
                found.truncated = True
                break
            found.dex_seen += 1
            name = prefix + info.filename
            try:
                data = archives.read_member(archive, info.filename, min(MAX_DEX_BYTES, remaining))
                found.dex_bytes += len(data)
                found.declarations += native_methods(data)
            except (archives.ArchiveError, DexError) as error:
                found.errors.append(f"{name}：{error}")
                continue
            found.dex_files.append(name)
            if len(found.declarations) > MAX_NATIVE_METHODS:
                del found.declarations[MAX_NATIVE_METHODS:]
                found.truncated = True
    return found


def natives_in_apk_set(path: Path) -> JavaNatives:
    """APK 合集（.xapk、.apks、.apkm）里每个 APK 的 DEX：base 与功能拆分有代码，ABI 拆分只有原生库。

    每个内层 APK 先复制到临时文件（解压后最多 MAX_SET_APK_BYTES），再按普通 APK 读，
    所以内层的 zip 目录同样先过 open_zip 的上限。
    """

    found = JavaNatives()
    with archives.open_zip(path) as archive, tempfile.TemporaryDirectory() as scratch:
        nested = [
            info
            for info in archive.infolist()
            if _NESTED_APK.fullmatch(info.filename) and not info.is_dir()
        ]
        nested.sort(key=lambda info: ("base" not in info.filename.lower(), info.filename))
        for index, info in enumerate(nested):
            if index >= MAX_SET_APKS or found.truncated:
                found.truncated = True
                break
            copy = Path(scratch) / "member.apk"
            try:
                archives.copy_member(archive, info.filename, copy, MAX_SET_APK_BYTES)
                natives_in_archive(copy, found=found, prefix=f"{info.filename}!/")
            except archives.ArchiveError as error:
                found.errors.append(f"{info.filename}：{error}")
            finally:
                copy.unlink(missing_ok=True)
    return found


def native_methods(data: bytes) -> list[NativeDeclaration]:
    """DEX 里所有 native 方法的声明，按出现顺序；名字或描述符读不懂的方法略过。"""

    return _Dex(data).natives()


class _Dex:
    def __init__(self, data: bytes) -> None:
        if len(data) > MAX_DEX_BYTES:
            raise DexError(f"DEX 超过 {MAX_DEX_BYTES} 字节")
        if len(data) < _HEADER.size or data[:4] != b"dex\n" or data[7] != 0:
            raise DexError("不是 DEX 文件")
        fields = _HEADER.unpack_from(data)
        header_size, endian = fields[2], fields[3]
        if endian != _ENDIAN_TAG or header_size < _HEADER.size:
            raise DexError("DEX 头部不受支持（字节序标记或头部长度不对）")
        self.data = data
        (self.strings, self.strings_at, self.types, self.types_at, self.protos, self.protos_at,
         _, _, self.methods, self.methods_at, self.classes, self.classes_at) = fields[7:19]  # fmt: skip
        self._cache: dict[int, str | None] = {}
        for offset, count, item, what in (
            (self.strings_at, self.strings, 4, "string_ids"),
            (self.types_at, self.types, 4, "type_ids"),
            (self.protos_at, self.protos, 12, "proto_ids"),
            (self.methods_at, self.methods, 8, "method_ids"),
            (self.classes_at, self.classes, 32, "class_defs"),
        ):
            self._table(offset, count, item, what)

    # ---- 底层读取 -------------------------------------------------------------------------------

    def _table(self, offset: int, count: int, item: int, what: str) -> None:
        if count and (offset <= 0 or offset + count * item > len(self.data)):
            raise DexError(f"DEX 的 {what} 表越界")

    def _u32(self, offset: int) -> int:
        if not 0 <= offset <= len(self.data) - 4:
            raise DexError("DEX 读取越界")
        return int.from_bytes(self.data[offset : offset + 4], "little")

    def _u16(self, offset: int) -> int:
        if not 0 <= offset <= len(self.data) - 2:
            raise DexError("DEX 读取越界")
        return int.from_bytes(self.data[offset : offset + 2], "little")

    def _uleb(self, offset: int) -> tuple[int, int]:
        value = 0
        for index in range(5):
            if offset + index >= len(self.data):
                raise DexError("DEX 的 uleb128 越界")
            byte = self.data[offset + index]
            value |= (byte & 0x7F) << (7 * index)
            if byte < 0x80:
                return value & 0xFFFFFFFF, offset + index + 1
        raise DexError("DEX 的 uleb128 超过 5 字节")

    # ---- 表项 -----------------------------------------------------------------------------------

    def _string(self, index: int) -> str | None:
        if index >= self.strings:
            raise DexError("DEX 的字符串索引越界")
        if index not in self._cache:
            _, start = self._uleb(self._u32(self.strings_at + 4 * index))
            end = self.data.find(b"\0", start, start + _MAX_STRING_BYTES + 1)
            self._cache[index] = None if end < 0 else jni._modified_utf8(self.data[start:end])
        return self._cache[index]

    def _type(self, index: int) -> str | None:
        if index >= self.types:
            raise DexError("DEX 的类型索引越界")
        return self._string(self._u32(self.types_at + 4 * index))

    def _descriptor(self, proto: int) -> jni.MethodDescriptor | None:
        if proto >= self.protos:
            raise DexError("DEX 的原型索引越界")
        base = self.protos_at + 12 * proto
        result, parameters = self._type(self._u32(base + 4)), self._u32(base + 8)
        arguments: list[str | None] = []
        if parameters:
            count = self._u32(parameters)
            self._table(parameters + 4, count, 2, "type_list")
            arguments = [self._type(self._u16(parameters + 4 + 2 * i)) for i in range(count)]
        if result is None or any(item is None for item in arguments):
            return None
        return jni.parse_method_descriptor(f"({''.join(arguments)}){result}")  # type: ignore[arg-type]

    def _declaration(self, method: int, flags: int) -> NativeDeclaration | None:
        if method >= self.methods:
            raise DexError("DEX 的方法索引越界")
        base = self.methods_at + 8 * method
        owner, name = self._type(self._u16(base)), self._string(self._u32(base + 4))
        parsed = self._descriptor(self._u16(base + 2))
        if owner is None or name is None or parsed is None:
            return None
        if len(owner) < 3 or not (owner.startswith("L") and owner.endswith(";")):
            return None
        java_class = owner[1:-1].replace("/", ".")
        return NativeDeclaration(java_class, name, parsed, bool(flags & _ACC_STATIC))

    # ---- class_data -----------------------------------------------------------------------------

    def natives(self) -> list[NativeDeclaration]:
        found: list[NativeDeclaration] = []
        visited: set[int] = set()
        budget = MAX_CLASS_DATA_ENTRIES
        for index in range(self.classes):
            position = self._u32(self.classes_at + 32 * index + 24)
            if position == 0 or position in visited:
                continue
            visited.add(position)
            counts = []
            for _ in range(4):
                value, position = self._uleb(position)
                counts.append(value)
            fields, direct, virtual = counts[0] + counts[1], counts[2], counts[3]
            if (fields + direct + virtual) * 2 > len(self.data) - position:
                raise DexError("DEX 的 class_data 项数超出文件")  # 每项至少两个 uleb128 字节
            budget -= fields + direct + virtual
            if budget < 0:
                raise DexError(f"DEX 的 class_data 总项数超过 {MAX_CLASS_DATA_ENTRIES}")
            for _ in range(2 * fields):
                _, position = self._uleb(position)
            for group in (direct, virtual):
                method = 0
                for _ in range(group):
                    step, position = self._uleb(position)
                    flags, position = self._uleb(position)
                    _, position = self._uleb(position)
                    method += step
                    if not flags & _ACC_NATIVE:
                        continue
                    declaration = self._declaration(method, flags)
                    if declaration is not None:
                        found.append(declaration)
                        if len(found) > MAX_NATIVE_METHODS:
                            raise DexError(f"DEX 的 native 方法超过 {MAX_NATIVE_METHODS} 个")
        return found
