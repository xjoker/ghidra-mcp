"""跨二进制导入解析：把一个程序的导入符号对到同一压缩包里兄弟程序的导出。纯逻辑，不触碰 Ghidra。

同一组 = 用 program_open(file_id=<压缩包>, member=...) 打开、共享同一个压缩包 file_id 的程序：
IPA 的主程序与内嵌框架，APK 的各个 .so（DT_NEEDED 指向的库）。
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import PurePosixPath
import re

OBJC_CLASS_PREFIX = "_OBJC_CLASS_$_"
_UNKNOWN_LIBRARIES = {"", "<external>", "external"}
_VERSION_SUFFIX = re.compile(r"(\.so)(\.\d+)+$")


@dataclass(frozen=True, slots=True)
class Sibling:
    program_id: str
    member: str | None
    identifiers: frozenset[str]
    arch: str | None = None  # 见 arch_key；APK 的 lib/<abi>/ 下同名库各有一份


@dataclass(frozen=True, slots=True)
class ImportEntry:
    name: str
    library: str | None
    address: str | None = None


@dataclass(frozen=True, slots=True)
class ExportMatch:
    program_id: str
    member: str | None
    address: str
    symbol: str
    function: str | None
    library_matched: bool


@dataclass(slots=True)
class Resolution:
    name: str
    library: str | None
    address: str | None
    kind: str
    matches: list[ExportMatch] = field(default_factory=list)

    def to_json(self) -> dict[str, object]:
        return {
            "name": self.name,
            "library": self.library,
            "import_address": self.address,
            "kind": self.kind,
            "objc_class": (
                self.name.removeprefix(OBJC_CLASS_PREFIX) if self.kind == "objc_class" else None
            ),
            "resolved": [
                {
                    "program_id": item.program_id,
                    "member": item.member,
                    "address": item.address,
                    "symbol": item.symbol,
                    "function": item.function,
                    "library_matched": item.library_matched,
                }
                for item in self.matches
            ],
        }


def library_key(library: str | None) -> str | None:
    """库名的比较键：去掉目录，小写，去掉 .so 的版本号后缀；未知库返回 None。"""

    if library is None or library.strip().lower() in _UNKNOWN_LIBRARIES:
        return None
    base = PurePosixPath(library.strip().replace("\\", "/")).name.lower()
    return _VERSION_SUFFIX.sub(r"\1", base)


def sibling_identifiers(member: str | None, *extra: str | None) -> frozenset[str]:
    """兄弟程序能被导入库名指到的各种名字：成员文件名、所在 .framework 目录名及额外名字（如 soname）。"""

    names: set[str] = set()
    if member:
        path = PurePosixPath(member)
        names.add(path.name)
        for part in path.parts:
            if part.endswith((".framework", ".appex")):
                names.add(part.rsplit(".", 1)[0])
    names.update(item for item in extra if item)
    keys = {library_key(item) for item in names}
    return frozenset(key for key in keys if key)


def arch_key(processor: str, pointer_size: int) -> str:
    """架构比较键：处理器加指针宽度，如 `AARCH64/8` 与 `ARM/4`。不同架构的库不能互相链接。"""

    return f"{processor}/{pointer_size}"


def same_arch(sibling: Sibling, arch: str | None) -> bool:
    """任一方架构未知时不排除。"""

    return arch is None or sibling.arch is None or sibling.arch == arch


def name_variants(name: str) -> tuple[str, ...]:
    """同一符号可能的写法：Mach-O 在 C 名字前加下划线，ELF 不加。"""

    stripped = name[1:] if name.startswith("_") else name
    ordered = [name, stripped, f"_{stripped}"]
    return tuple(dict.fromkeys(ordered))


def import_kind(name: str) -> str:
    return "objc_class" if name.startswith(OBJC_CLASS_PREFIX) else "symbol"


Lookup = Callable[[Sibling, tuple[str, ...]], "tuple[str, str | None, str] | None"]


def resolve_imports(
    imports: Iterable[ImportEntry],
    siblings: list[Sibling],
    lookup: Lookup,
    linked: frozenset[str] = frozenset(),
    arch: str | None = None,
) -> list[Resolution]:
    """逐个导入向每个与 arch 同架构的兄弟查询导出。

    lookup(sibling, 名字写法) 返回 (地址, 函数名或 None, 命中的符号名) 或 None。
    库名与兄弟匹配的排在前面；库名未知或不匹配时仍然收下命中，用 library_matched 标明。
    ELF 的导入没有库归属（Ghidra 标 <EXTERNAL>），此时以 linked（程序自己的 DT_NEEDED 库名键）
    里含兄弟名字作为库匹配的依据。
    """

    results: list[Resolution] = []
    for entry in imports:
        key = library_key(entry.library)
        resolution = Resolution(entry.name, entry.library, entry.address, import_kind(entry.name))
        variants = name_variants(entry.name)
        for sibling in siblings:
            if not same_arch(sibling, arch):
                continue
            found = lookup(sibling, variants)
            if found is None:
                continue
            address, function, symbol = found
            resolution.matches.append(
                ExportMatch(
                    sibling.program_id,
                    sibling.member,
                    address,
                    symbol,
                    function,
                    key in sibling.identifiers
                    if key is not None
                    else bool(linked & sibling.identifiers),
                )
            )
        resolution.matches.sort(key=lambda item: not item.library_matched)
        results.append(resolution)
    return results
