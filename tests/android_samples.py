"""Android 测试样本：二进制 AndroidManifest.xml（AXML）与 ELF 的构造器。

只服务于测试：按 AOSP 的 ResXMLTree 与 ELF 规范的布局写出字节，用来构造正常与畸形输入。
"""

from __future__ import annotations

from dataclasses import dataclass, field
import struct
from typing import Any

ANDROID_NS = "http://schemas.android.com/apk/res/android"
RES_IDS = {
    "name": 0x01010003,
    "versionCode": 0x0101021B,
    "versionName": 0x0101021C,
    "minSdkVersion": 0x0101020C,
    "targetSdkVersion": 0x01010270,
    "debuggable": 0x0101000F,
    "exported": 0x01010010,
    "allowBackup": 0x01010280,
    "usesCleartextTraffic": 0x010104EC,
    "authorities": 0x01010018,
}


# ---- AXML ---------------------------------------------------------------------------------------


@dataclass
class Node:
    tag: str
    attributes: dict[str, Any] = field(default_factory=dict)
    children: list[Node] = field(default_factory=list)


def _pool_chunk(strings: list[str], utf8: bool) -> bytes:
    blobs = []
    for text in strings:
        if utf8:
            raw = text.encode("utf-8")
            assert len(text) < 128 and len(raw) < 128
            blobs.append(bytes([len(text), len(raw)]) + raw + b"\0")
        else:
            raw = text.encode("utf-16-le")
            assert len(text) < 0x8000
            blobs.append(struct.pack("<H", len(text)) + raw + b"\0\0")
    offsets, body = [], b""
    for blob in blobs:
        offsets.append(len(body))
        body += blob
    body += b"\0" * (-len(body) % 4)
    start = 28 + 4 * len(strings)
    header = struct.pack(
        "<HHIIIIII",
        1,
        28,
        start + len(body),
        len(strings),
        0,
        0x100 if utf8 else 0,
        start,
        0,
    )
    return header + struct.pack(f"<{len(offsets)}I", *offsets) + body


def build_axml(root: Node, *, utf8: bool = False, with_resource_map: bool = True) -> bytes:
    """把元素树编码成二进制 XML；属性值是 (类型, 值)：s 字符串、i 十进制、h 十六进制、b 布尔、r 引用。"""

    strings: list[str] = [ANDROID_NS, "android"]
    resource_ids: list[int] = []

    def intern(text: str) -> int:
        if text not in strings:
            strings.append(text)
        return strings.index(text)

    def attribute_name(name: str) -> int:
        if name in RES_IDS and with_resource_map:
            # 资源映射块按字符串池的前若干项对齐：属性名必须排在池的最前面
            return intern(name)
        return intern(name)

    # 先把所有带资源 ID 的属性名放在池的最前面，使资源映射的下标与字符串下标一致。
    ordered = []

    def collect(node: Node) -> None:
        for key in node.attributes:
            local = key.removeprefix("android:")
            if local in RES_IDS and local not in ordered:
                ordered.append(local)
        for child in node.children:
            collect(child)

    collect(root)
    if with_resource_map:
        strings[:] = [*ordered, ANDROID_NS, "android"]
        resource_ids[:] = [RES_IDS[name] for name in ordered]
    ns_uri, ns_prefix = strings.index(ANDROID_NS), strings.index("android")
    events: list[bytes] = [struct.pack("<HHIIIII", 0x100, 16, 24, 1, 0xFFFFFFFF, ns_prefix, ns_uri)]

    def emit(node: Node) -> None:
        name = intern(node.tag)
        attrs = b""
        for key, (kind, value) in node.attributes.items():
            namespaced = key.startswith("android:")
            local = key.removeprefix("android:")
            raw = 0xFFFFFFFF
            if kind == "s":
                raw = intern(value)
                data_type, data = 0x03, raw
            elif kind == "i":
                data_type, data = 0x10, value & 0xFFFFFFFF
            elif kind == "h":
                data_type, data = 0x11, value
            elif kind == "b":
                data_type, data = 0x12, 0xFFFFFFFF if value else 0
            elif kind == "r":
                data_type, data = 0x01, value
            else:
                raise AssertionError(kind)
            attrs += struct.pack(
                "<IIIHBBI",
                ns_uri if namespaced else 0xFFFFFFFF,
                attribute_name(local),
                raw,
                8,
                0,
                data_type,
                data,
            )
        count = len(node.attributes)
        events.append(
            struct.pack("<HHIII", 0x102, 16, 36 + len(attrs), 2, 0xFFFFFFFF)
            + struct.pack("<IIHHHHHH", 0xFFFFFFFF, name, 20, 20, count, 0, 0, 0)
            + attrs
        )
        for child in node.children:
            emit(child)
        events.append(struct.pack("<HHIIIII", 0x103, 16, 24, 3, 0xFFFFFFFF, 0xFFFFFFFF, name))

    emit(root)
    events.append(struct.pack("<HHIIIII", 0x101, 16, 24, 9, 0xFFFFFFFF, ns_prefix, ns_uri))
    resource_map = b""
    if resource_ids:
        resource_map = struct.pack("<HHI", 0x180, 8, 8 + 4 * len(resource_ids)) + struct.pack(
            f"<{len(resource_ids)}I", *resource_ids
        )
    body = _pool_chunk(strings, utf8) + resource_map + b"".join(events)
    return struct.pack("<HHI", 3, 8, 8 + len(body)) + body


def manifest_tree() -> Node:
    return Node(
        "manifest",
        {
            "package": ("s", "com.example.app"),
            "android:versionCode": ("i", 7),
            "android:versionName": ("s", "2.0"),
        },
        [
            Node(
                "uses-sdk",
                {"android:minSdkVersion": ("i", 21), "android:targetSdkVersion": ("i", 33)},
            ),
            Node("uses-permission", {"android:name": ("s", "android.permission.INTERNET")}),
            Node(
                "application",
                {
                    "android:name": ("s", ".App"),
                    "android:debuggable": ("b", True),
                    "android:allowBackup": ("b", False),
                },
                [
                    Node(
                        "activity",
                        {"android:name": ("s", ".Main"), "android:exported": ("b", True)},
                        [
                            Node(
                                "intent-filter",
                                {},
                                [
                                    Node(
                                        "action",
                                        {"android:name": ("s", "android.intent.action.MAIN")},
                                    ),
                                    Node(
                                        "category",
                                        {"android:name": ("s", "android.intent.category.LAUNCHER")},
                                    ),
                                ],
                            )
                        ],
                    ),
                    Node("service", {"android:name": ("s", "com.other.Svc")}),
                    Node(
                        "provider",
                        {"android:name": ("s", "Prov"), "android:authorities": ("s", "a.b")},
                    ),
                ],
            ),
        ],
    )


# ---- ELF ----------------------------------------------------------------------------------------

BIAS = 0x1000  # 虚拟地址 = 文件偏移 + BIAS，用来覆盖地址转换


def _align(value: int, to: int = 8) -> int:
    return value + (-value % to)


def build_elf(
    *,
    bits: int = 64,
    big: bool = False,
    machine: int = 183,
    e_type: int = 3,
    needed: tuple[str, ...] = ("libc.so", "libdl.so"),
    soname: str | None = "libprobe.so",
    runpath: str | None = None,
    rpath: str | None = None,
    imports: tuple[str, ...] = ("__stack_chk_fail", "strlen"),
    exports: tuple[str, ...] = ("JNI_OnLoad",),
    init_array: tuple[int, ...] = (),
    fini_array: tuple[int, ...] = (),
    init: int | None = None,
    dt_flags: int | None = None,
    dt_flags_1: int | None = None,
    dt_bind_now: bool = False,
    dt_textrel: bool = False,
    relro: bool = True,
    gnu_stack_flags: int | None = 6,
    load_flags: int = 5,
    text: bytes = b"\x90" * 64,
    sections: bool = True,
    symtab: bool = True,
    android_api: int | None = 24,
    build_id: bytes | None = None,
    hash_kind: str = "sysv",
    entry: int = 0,
    comment: bytes = b"Android clang version 21\0Linker: LLD 21\0",
    head_extra: bytes = b"",
    ext_shnum: bool = False,
) -> bytes:
    e = ">" if big else "<"
    word = bits // 8
    symsize = 24 if bits == 64 else 16
    dynstr = b"\0"
    offsets: dict[str, int] = {}

    def string(text: str) -> int:
        nonlocal dynstr
        if text not in offsets:
            offsets[text] = len(dynstr)
            dynstr += text.encode() + b"\0"
        return offsets[text]

    def symbol(name: str, defined: bool) -> bytes:
        info = 0x12 if defined else 0x10
        shndx = 1 if defined else 0
        value = BIAS + 0x800 if defined else 0
        if bits == 64:
            return struct.pack(e + "IBBHQQ", string(name), info, 0, shndx, value, 4)
        return struct.pack(e + "IIIBBH", string(name), value, 4, info, 0, shndx)

    ordered = [*imports, *exports]
    dynsym = bytes(symsize) + b"".join(
        symbol(name, name in exports and name not in imports) for name in ordered
    )
    nsyms = 1 + len(ordered)
    dyn_entries: list[tuple[int, int]] = []
    for name in needed:
        dyn_entries.append((1, string(name)))
    if soname:
        dyn_entries.append((14, string(soname)))
    if rpath:
        dyn_entries.append((15, string(rpath)))
    if runpath:
        dyn_entries.append((29, string(runpath)))

    # 文件布局：ehdr | phdrs | head_extra | dynsym | dynstr | hash | dynamic | notes | arrays | text | comment
    ehsize = 52 if bits == 32 else 64
    phsize = 32 if bits == 32 else 56
    phnum = (
        3
        + (1 if android_api is not None or build_id else 0)
        + (1 if gnu_stack_flags is not None else 0)
    )
    phnum += 1 if relro else 0
    cursor = _align(ehsize + phsize * phnum + len(head_extra))
    extra_at = ehsize + phsize * phnum
    dynsym_at = cursor
    cursor = _align(cursor + len(dynsym))
    # dynstr 要等所有字符串登记完才定长，先登记剩余字符串
    for name in ordered:
        string(name)
    dynstr_at = cursor
    cursor = _align(cursor + len(dynstr) + 8)
    hash_at = cursor
    if hash_kind == "gnu":
        defined = [name for name in ordered if name in exports and name not in imports]
        symoffset = nsyms - len(defined)
        chain = [0x10 for _ in defined]
        if chain:
            chain[-1] |= 1
        hash_blob = struct.pack(e + "IIII", 1, symoffset, 1, 0) + bytes(word)
        hash_blob += struct.pack(e + "I", symoffset if defined else 0) + struct.pack(
            e + f"{len(chain)}I", *chain
        )
        dyn_entries.append((0x6FFFFEF5, BIAS + hash_at))
    else:
        hash_blob = (
            struct.pack(e + "II", 1, nsyms)
            + struct.pack(e + "I", 0)
            + struct.pack(e + f"{nsyms}I", *([0] * nsyms))
        )
        dyn_entries.append((4, BIAS + hash_at))
    cursor = _align(cursor + len(hash_blob))
    dynamic_at = cursor
    arrays_at = 0
    notes = b""
    if android_api is not None:
        desc = (
            struct.pack(e + "I", android_api)
            + b"r27\0".ljust(64, b"\0")
            + b"12345678\0".ljust(64, b"\0")
        )
        notes += struct.pack(e + "III", 8, len(desc), 1) + b"Android\0" + desc
    if build_id:
        notes += (
            struct.pack(e + "III", 4, len(build_id), 3)
            + b"GNU\0"
            + build_id.ljust(_align(len(build_id), 4), b"\0")
        )

    def arrays_blob(values: tuple[int, ...]) -> bytes:
        return b"".join(struct.pack(e + ("Q" if bits == 64 else "I"), v) for v in values)

    dyn_count = len(dyn_entries) + 16
    dynamic_size = dyn_count * 2 * word
    notes_at = _align(dynamic_at + dynamic_size)
    arrays_at = _align(notes_at + len(notes))
    init_blob, fini_blob = arrays_blob(init_array), arrays_blob(fini_array)
    text_at = _align(arrays_at + len(init_blob) + len(fini_blob))
    comment_at = text_at + len(text)
    if init_array:
        dyn_entries += [(25, BIAS + arrays_at), (27, len(init_blob))]
    if fini_array:
        dyn_entries += [(26, BIAS + arrays_at + len(init_blob)), (28, len(fini_blob))]
    if init is not None:
        dyn_entries.append((12, init))
    dyn_entries += [
        (5, BIAS + dynstr_at),
        (10, len(dynstr)),
        (6, BIAS + dynsym_at),
        (11, symsize),
    ]
    if dt_flags is not None:
        dyn_entries.append((30, dt_flags))
    if dt_flags_1 is not None:
        dyn_entries.append((0x6FFFFFFB, dt_flags_1))
    if dt_bind_now:
        dyn_entries.append((24, 0))
    if dt_textrel:
        dyn_entries.append((22, 0))
    dyn_entries.append((0, 0))
    assert len(dyn_entries) <= dyn_count, (len(dyn_entries), dyn_count)
    dyn_entries += [(0, 0)] * (dyn_count - len(dyn_entries))
    dynamic = b"".join(
        struct.pack(e + ("qQ" if bits == 64 else "iI"), t, v) for t, v in dyn_entries
    )

    body_end = comment_at + len(comment)
    blob = bytearray(body_end)
    blob[extra_at : extra_at + len(head_extra)] = head_extra
    blob[dynsym_at : dynsym_at + len(dynsym)] = dynsym
    blob[dynstr_at : dynstr_at + len(dynstr)] = dynstr
    blob[hash_at : hash_at + len(hash_blob)] = hash_blob
    blob[dynamic_at : dynamic_at + len(dynamic)] = dynamic
    blob[notes_at : notes_at + len(notes)] = notes
    blob[arrays_at : arrays_at + len(init_blob)] = init_blob
    blob[arrays_at + len(init_blob) : arrays_at + len(init_blob) + len(fini_blob)] = fini_blob
    blob[text_at : text_at + len(text)] = text
    blob[comment_at : comment_at + len(comment)] = comment

    # 程序头
    def phdr(kind: int, flags: int, offset: int, size: int, align: int = 8) -> bytes:
        if bits == 64:
            return struct.pack(
                e + "IIQQQQQQ", kind, flags, offset, BIAS + offset, BIAS + offset, size, size, align
            )
        return struct.pack(
            e + "IIIIIIII", kind, offset, BIAS + offset, BIAS + offset, size, size, flags, align
        )

    headers = [phdr(1, load_flags, 0, body_end, 0x1000), phdr(2, 6, dynamic_at, dynamic_size)]
    # 一个单独的 RW 加载段，让 PT_LOAD 不止一个
    headers.append(phdr(1, 6, dynamic_at, dynamic_size, 0x1000))
    if android_api is not None or build_id:
        headers.append(phdr(4, 4, notes_at, len(notes), 4))
    if gnu_stack_flags is not None:
        headers.append(phdr(0x6474E551, gnu_stack_flags, 0, 0, 16))
    if relro:
        headers.append(phdr(0x6474E552, 4, dynamic_at, dynamic_size, 1))
    assert len(headers) == phnum, (len(headers), phnum)
    blob[ehsize : ehsize + phsize * phnum] = b"".join(headers)

    # 节头
    shoff = shnum = shstrndx = 0
    if sections:
        names = b"\0"
        shnames: dict[str, int] = {}

        def sh_name(text_: str) -> int:
            nonlocal names
            if text_ not in shnames:
                shnames[text_] = len(names)
                names += text_.encode() + b"\0"
            return shnames[text_]

        def shdr(
            name: str,
            kind: int,
            flags: int,
            addr: int,
            off: int,
            size: int,
            link: int = 0,
            ent: int = 0,
        ) -> bytes:
            if bits == 64:
                return struct.pack(
                    e + "IIQQQQIIQQ", sh_name(name), kind, flags, addr, off, size, link, 0, 8, ent
                )
            return struct.pack(
                e + "IIIIIIIIII", sh_name(name), kind, flags, addr, off, size, link, 0, 8, ent
            )

        rows = [
            bytes(64 if bits == 64 else 40),
            shdr(".dynsym", 11, 2, BIAS + dynsym_at, dynsym_at, len(dynsym), 2, symsize),
            shdr(".dynstr", 3, 2, BIAS + dynstr_at, dynstr_at, len(dynstr)),
            shdr(".dynamic", 6, 3, BIAS + dynamic_at, dynamic_at, dynamic_size, 2, 2 * word),
            shdr(".note.android.ident", 7, 2, BIAS + notes_at, notes_at, len(notes)),
            shdr(".text", 1, 6, BIAS + text_at, text_at, len(text)),
            shdr(".comment", 1, 0x30, 0, comment_at, len(comment)),
            shdr(".bss", 8, 3, BIAS + 0x9000, comment_at + len(comment), 0x400),
        ]
        if symtab:
            rows.append(shdr(".symtab", 2, 0, 0, dynsym_at, len(dynsym), 0, symsize))
        names_index = len(rows)
        sh_name(".shstrtab")
        names_offset = len(blob)
        rows.append(shdr(".shstrtab", 3, 0, 0, names_offset, len(names)))
        # shstrtab 的内容在 shdr 构造完才定型，所以最后写
        rows[names_index] = shdr(".shstrtab", 3, 0, 0, names_offset, len(names))
        blob += names
        shoff = _align(len(blob))
        blob += bytes(shoff - len(blob))
        shnum = len(rows)
        blob += b"".join(rows)
        shstrndx = names_index
        if ext_shnum:
            # 扩展编号：真实数量放在第 0 项的 sh_size，shstrndx 放在 sh_link
            first = bytearray(blob[shoff : shoff + (64 if bits == 64 else 40)])
            size_at, link_at = (32, 40) if bits == 64 else (20, 24)
            first[size_at : size_at + word] = int(shnum).to_bytes(word, "big" if big else "little")
            first[link_at : link_at + 4] = int(shstrndx).to_bytes(4, "big" if big else "little")
            blob[shoff : shoff + len(first)] = first
            shnum, shstrndx = 0, 0xFFFF

    ident = b"\x7fELF" + bytes([1 if bits == 32 else 2, 2 if big else 1, 1, 0, 0]) + bytes(7)
    if bits == 64:
        header = ident + struct.pack(
            e + "HHIQQQIHHHHHH",
            e_type,
            machine,
            1,
            entry,
            ehsize,
            shoff,
            0,
            ehsize,
            phsize,
            phnum,
            64,
            shnum,
            shstrndx,
        )
    else:
        header = ident + struct.pack(
            e + "HHIIIIIHHHHHH",
            e_type,
            machine,
            1,
            entry,
            ehsize,
            shoff,
            0,
            ehsize,
            phsize,
            phnum,
            40,
            shnum,
            shstrndx,
        )
    blob[: len(header)] = header
    return bytes(blob)
