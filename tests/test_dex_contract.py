"""dex.native_methods：Java 端 native 声明的解析，以及对恶意 DEX 的上限。"""

from __future__ import annotations

import random
import struct
from time import perf_counter

import pytest

from ghidra_mcp import dex

NATIVE, STATIC, PUBLIC = 0x0100, 0x0008, 0x0001

PROBE_CLASSES = {
    "Lcom/example/probe/Native;": [
        ("greet", "(Ljava/lang/String;)Ljava/lang/String;", PUBLIC | NATIVE),
        ("add", "(II)I", PUBLIC | NATIVE),
        ("add", "(Ljava/lang/String;I)I", PUBLIC | NATIVE),
        ("plain", "(I)I", PUBLIC),
    ],
    "Lcom/example/probe/Native$Inner;": [
        ("crunch", "(D[Ljava/lang/Object;)[J", PUBLIC | STATIC | NATIVE)
    ],
    "Lcom/example/my_app/Util;": [("is_debugged_", "()I", PUBLIC | STATIC | NATIVE)],
}


def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte, value = value & 0x7F, value >> 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def _split(descriptor: str) -> tuple[list[str], str]:
    inner, result = descriptor[1:].split(")")
    arguments, index = [], 0
    while index < len(inner):
        start = index
        while inner[index] == "[":
            index += 1
        index = inner.index(";", index) + 1 if inner[index] == "L" else index + 1
        arguments.append(inner[start:index])
    return arguments, result


def build_dex(classes: dict[str, list[tuple[str, str, int]]]) -> bytes:
    """A minimal DEX: header, id tables, string data, type lists and class_data, no code."""

    methods = [
        (owner, name, desc, flags)
        for owner, items in classes.items()
        for name, desc, flags in items
    ]
    protos = sorted({desc for _, _, desc, _ in methods})
    types = sorted({*classes, *(t for d in protos for t in [*_split(d)[0], _split(d)[1]])})
    strings = sorted({*types, *(name for _, name, _, _ in methods), "V"})
    method_ids = sorted({(owner, desc, name) for owner, name, desc, _ in methods})

    header = 0x70
    strings_at = header
    types_at = strings_at + 4 * len(strings)
    protos_at = types_at + 4 * len(types)
    methods_at = protos_at + 12 * len(protos)
    classes_at = methods_at + 8 * len(method_ids)
    data = bytearray()
    data_at = classes_at + 32 * len(classes)

    string_offsets = []
    for text in strings:
        string_offsets.append(data_at + len(data))
        data += _uleb(len(text)) + text.encode() + b"\0"
    while len(data) % 4:
        data += b"\0"
    list_offsets = {}
    for desc in protos:
        arguments = _split(desc)[0]
        if arguments:
            list_offsets[desc] = data_at + len(data)
            data += struct.pack("<I", len(arguments)) + b"".join(
                struct.pack("<H", types.index(t)) for t in arguments
            )
            while len(data) % 4:
                data += b"\0"
    class_data = {}
    for owner, items in classes.items():
        class_data[owner] = data_at + len(data)
        indexed = sorted(
            (method_ids.index((owner, desc, name)), flags) for name, desc, flags in items
        )
        direct = [item for item in indexed if item[1] & (STATIC | 0x0002)]
        virtual = [item for item in indexed if not item[1] & (STATIC | 0x0002)]
        data += _uleb(0) + _uleb(0) + _uleb(len(direct)) + _uleb(len(virtual))
        for group in (direct, virtual):
            previous = 0
            for index, flags in group:
                data += _uleb(index - previous) + _uleb(flags) + _uleb(0)
                previous = index

    body = bytearray()
    body += b"".join(struct.pack("<I", offset) for offset in string_offsets)
    body += b"".join(struct.pack("<I", strings.index(t)) for t in types)
    for desc in protos:
        arguments, result = _split(desc)
        body += struct.pack(
            "<III", strings.index("V"), types.index(result), list_offsets.get(desc, 0)
        )
    for owner, desc, name in method_ids:
        body += struct.pack("<HHI", types.index(owner), protos.index(desc), strings.index(name))
    for owner in classes:
        body += struct.pack(
            "<8I", types.index(owner), PUBLIC, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, class_data[owner], 0
        )
    size = header + len(body) + len(data)
    head = struct.pack(
        "<8s4x20sIII17I",
        b"dex\n035\0", bytes(20), size, header, 0x12345678,
        0, 0, 0,
        len(strings), strings_at, len(types), types_at, len(protos), protos_at, 0, 0,
        len(method_ids), methods_at, len(classes), classes_at, len(data), data_at,
    )  # fmt: skip
    head += bytes(header - len(head))
    return bytes(head + body + data)


def _rows(found: list[dex.NativeDeclaration]) -> set[tuple[str, str, str, bool]]:
    return {(item.java_class, item.method, item.descriptor.text, item.static) for item in found}


def test_native_declarations_come_back_with_class_descriptor_and_static_flag() -> None:
    found = dex.native_methods(build_dex(PROBE_CLASSES))

    assert _rows(found) == {
        ("com.example.probe.Native", "greet", "(Ljava/lang/String;)Ljava/lang/String;", False),
        ("com.example.probe.Native", "add", "(II)I", False),
        ("com.example.probe.Native", "add", "(Ljava/lang/String;I)I", False),
        ("com.example.probe.Native$Inner", "crunch", "(D[Ljava/lang/Object;)[J", True),
        ("com.example.my_app.Util", "is_debugged_", "()I", True),
    }


def _with(data: bytes, offset: int, packed: bytes) -> bytes:
    return data[:offset] + packed + data[offset + len(packed) :]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d[:0x40],
        lambda d: b"zip\n035\0" + d[8:],
        lambda d: _with(d, 0x28, struct.pack("<I", 0x78563412)),
        lambda d: _with(d, 0x38, struct.pack("<I", 0x7FFFFFFF)),  # string_ids 数量越界
        lambda d: _with(d, 0x64, struct.pack("<I", len(d) - 8)),  # class_defs 落在文件尾外
    ],
    ids=["truncated", "magic", "endian", "string-count", "class-defs-offset"],
)
def test_malformed_headers_raise_dex_error(mutate) -> None:
    with pytest.raises(dex.DexError):
        dex.native_methods(mutate(build_dex(PROBE_CLASSES)))


def _class_data_offset(data: bytes, index: int = 0) -> int:
    classes_at = struct.unpack_from("<I", data, 0x64)[0]
    return struct.unpack_from("<I", data, classes_at + 32 * index + 24)[0]


def test_a_class_data_claiming_more_entries_than_the_file_holds_is_refused_at_once() -> None:
    data = build_dex(PROBE_CLASSES)
    at = _class_data_offset(data)
    lying = _with(data, at, _uleb(0) + _uleb(0) + b"\xff\xff\xff\xff\x0f")  # 2^32-1 个 direct 方法

    started = perf_counter()
    with pytest.raises(dex.DexError, match="超出文件"):
        dex.native_methods(lying)
    assert perf_counter() - started < 0.1


def test_a_uleb128_longer_than_five_bytes_is_refused() -> None:
    data = build_dex(PROBE_CLASSES)
    with pytest.raises(dex.DexError, match="5 字节"):
        dex.native_methods(_with(data, _class_data_offset(data), b"\x80" * 6))


def test_class_defs_sharing_one_class_data_are_read_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """A million class_defs pointing at one big class_data must not cost a million passes."""

    many = {"La/Big;": [(f"m{i}", "()V", NATIVE) for i in range(2000)]}
    data = bytearray(build_dex(many))
    classes_at = struct.unpack_from("<I", data, 0x64)[0]
    row = bytes(data[classes_at : classes_at + 32])
    copies = 20_000
    data += row * copies
    struct.pack_into("<II", data, 0x60, copies, len(data) - 32 * copies)

    started = perf_counter()
    found = dex.native_methods(bytes(data))

    assert len(found) == 2000
    assert perf_counter() - started < 2


def test_the_total_class_data_work_is_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dex, "MAX_CLASS_DATA_ENTRIES", 4)
    with pytest.raises(dex.DexError, match="总项数"):
        dex.native_methods(build_dex(PROBE_CLASSES))


def test_the_number_of_native_declarations_is_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dex, "MAX_NATIVE_METHODS", 2)
    with pytest.raises(dex.DexError, match="native 方法超过"):
        dex.native_methods(build_dex(PROBE_CLASSES))


def test_oversized_input_is_refused_before_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dex, "MAX_DEX_BYTES", 100)
    with pytest.raises(dex.DexError, match="超过 100 字节"):
        dex.native_methods(build_dex(PROBE_CLASSES))


def test_a_name_longer_than_the_string_limit_drops_only_that_method(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(dex, "_MAX_STRING_BYTES", 6)  # 类名 5 字节，"toolong" 7 字节
    data = build_dex({"La/A;": [("toolong", "()V", NATIVE)], "La/B;": [("y", "()V", NATIVE)]})

    assert _rows(dex.native_methods(data)) == {("a.B", "y", "()V", False)}


def test_random_corruption_only_ever_raises_dex_error() -> None:
    seed = build_dex(PROBE_CLASSES)
    rng = random.Random(1234)
    for _ in range(3000):
        data = bytearray(seed)
        for _ in range(rng.randint(1, 8)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        try:
            dex.native_methods(bytes(data))
        except dex.DexError:
            pass


def _make_reader_with_tail(tail: bytes) -> tuple[dex._Dex, int]:
    base = build_dex(PROBE_CLASSES)
    parsed = dex._Dex(base + tail)
    return parsed, len(base)


def test_uleb128_max_valid_32bit() -> None:
    reader, offset = _make_reader_with_tail(b"\xff\xff\xff\xff\x0f")
    value, next_offset = reader._uleb(offset)
    assert value == 0xFFFFFFFF
    assert next_offset == offset + 5


@pytest.mark.parametrize(
    ("encoded", "expected_masked"),
    [
        # Documents current `value & 0xFFFFFFFF` truncation policy for 5th-byte excess payload bits (>0x0F).
        (b"\x80\x80\x80\x80\x10", 0x00000000),
        (b"\x81\x80\x80\x80\x7f", 0xF0000001),
        (b"\xff\xff\xff\xff\x7f", 0xFFFFFFFF),
    ],
    ids=["bit32-only", "high-bits-with-low1", "all-payload-bits-set"],
)
def test_uleb128_fifth_byte_excess_bits_masked_to_u32(encoded: bytes, expected_masked: int) -> None:
    reader, offset = _make_reader_with_tail(encoded)
    value, next_offset = reader._uleb(offset)
    assert value == expected_masked
    assert next_offset == offset + 5


def test_uleb128_unterminated_five_bytes_raises_dex_error() -> None:
    reader, offset = _make_reader_with_tail(b"\x80\x80\x80\x80\x80")
    with pytest.raises(dex.DexError, match="5 字节"):
        reader._uleb(offset)


@pytest.mark.parametrize(
    "encoded",
    [b"", b"\x80", b"\x80\x80\x80\x80"],
    ids=["eof", "single-continuation", "four-continuations"],
)
def test_uleb128_truncated_input_raises_dex_error(encoded: bytes) -> None:
    reader, offset = _make_reader_with_tail(encoded)
    with pytest.raises(dex.DexError, match="越界"):
        reader._uleb(offset)
