from __future__ import annotations

from pathlib import Path
import re
import struct
from types import SimpleNamespace

import pytest

from ghidra_mcp import jni
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError

# ---- 导出名解码 ---------------------------------------------------------------------------------

DECODE_CASES = [
    # (符号, 类, 方法, 参数描述符 或 None)
    ("Java_com_example_Foo_bar", "com.example.Foo", "bar", None),
    ("Java_Foo_bar", "Foo", "bar", None),
    ("Java_com_example_Foo_bar__", "com.example.Foo", "bar", ""),
    ("Java_com_example_Foo_bar__I", "com.example.Foo", "bar", "I"),
    (
        "Java_com_example_Foo_bar__Ljava_lang_String_2I",
        "com.example.Foo",
        "bar",
        "Ljava/lang/String;I",
    ),
    ("Java_a_B_m___3B", "a.B", "m", "[B"),
    ("Java_a_B_m___3_3Ljava_lang_String_2", "a.B", "m", "[[Ljava/lang/String;"),
    ("Java_a_B_m__JJD", "a.B", "m", "JJD"),
    # 下划线转义：_1 是 _，_2 是 ;，_3 是 [
    (
        "Java_com_example_my_1app_Util_is_1debugged_1",
        "com.example.my_app.Util",
        "is_debugged_",
        None,
    ),
    ("Java_a_B_do_1it__Lx_1y_Z_2", "a.B", "do_it", "Lx_y/Z;"),
    # Unicode：_0xxxx，大小写十六进制都接受
    ("Java_a_B_caf_000e9", "a.B", "café", None),
    ("Java_a_Caf_000e9_run", "a.Café", "run", None),
    ("Java_a_B_x_0004A", "a.B", "xJ", None),
    ("Java_a_B_x_0004a", "a.B", "xJ", None),
    ("Java_a_B_x_00024y", "a.B", "x$y", None),  # 内部类 $
    # 内部类、数字与混合
    ("Java_com_x_Outer_00024Inner_go__I", "com.x.Outer$Inner", "go", "I"),
    ("Java_a_B2_m2", "a.B2", "m2", None),
]


@pytest.mark.parametrize("symbol, java_class, method, descriptors", DECODE_CASES)
def test_decode_export_table(symbol, java_class, method, descriptors) -> None:
    decoded = jni.decode_export(symbol)

    assert decoded is not None, symbol
    assert (decoded.java_class, decoded.method) == (java_class, method)
    assert decoded.argument_descriptors == descriptors
    assert decoded.overloaded is (descriptors is not None)
    assert decoded.valid_arguments is True


def test_decode_reports_java_argument_types() -> None:
    decoded = jni.decode_export("Java_a_B_m__Ljava_lang_String_2I_3B_3_3Ljava_util_List_2Z")

    assert decoded.java_arguments == [
        "java.lang.String",
        "int",
        "byte[]",
        "java.util.List[][]",
        "boolean",
    ]
    assert jni.decode_export("Java_a_B_m").java_arguments is None
    assert jni.decode_export("Java_a_B_m__").java_arguments == []


@pytest.mark.parametrize(
    "symbol",
    [
        "JNI_OnLoad",
        "java_com_x_y",  # 大小写
        "Java_",
        "Java_nomethod",  # 没有类与方法的分隔符
        "Java__x",  # 空类名
        "Java_a_",  # 空方法名
        "Java_a_B_x_0zz",  # _0 后面不是四位十六进制
        "Java_a_B_x_0004",  # 被截断的 Unicode 转义
        "",
    ],
)
def test_decode_rejects_names_that_are_not_jni_exports(symbol: str) -> None:
    assert jni.decode_export(symbol) is None


def test_decode_marks_an_invalid_argument_section() -> None:
    decoded = jni.decode_export("Java_a_B_m__Q")

    assert decoded is not None and decoded.valid_arguments is False
    assert decoded.arguments is None and decoded.argument_descriptors == "Q"
    broken = jni.decode_export("Java_a_B_m__Ljava_lang_String")  # 缺少 ;
    assert broken.valid_arguments is False


def test_encoded_names_round_trip() -> None:
    """按规范正向编码，再解码，得到原来的类、方法与参数。"""

    def mangle(text: str) -> str:
        out = []
        for char in text:
            if char == "/":
                out.append("_")
            elif char == "_":
                out.append("_1")
            elif char == ";":
                out.append("_2")
            elif char == "[":
                out.append("_3")
            elif char.isascii() and (char.isalnum()):
                out.append(char)
            else:
                out.append(f"_0{ord(char):04x}")
        return "".join(out)

    for java_class, method, args in [
        ("com/example/Main", "native_call", "Ljava/lang/String;[I"),
        ("a/b/C$D", "x_y_z", ""),
        ("p/Qü", "mé", "[[J"),
    ]:
        symbol = f"Java_{mangle(java_class)}_{mangle(method)}__{mangle(args)}"
        decoded = jni.decode_export(symbol)
        assert decoded is not None, symbol
        assert decoded.java_class == java_class.replace("/", ".")
        assert decoded.method == method
        assert decoded.argument_descriptors == args


# ---- 描述符 -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text, expected",
    [
        ("", []),
        ("I", ["I"]),
        ("ILjava/lang/String;[B", ["I", "Ljava/lang/String;", "[B"]),
        ("[[Ljava/util/Map$Entry;J", ["[[Ljava/util/Map$Entry;", "J"]),
        ("Ljava/lang/String", None),
        ("L;", None),
        ("Q", None),
        ("[", None),
        ("La..b;", None),
        ("I" * 300, None),
    ],
)
def test_split_arguments(text, expected) -> None:
    assert jni.split_arguments(text) == expected


@pytest.mark.parametrize(
    "text, ok",
    [
        ("()V", True),
        ("(I)I", True),
        ("(Ljava/lang/String;Z)[B", True),
        ("([Ljava/lang/Object;)Ljava/lang/Object;", True),
        ("I", False),
        ("()", False),
        ("(I)", False),
        ("(I)II", False),
        ("(V)V", False),
        ("(II", False),
        ("(Lx;)Lx", False),
        ("", False),
    ],
)
def test_parse_method_descriptor(text, ok) -> None:
    parsed = jni.parse_method_descriptor(text)

    assert (parsed is not None) is ok
    if ok:
        assert parsed.text == text


def test_java_and_c_type_names() -> None:
    assert jni.java_type("I") == "int" and jni.java_type("[[B") == "byte[][]"
    assert (
        jni.java_type("Ljava/lang/String;") == "java.lang.String" and jni.java_type("V") == "void"
    )
    assert [jni.c_type(d) for d in ("Z", "B", "C", "S", "I", "J", "F", "D", "V")] == [
        "jboolean",
        "jbyte",
        "jchar",
        "jshort",
        "jint",
        "jlong",
        "jfloat",
        "jdouble",
        "void",
    ]
    assert jni.c_type("Ljava/lang/String;") == "jstring"
    assert jni.c_type("Ljava/lang/Class;") == "jclass"
    assert jni.c_type("Ljava/lang/Throwable;") == "jthrowable"
    assert jni.c_type("Ljava/util/List;") == "jobject"
    assert jni.c_type("[I") == "jintArray" and jni.c_type("[B") == "jbyteArray"
    assert (
        jni.c_type("[Ljava/lang/String;") == "jobjectArray" and jni.c_type("[[I") == "jobjectArray"
    )


def test_prototype_text() -> None:
    descriptor = jni.parse_method_descriptor("(Ljava/lang/String;ZI[B)J")

    assert (
        jni.prototype("f", descriptor, jni.c_type(descriptor.result))
        == "jlong f(JNIEnv *env, jobject thiz, jstring arg0, jboolean arg1, jint arg2, jbyteArray arg3)"
    )
    assert (
        jni.prototype("g", ["I"], "undefined8")
        == "undefined8 g(JNIEnv *env, jobject thiz, jint arg0)"
    )


# ---- 函数表 -------------------------------------------------------------------------------------


def test_function_table_has_the_exact_slot_order_of_the_jni_specification() -> None:
    order = jni.function_table_order()
    slots = {name: index for index, name in enumerate(order)}

    assert len(order) == 236
    assert order[:4] == ("reserved0", "reserved1", "reserved2", "reserved3")
    # 规范给出的锚点槽号
    assert slots["GetVersion"] == 4
    assert slots["FindClass"] == 6
    assert slots["NewObject"] == 28
    assert slots["GetMethodID"] == 33
    assert slots["CallObjectMethod"] == 34
    assert slots["CallVoidMethod"] == 61
    assert slots["CallNonvirtualObjectMethod"] == 64
    assert slots["CallNonvirtualVoidMethodA"] == 93
    assert slots["GetFieldID"] == 94
    assert slots["SetDoubleField"] == 112
    assert slots["GetStaticMethodID"] == 113
    assert slots["CallStaticVoidMethodA"] == 143
    assert slots["GetStaticFieldID"] == 144
    assert slots["SetStaticDoubleField"] == 162
    assert slots["NewString"] == 163
    assert slots["NewStringUTF"] == 167
    assert slots["GetStringUTFChars"] == 169
    assert slots["ReleaseStringUTFChars"] == 170
    assert slots["GetArrayLength"] == 171
    assert slots["NewBooleanArray"] == 175
    assert slots["GetBooleanArrayElements"] == 183
    assert slots["ReleaseBooleanArrayElements"] == 191
    assert slots["GetBooleanArrayRegion"] == 199
    assert slots["SetDoubleArrayRegion"] == 214
    assert slots["RegisterNatives"] == 215
    assert slots["GetObjectRefType"] == 232
    assert slots["GetModule"] == 233
    assert slots["IsVirtualThread"] == 234
    assert order[-1] == "GetStringUTFLengthAsLong" and slots[order[-1]] == 235
    assert len(set(order)) == len(order)


def test_slot_offsets_match_the_decompiler_offsets_users_see() -> None:
    """64 位下的偏移：NewStringUTF 是 0x538，FindClass 是 0x30，RegisterNatives 是 0x6b8。"""

    slots = {name: index for index, name in enumerate(jni.function_table_order())}

    assert slots["NewStringUTF"] * 8 == 0x538
    assert slots["FindClass"] * 8 == 0x30
    assert slots["RegisterNatives"] * 8 == 0x6B8
    assert slots["GetStringUTFChars"] * 8 == 0x548


def test_call_families_have_the_three_variants_in_order() -> None:
    order = jni.function_table_order()
    base = order.index("CallObjectMethod")

    assert order[base : base + 6] == (
        "CallObjectMethod",
        "CallObjectMethodV",
        "CallObjectMethodA",
        "CallBooleanMethod",
        "CallBooleanMethodV",
        "CallBooleanMethodA",
    )


JDK_HEADERS = [
    Path("/Library/Java/JavaVirtualMachines/zulu-25.jdk/Contents/Home/include/jni.h"),
]


@pytest.mark.skipif(not any(p.exists() for p in JDK_HEADERS), reason="本机没有 JDK 的 jni.h")
def test_function_table_matches_a_local_jni_header_when_present() -> None:
    """只读对照：本机 JDK 25 的 jni.h 的槽顺序与我们声明的逐项一致（不复制其内容）。"""

    text = next(p for p in JDK_HEADERS if p.exists()).read_text()
    start = text.index("struct JNINativeInterface_ {")
    body = text[start : text.index("};", start)]
    theirs = [
        m.group(1) or m.group(2)
        for m in re.finditer(r"\(JNICALL \*(\w+)\)|void \*(reserved\d+);", body)
    ]

    assert tuple(theirs) == jni.function_table_order()


def test_c_source_declares_every_type_the_prototypes_use() -> None:
    source = jni.JNI_C_SOURCE
    for name in (
        "jint",
        "jlong",
        "jstring",
        "jclass",
        "jobject",
        "jbyteArray",
        "jobjectArray",
        "jthrowable",
        "jboolean",
        "jbooleanArray",
        "jdoubleArray",
        "jvalue",
        "jmethodID",
        "jfieldID",
        "JNINativeMethod",
        "JNIEnv",
        "JavaVM",
        "JNIInvokeInterface",
    ):
        assert re.search(rf"\b{name}\b", source), name
    # 输出参数声明为 JNIEnv **，反编译器据此把局部变量推断为 JNIEnv *
    assert "jint (*GetEnv)(JavaVM *vm, JNIEnv **penv, jint version);" in source
    assert (
        "jint (*RegisterNatives)(JNIEnv *env, jclass clazz, JNINativeMethod *methods, jint nMethods);"
        in source
    )
    assert "jstring (*NewStringUTF)(JNIEnv *env, char *bytes);" in source


# ---- JNINativeMethod 表扫描 ---------------------------------------------------------------------


def pack(values, pointer: int, big: bool) -> bytes:
    fmt = (">" if big else "<") + ("Q" if pointer == 8 else "I") * len(values)
    return struct.pack(fmt, *values)


def image(
    entries: list[tuple[str, str, int]],
    *,
    pointer: int = 8,
    big: bool = False,
    thumb: bool = False,
    text_start: int = 0x1000,
    data_start: int = 0x3000,
    rodata_start: int = 0x2000,
    junk_before: int = 0,
    gap_after_first: int = 0,
) -> tuple[jni.MemoryImage, int, list[int]]:
    """合成内存：.text（可执行）、.rodata（字符串）、.data.rel.ro（指针表）。"""

    rodata = bytearray()
    pointers: list[int] = []
    for name, signature, _fn in entries:
        pointers.append(rodata_start + len(rodata))
        rodata += name.encode() + b"\0"
        pointers.append(rodata_start + len(rodata))
        rodata += signature.encode() + b"\0"
    words: list[int] = [0xDEAD] * junk_before
    table_at = data_start + junk_before * pointer
    for index, (_n, _s, fn) in enumerate(entries):
        words += [pointers[2 * index], pointers[2 * index + 1], fn | (1 if thumb else 0)]
        if index == 0 and gap_after_first:
            words += [0] * gap_after_first
    blocks = (
        jni.Block(".text", text_start, b"\x90" * 0x400, True),
        jni.Block(".rodata", rodata_start, bytes(rodata), False),
        jni.Block(".data.rel.ro", data_start, pack(words, pointer, big), False),
    )
    return jni.MemoryImage(blocks, pointer, big, thumb), table_at, pointers


ENTRIES = [
    ("secret", "(I)Ljava/lang/String;", 0x1100),
    ("verify", "(Ljava/lang/String;Z)I", 0x1200),
    ("wipe", "([B)V", 0x1300),
]


@pytest.mark.parametrize(
    "pointer, big, thumb",
    [(8, False, False), (4, False, False), (8, True, False), (4, True, False), (4, False, True)],
)
def test_scanner_finds_the_table_in_every_word_size_and_byte_order(pointer, big, thumb) -> None:
    memory, table_at, _ = image(ENTRIES, pointer=pointer, big=big, thumb=thumb)

    (table,) = jni.find_native_tables(memory)

    assert table.address == table_at
    assert [(m.name, m.signature, m.implementation) for m in table.methods] == ENTRIES
    assert [m.entry_address for m in table.methods] == [
        table_at + i * 3 * pointer for i in range(3)
    ]
    assert table.methods[1].descriptor.arguments == ("Ljava/lang/String;", "Z")
    assert table.methods[0].descriptor.result == "Ljava/lang/String;"


def test_scanner_skips_junk_before_the_table_and_finds_unaligned_starts() -> None:
    memory, table_at, _ = image(ENTRIES, junk_before=5)

    (table,) = jni.find_native_tables(memory)

    assert table.address == table_at and len(table.methods) == 3


def test_scanner_handles_blocks_that_start_off_alignment() -> None:
    memory, _table_at, _ = image(ENTRIES)
    data = next(b for b in memory.blocks if b.name == ".data.rel.ro")
    shifted = tuple(
        jni.Block(b.name, 0x3004, bytes(4) + b.data, False) if b is data else b
        for b in memory.blocks
    )

    (table,) = jni.find_native_tables(jni.MemoryImage(shifted, 8))

    assert [m.name for m in table.methods] == ["secret", "verify", "wipe"]


def test_a_gap_splits_the_run_into_two_tables() -> None:
    memory, _, _ = image(ENTRIES, gap_after_first=3)

    first, second = jni.find_native_tables(memory)

    assert [m.name for m in first.methods] == ["secret"]
    assert [m.name for m in second.methods] == ["verify", "wipe"]


def test_registered_names_and_signatures_are_modified_utf8() -> None:
    entries = [
        ("secret", "(I)V", 0x1100),
        ("verify", "(Lcom/ex/\u00dcber;)V", 0x1200),  # 非 ASCII 类名
        ("$jacocoInit", "()[Z", 0x1300),  # javac 生成的名字以 $ 开头
    ]
    memory, _, _ = image(entries)

    (table,) = jni.find_native_tables(memory)

    assert [(m.name, m.signature) for m in table.methods] == [(n, s) for n, s, _ in entries]


def replace_block(memory: jni.MemoryImage, name: str, data: bytes) -> jni.MemoryImage:
    blocks = tuple(
        jni.Block(b.name, b.start, data, b.executable) if b.name == name else b
        for b in memory.blocks
    )
    return jni.MemoryImage(blocks, memory.pointer_size, memory.big_endian, memory.clear_low_bit)


@pytest.mark.parametrize(
    "entries",
    [
        [("secret", "I)V", 0x1100)],  # 签名不是描述符
        [("secret", "(I", 0x1100)],
        [("secret", "(Q)V", 0x1100)],
        [("secret", "(I)VV", 0x1100)],
        [("9bad", "(I)V", 0x1100)],  # 名称不是 Java 标识符
        [("a b", "(I)V", 0x1100)],
        [("secret", "(I)V", 0x2008)],  # 函数指针落在数据里
        [("secret", "(I)V", 0x9000)],  # 函数指针落在任何块之外
    ],
)
def test_scanner_rejects_triples_that_are_not_native_methods(entries) -> None:
    memory, _, _ = image(entries)

    assert jni.find_native_tables(memory) == []


def test_scanner_ignores_executable_blocks_and_empty_images() -> None:
    memory, _, _ = image(ENTRIES)
    only_code = jni.MemoryImage(
        tuple(jni.Block(b.name, b.start, b.data, True) for b in memory.blocks), 8
    )

    assert jni.find_native_tables(only_code) == []
    assert jni.find_native_tables(jni.MemoryImage((), 8)) == []
    with pytest.raises(ValueError):
        jni.MemoryImage((), 3)


def test_scanner_rejects_an_unterminated_or_oversized_string() -> None:
    memory, _, _ = image(ENTRIES)
    rodata = next(b for b in memory.blocks if b.name == ".rodata")
    cut = replace_block(memory, ".rodata", rodata.data.replace(b"\0", b"A"))

    assert jni.find_native_tables(cut) == []


def test_scanner_is_bounded() -> None:
    big = [("m%d" % i, "()V", 0x1100) for i in range(6000)]
    memory, _, _ = image(big, rodata_start=0x20000, data_start=0x80000, text_start=0x1000)

    first, rest = jni.find_native_tables(memory)

    assert (len(first.methods), len(rest.methods)) == (5000, 1000)


# ---- 工具 ---------------------------------------------------------------------------------------


class FakeProgram:
    def __init__(self, executable_format: str = "Executable and Linking Format (ELF)") -> None:
        self.format = executable_format
        self.transactions: list[tuple[str, int, bool | None]] = []
        self.next_id = 0

    def getExecutableFormat(self) -> str:
        return self.format

    def startTransaction(self, description: str) -> int:
        self.next_id += 1
        self.transactions.append((description, self.next_id, None))
        return self.next_id

    def endTransaction(self, transaction_id: int, commit: bool) -> None:
        description, ident, _ = self.transactions[-1]
        assert ident == transaction_id
        self.transactions[-1] = (description, ident, commit)

    def canUndo(self) -> bool:
        return True

    def getUndoName(self) -> str:
        return self.transactions[-1][0]


class FakeWorkspace:
    def __init__(self, program: FakeProgram, source: dict | None = None) -> None:
        self.program = program
        self.saved = 0
        self.source = source

    def source_of(self, program_id: str) -> dict | None:
        return self.source

    def get(self, program_id: str):
        assert program_id == "p1"
        return SimpleNamespace(getCurrentProgram=lambda: self.program)

    def save(self, program_id: str) -> None:
        self.saved += 1


def make_scan(*, statics=None, on_load=0x1E64, on_unload=None):
    import ghidra_mcp.tools.android as android

    memory, _, _ = image(ENTRIES)
    tables = tuple(jni.find_native_tables(memory))
    default = [
        android.StaticSymbol("Java_com_example_probe_Native_greet", 0x1C08, True),
        android.StaticSymbol("Java_com_example_probe_Native_add__II", 0x1D00, True),
        android.StaticSymbol(
            "Java_com_example_probe_Native_add__Ljava_lang_String_2I", 0x1D1C, False
        ),
        android.StaticSymbol("Java_com_example_my_1app_Util_is_1debugged_1", 0x1D8C, True),
        android.StaticSymbol("Java_garbage", 0x1F00, True),
    ]
    return android.JniScan(
        tuple(default if statics is None else statics), on_load, on_unload, tables
    )


def tools_with(
    monkeypatch: pytest.MonkeyPatch,
    program: FakeProgram,
    scan,
    *,
    store=None,
    source=None,
    **patches,
):
    import ghidra_mcp.tools.android as android

    names = {
        0x1C08: "Java_com_example_probe_Native_greet",
        0x1100: "FUN_00101100",
        0x1200: "FUN_00101200",
    }
    monkeypatch.setattr(android, "_scan_jni", lambda _p: scan)
    monkeypatch.setattr(android, "_address_at", lambda _p, offset: f"{offset:08x}")
    monkeypatch.setattr(
        android,
        "_label",
        lambda _p, offset: {"address": f"{offset:08x}", "function": names.get(offset)},
    )
    monkeypatch.setattr(
        android,
        "_table_callers",
        lambda _p, offset: [
            {
                "from": "00101e90",
                "function": "JNI_OnLoad",
                "function_address": "00101e64",
                "register_natives_call": "00101ec0",
            }
        ],
    )
    for name, value in patches.items():
        monkeypatch.setattr(android, name, value)
    workspace = FakeWorkspace(program, source)
    registry = ToolRegistry()
    android.register_android_tools(registry, workspace, store)
    return {t.name: t for t in registry.enabled_tools()}, workspace


def test_jni_natives_reports_static_exports_on_load_and_registered_tables(monkeypatch) -> None:
    tools, _ = tools_with(monkeypatch, FakeProgram(), make_scan(on_unload=0x1F80))
    tool = tools["jni_natives"]

    assert tool.annotations.readOnlyHint is True and tool.scope == "program"
    report = tool.handler("p1")

    assert report["on_load"] == {"address": "00001e64", "function": None}
    assert report["on_unload"]["address"] == "00001f80"
    rows = {row["symbol"]: row for row in report["static_exports"]}
    greet = rows["Java_com_example_probe_Native_greet"]
    assert (greet["java_class"], greet["method"], greet["overloaded"]) == (
        "com.example.probe.Native",
        "greet",
        False,
    )
    assert (
        greet["java_arguments"] is None
        and greet["function"] == "Java_com_example_probe_Native_greet"
    )
    add = rows["Java_com_example_probe_Native_add__Ljava_lang_String_2I"]
    assert add["java_arguments"] == ["java.lang.String", "int"] and add["exported"] is False
    assert rows["Java_com_example_probe_Native_add__II"]["java_arguments"] == ["int", "int"]
    escaped = rows["Java_com_example_my_1app_Util_is_1debugged_1"]
    assert (escaped["java_class"], escaped["method"]) == ("com.example.my_app.Util", "is_debugged_")
    assert rows["Java_garbage"]["decoded"] is False and rows["Java_garbage"]["java_class"] is None
    (table,) = report["registered_tables"]
    assert table["table_address"] == "00003000" and table["entry_count"] == 3
    assert table["referenced_from"][0]["register_natives_call"] == "00101ec0"
    secret, verify, wipe = table["methods"]
    assert (secret["name"], secret["signature"], secret["implementation"]) == (
        "secret",
        "(I)Ljava/lang/String;",
        "00001100",
    )
    assert secret["java_arguments"] == ["int"] and secret["java_return"] == "java.lang.String"
    assert secret["function"] == "FUN_00101100" and secret["entry_address"] == "00003000"
    assert (
        verify["java_arguments"] == ["java.lang.String", "boolean"]
        and verify["java_return"] == "int"
    )
    assert wipe["java_arguments"] == ["byte[]"] and wipe["java_return"] == "void"
    assert report["counts"] == {
        "static_exports": 5,
        "registered_tables": 1,
        "registered_methods": 3,
    }
    assert report["truncated"] is False


def test_jni_natives_is_bounded_and_validates_limit(monkeypatch) -> None:
    tools, _ = tools_with(monkeypatch, FakeProgram(), make_scan())
    report = tools["jni_natives"].handler("p1", limit=2)

    assert len(report["static_exports"]) == 2
    assert report["truncated"] is True
    (table,) = report["registered_tables"]  # 已注册方法有自己的额度
    assert len(table["methods"]) == 2 and table["truncated"] is True and table["entry_count"] == 3
    assert report["counts"]["registered_methods"] == 3
    for bad in (0, 5001):
        with pytest.raises(ToolInputError, match="limit"):
            tools["jni_natives"].handler("p1", limit=bad)


def test_jni_natives_without_any_jni_returns_empty_sections(monkeypatch) -> None:
    import ghidra_mcp.tools.android as android

    empty = android.JniScan((), None, None, ())
    tools, _ = tools_with(monkeypatch, FakeProgram(), empty)
    report = tools["jni_natives"].handler("p1")

    assert report["static_exports"] == [] and report["registered_tables"] == []
    assert report["on_load"] is None and report["counts"]["registered_methods"] == 0


def test_jni_tools_reject_non_elf_programs(monkeypatch) -> None:
    tools, _ = tools_with(monkeypatch, FakeProgram("Mac OS X Mach-O"), make_scan())

    for name in ("jni_natives", "jni_apply_types"):
        with pytest.raises(ToolInputError, match="只支持 ELF"):
            tools[name].handler("p1")


class FakeFunctions:
    """记录原型的假程序函数表：地址 -> (名称, 返回类型, 当前原型)。"""

    def __init__(
        self,
        functions: dict[int, tuple[str, str]],
        failing: set[int] = frozenset(),
        thunks: set[int] = frozenset(),
    ) -> None:
        self.functions = {
            k: [name, ret, f"{ret} {name}(void)"] for k, (name, ret) in functions.items()
        }
        self.failing = set(failing)
        self.thunks = set(thunks)
        self.calls: list[tuple[int, str]] = []

    def info(self, _program, offset):
        item = self.functions.get(offset)
        import ghidra_mcp.tools.android as android

        return (
            None if item is None else android.FunctionInfo(item[0], item[1], offset in self.thunks)
        )

    def apply(self, _program, offset, text):
        self.calls.append((offset, text))
        if offset in self.failing:
            raise ToolInputError("无法解析函数签名")
        item = self.functions[offset]
        old = item[2]
        match = re.match(r"(\S+) (\w+)\((.*)\)$", text)
        item[0], item[1], item[2] = match.group(2), match.group(1), text
        return {"name": item[0], "old": old, "new": text}


def apply_tools(monkeypatch, functions: FakeFunctions, scan=None, program=None):
    defined: list[str] = []
    tools, workspace = tools_with(
        monkeypatch,
        program or FakeProgram(),
        scan or make_scan(),
        _function_info=functions.info,
        _apply_prototype=functions.apply,
        _define_jni_types=lambda _p: defined.append("types") or ["t"] * 12,
    )
    return tools["jni_apply_types"], workspace, defined


FUNCTIONS = {
    0x1C08: ("Java_com_example_probe_Native_greet", "undefined8"),
    0x1D00: ("Java_com_example_probe_Native_add__II", "undefined4"),
    0x1D1C: ("Java_com_example_probe_Native_add__Ljava_lang_String_2I", "undefined4"),
    0x1D8C: ("Java_com_example_my_1app_Util_is_1debugged_1", "undefined4"),
    0x1E64: ("JNI_OnLoad", "undefined8"),
    0x1100: ("FUN_00101100", "undefined8"),
    0x1200: ("FUN_00101200", "undefined8"),
    0x1300: ("my_wipe", "undefined8"),  # 已被用户命名，不改名
}


def test_apply_types_sets_prototypes_from_the_decoded_names_and_signatures(monkeypatch) -> None:
    functions = FakeFunctions(FUNCTIONS)
    tool, workspace, defined = apply_tools(monkeypatch, functions)

    assert tool.annotations.readOnlyHint is False and tool.annotations.idempotentHint is True
    assert tool.annotations.destructiveHint is False
    result = tool.handler("p1")

    texts = dict(functions.calls)
    assert texts[0x1C08] == (
        "undefined8 Java_com_example_probe_Native_greet(JNIEnv *env, jobject thiz)"
    )
    assert texts[0x1D00] == (
        "undefined4 Java_com_example_probe_Native_add__II(JNIEnv *env, jobject thiz, jint arg0, jint arg1)"
    )
    assert texts[0x1D1C].endswith("(JNIEnv *env, jobject thiz, jstring arg0, jint arg1)")
    assert texts[0x1D8C].endswith("is_1debugged_1(JNIEnv *env, jobject thiz)")
    assert texts[0x1E64] == "jint JNI_OnLoad(JavaVM *vm, void *reserved)"
    assert texts[0x1100] == "jstring jni_secret_1100(JNIEnv *env, jobject thiz, jint arg0)"
    assert texts[0x1200] == (
        "jint jni_verify_1200(JNIEnv *env, jobject thiz, jstring arg0, jboolean arg1)"
    )
    assert texts[0x1300] == "void my_wipe(JNIEnv *env, jobject thiz, jbyteArray arg0)"
    assert 0x1F00 not in texts  # Java_garbage 解不出来，不碰
    rows = {row["address"]: row for row in result["applied"]}
    assert rows["00001100"]["renamed_from"] == "FUN_00101100"
    assert rows["00001300"]["renamed_from"] is None
    assert rows["00001e64"]["kind"] == "on_load"
    assert result["types_defined"] == 12 and result["category"] == "/JNI"
    assert result["counts"] == {"applied": 8, "changed": 8, "skipped": 0}
    assert defined == ["types"]
    assert workspace.saved == 1


def test_apply_types_runs_in_one_transaction_and_is_idempotent(monkeypatch) -> None:
    functions = FakeFunctions(FUNCTIONS)
    program = FakeProgram()
    tool, workspace, _ = apply_tools(monkeypatch, functions, program=program)

    first = tool.handler("p1")
    second = tool.handler("p1")

    assert [t[2] for t in program.transactions] == [True, True]  # 每次调用一个事务，均提交
    assert [t[0] for t in program.transactions] == ["Apply JNI types"] * 2
    assert first["counts"]["changed"] == 8
    # 第二次：改过名的函数不再是 FUN_，原型沿用现名，所以没有任何变化
    assert second["counts"] == {"applied": 8, "changed": 0, "skipped": 0}
    assert all(row["renamed_from"] is None for row in second["applied"])
    final = {offset: item[0] for offset, item in functions.functions.items()}
    assert final[0x1100] == "jni_secret_1100" and final[0x1200] == "jni_verify_1200"
    assert workspace.saved == 2


def test_apply_types_skips_missing_functions_and_failed_prototypes_but_continues(
    monkeypatch,
) -> None:
    functions = FakeFunctions({k: v for k, v in FUNCTIONS.items() if k != 0x1D00}, failing={0x1D8C})
    tool, _, _ = apply_tools(monkeypatch, functions)

    result = tool.handler("p1")

    skipped = {row["address"]: row["reason"] for row in result["skipped"]}
    assert skipped == {"00001d00": "该地址没有函数", "00001d8c": "无法解析函数签名"}
    assert result["counts"] == {"applied": 6, "changed": 6, "skipped": 2}


def test_a_thunk_hands_its_prototype_to_a_target_only_the_thunk_uses(monkeypatch) -> None:
    import ghidra_mcp.tools.android as android

    functions = FakeFunctions(
        {**FUNCTIONS, 0x2D8C: ("is_debugged_impl", "undefined4")}, thunks={0x1D8C, 0x1200}
    )
    monkeypatch.setattr(
        android,
        "_thunk_target",
        lambda _p, offset: (0x2D8C, "")
        if offset == 0x1D8C
        else (None, "是跳转桩（thunk），目标 00103000 还被 00104000 引用，可能被共用"),
    )
    tool, _, _ = apply_tools(monkeypatch, functions)

    result = tool.handler("p1")

    via = {row["address"]: row["via_thunk"] for row in result["applied"]}
    assert via["00002d8c"] == "00001d8c" and via["00001c08"] is None
    assert dict(functions.calls)[0x2D8C].startswith("undefined4 is_debugged_impl(JNIEnv *env")
    (skipped,) = result["skipped"]
    assert skipped["address"] == "00001200" and "可能被共用" in skipped["reason"]
    assert 0x1D8C not in dict(functions.calls) and 0x1200 not in dict(functions.calls)
    assert result["counts"] == {"applied": 7, "changed": 7, "skipped": 1}


def test_apply_types_rolls_back_when_type_definition_fails(monkeypatch) -> None:
    program = FakeProgram()
    functions = FakeFunctions(FUNCTIONS)
    tools, workspace = tools_with(
        monkeypatch,
        program,
        make_scan(),
        _function_info=functions.info,
        _apply_prototype=functions.apply,
        _define_jni_types=lambda _p: (_ for _ in ()).throw(ToolInputError("C 声明解析失败")),
    )

    with pytest.raises(ToolInputError, match="C 声明解析失败"):
        tools["jni_apply_types"].handler("p1")

    assert program.transactions[-1][2] is False
    assert workspace.saved == 0 and functions.calls == []


def test_a_static_export_that_is_also_registered_is_applied_once(monkeypatch) -> None:
    import ghidra_mcp.tools.android as android

    scan = android.JniScan(
        (android.StaticSymbol("Java_a_B_secret__I", 0x1100, True),),
        None,
        None,
        make_scan().tables,
    )
    functions = FakeFunctions(
        {
            0x1100: ("Java_a_B_secret__I", "undefined8"),
            0x1200: ("FUN_x", "undefined8"),
            0x1300: ("FUN_y", "undefined8"),
        }
    )
    tool, _, _ = apply_tools(monkeypatch, functions, scan)

    tool.handler("p1")

    assert [offset for offset, _ in functions.calls].count(0x1100) == 1
    assert functions.calls[0][1].startswith("undefined8 Java_a_B_secret__I(")


@pytest.mark.skipif(
    not (Path(__file__).parent / "fixtures" / "generated" / "libprobe-arm64.so").exists(),
    reason="未构建 tests/fixtures/generated/libprobe-*.so（见 tests/fixtures/README.md）",
)
def test_real_ndk_library_tables_scan_end_to_end() -> None:
    """用 tests/fixtures/generated 里真实的 NDK 构建物，通过 ELF 加载布局组装内存，扫出 3 项注册表。"""

    from ghidra_mcp import elf

    fixtures = Path(__file__).parent / "fixtures" / "generated"
    for name, pointer, thumb in (("arm64", 8, False), ("armv7", 4, True)):
        data = (fixtures / f"libprobe-{name}.so").read_bytes()
        report = elf.parse_elf(lambda o, n: data[o : o + n], len(data))
        layout = report.layout
        blocks = []
        for segment in layout.segments:
            if segment.kind != elf.PT_LOAD:
                continue
            content = data[segment.offset : segment.offset + segment.filesz]
            content += bytes(segment.memsz - len(content))
            blocks.append(jni.Block("load", segment.vaddr, content, bool(segment.flags & elf.PF_X)))
        # 共享库里的指针以 R_*_RELATIVE 重定位给出：把重定位还原进内存，就像 Ghidra 加载后那样
        relocated = apply_relative_relocations(data, layout, blocks, pointer)
        tables = jni.find_native_tables(jni.MemoryImage(tuple(relocated), pointer, False, thumb))

        assert len(tables) == 1, name
        assert [(m.name, m.signature) for m in tables[0].methods] == [
            ("secret", "(I)Ljava/lang/String;"),
            ("verify", "(Ljava/lang/String;Z)I"),
            ("wipe", "([B)V"),
        ]
        assert all(m.implementation % 2 == 0 for m in tables[0].methods)


def apply_relative_relocations(data, layout, blocks, pointer):
    """把 .rela.dyn/.rel.dyn 里的 RELATIVE 重定位写进块（addend 或原值），模拟加载器。"""

    from ghidra_mcp import elf

    dynamic = layout.dynamic
    if pointer == 8:
        start, size, entry, relative = dynamic[7], dynamic[8], 24, 1027  # RELA, R_AARCH64_RELATIVE
    else:
        start, size, entry, relative = dynamic[17], dynamic[18], 8, 23  # REL, R_ARM_RELATIVE
    table = layout.read_vaddr(start, size)
    patched = {b.start: bytearray(b.data) for b in blocks}
    for index in range(0, len(table), entry):
        if pointer == 8:
            where, info, addend = struct.unpack_from("<QQq", table, index)
            kind, value = info & 0xFFFFFFFF, addend
        else:
            where, info = struct.unpack_from("<II", table, index)
            kind = info & 0xFF
            block = next(b for b in blocks if b.start <= where < b.start + len(b.data))
            value = struct.unpack_from("<I", block.data, where - block.start)[0]
        if kind != relative:
            continue
        for block_start, content in patched.items():
            if block_start <= where < block_start + len(content):
                struct.pack_into(
                    "<Q" if pointer == 8 else "<I", content, where - block_start, value
                )
    assert elf is not None
    return [jni.Block(b.name, b.start, bytes(patched[b.start]), b.executable) for b in blocks]


# ---- Java 端：母 APK 里的 DEX 给短名补上参数、返回类型与 static ------------------------------


class FakeStore:
    """file_id -> (路径, 格式, 母文件)；只有一个文件时就是 "a" * 32。"""

    def __init__(
        self, apk: Path | None = None, kind: str = "apk", files: dict | None = None
    ) -> None:
        self.files = files or {"a" * 32: (apk, kind, None)}

    def get(self, file_id: str):
        _, kind, parent = self.files[file_id]
        return SimpleNamespace(format=SimpleNamespace(format=kind), parent_file_id=parent)

    def blob_path(self, file_id: str) -> Path:
        return self.files[file_id][0]


def apk_with_dex(path: Path, classes: dict) -> Path:
    import zipfile

    from test_dex_contract import build_dex

    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"\0")
        archive.writestr("classes.dex", build_dex(classes))
        archive.writestr("classes2.dex", b"not a dex at all")
    return path


JAVA = {
    "Lcom/example/probe/Native;": [
        ("greet", "(Ljava/lang/String;)Ljava/lang/String;", 0x0101),
        ("add", "(II)I", 0x0101),
        ("add", "(Ljava/lang/String;I)I", 0x0101),
    ],
    "Lcom/example/my_app/Util;": [("is_debugged_", "()I", 0x0109)],
}
APK_SOURCE = {"file_id": "a" * 32, "member": "lib/arm64-v8a/libprobe.so"}


def test_jni_natives_reads_the_parent_apks_dex_for_short_names(monkeypatch, tmp_path) -> None:
    store = FakeStore(apk_with_dex(tmp_path / "p.apk", JAVA))
    tools, _ = tools_with(monkeypatch, FakeProgram(), make_scan(), store=store, source=APK_SOURCE)

    report = tools["jni_natives"].handler("p1")

    rows = {row["symbol"]: row for row in report["static_exports"]}
    assert rows["Java_com_example_probe_Native_greet"]["java_declaration"] == {
        "descriptor": "(Ljava/lang/String;)Ljava/lang/String;",
        "java_arguments": ["java.lang.String"],
        "java_return": "java.lang.String",
        "static": False,
    }
    debugged = rows["Java_com_example_my_1app_Util_is_1debugged_1"]["java_declaration"]
    assert debugged["static"] is True and debugged["java_return"] == "int"
    assert rows["Java_com_example_probe_Native_add__II"]["java_declaration"]["java_return"] == "int"
    side = report["java_side"]
    assert side["dex_files"] == ["classes.dex"] and side["native_declarations"] == 4
    assert len(side["errors"]) == 1 and side["errors"][0].startswith("classes2.dex")


def test_apply_types_uses_the_dex_declaration_for_return_type_and_jclass(
    monkeypatch, tmp_path
) -> None:
    functions = FakeFunctions(FUNCTIONS)
    store = FakeStore(apk_with_dex(tmp_path / "p.apk", JAVA))
    tools, _ = tools_with(
        monkeypatch,
        FakeProgram(),
        make_scan(),
        store=store,
        source=APK_SOURCE,
        _function_info=functions.info,
        _apply_prototype=functions.apply,
        _define_jni_types=lambda _p: ["t"],
    )

    tools["jni_apply_types"].handler("p1")

    texts = dict(functions.calls)
    assert texts[0x1C08] == (
        "jstring Java_com_example_probe_Native_greet(JNIEnv *env, jobject thiz, jstring arg0)"
    )
    assert (
        texts[0x1D8C]
        == "jint Java_com_example_my_1app_Util_is_1debugged_1(JNIEnv *env, jclass clazz)"
    )
    assert (
        texts[0x1D00]
        == "jint Java_com_example_probe_Native_add__II(JNIEnv *env, jobject thiz, jint arg0, jint arg1)"
    )


def test_a_short_name_with_overloads_in_the_dex_is_not_guessed(monkeypatch, tmp_path) -> None:
    import ghidra_mcp.tools.android as android

    scan = make_scan(
        statics=[android.StaticSymbol("Java_com_example_probe_Native_add", 0x1D00, True)]
    )
    store = FakeStore(apk_with_dex(tmp_path / "p.apk", JAVA))
    tools, _ = tools_with(monkeypatch, FakeProgram(), scan, store=store, source=APK_SOURCE)

    (row,) = tools["jni_natives"].handler("p1")["static_exports"]

    assert row["java_declaration"] is None and "2 个同名" in row["java_declaration_note"]


@pytest.mark.parametrize(
    ("source", "kind"),
    [(None, "apk"), ({"file_id": "a" * 32, "member": None}, "apk"), (APK_SOURCE, "ipa")],
    ids=["opened-directly", "not-a-member", "parent-is-not-an-apk"],
)
def test_programs_not_opened_from_an_apk_have_no_java_side(
    monkeypatch, tmp_path, source, kind
) -> None:
    store = FakeStore(apk_with_dex(tmp_path / "p.apk", JAVA), kind)
    tools, _ = tools_with(monkeypatch, FakeProgram(), make_scan(), store=store, source=source)

    report = tools["jni_natives"].handler("p1")

    assert report["java_side"] is None
    assert all("java_declaration" not in row for row in report["static_exports"])


def test_a_corrupt_parent_apk_is_reported_not_raised(monkeypatch, tmp_path) -> None:
    broken = tmp_path / "broken.apk"
    broken.write_bytes(b"PK\x03\x04 not really a zip")
    tools, _ = tools_with(
        monkeypatch, FakeProgram(), make_scan(), store=FakeStore(broken), source=APK_SOURCE
    )

    side = tools["jni_natives"].handler("p1")["java_side"]

    assert side["dex_files"] == [] and side["errors"]


# ---- 跳转桩的目标 -------------------------------------------------------------------------------


class _ThunkAddress(int):
    def __str__(self) -> str:
        return f"{int(self):08x}"

    def getOffset(self) -> int:
        return int(self)


def _thunk_program(*, external=False, thunks=1, callers=(0x1D8C,)):
    target = SimpleNamespace(
        isExternal=lambda: external,
        isThunk=lambda: False,
        getEntryPoint=lambda: _ThunkAddress(0x2D8C),
        getFunctionThunkAddresses=lambda _recursive: [_ThunkAddress(0x1D8C)] * thunks,
    )
    thunk = SimpleNamespace(
        getThunkedFunction=lambda _recursive: target,
        getBody=lambda: SimpleNamespace(contains=lambda a: 0x1D8C <= a < 0x1D90),
    )
    return SimpleNamespace(
        getFunctionManager=lambda: SimpleNamespace(getFunctionAt=lambda _a: thunk),
        getReferenceManager=lambda: SimpleNamespace(
            getReferencesTo=lambda _a: [
                SimpleNamespace(getFromAddress=lambda c=c: _ThunkAddress(c)) for c in callers
            ]
        ),
    )


@pytest.mark.parametrize(
    ("options", "expected"),
    [
        ({}, (0x2D8C, "")),
        ({"external": True}, (None, "外部函数")),
        ({"thunks": 2}, (None, "别的跳转桩")),
        ({"callers": (0x1D8C, 0x5000)}, (None, "00005000")),
    ],
    ids=["only-this-thunk", "external", "second-thunk", "called-elsewhere"],
)
def test_thunk_targets_are_used_only_when_nothing_else_reaches_them(
    monkeypatch, options, expected
) -> None:
    import ghidra_mcp.tools.android as android

    monkeypatch.setattr(android, "_address_at", lambda _p, offset: _ThunkAddress(offset))

    offset, reason = android._thunk_target(_thunk_program(**options), 0x1D8C)

    assert offset == expected[0] and expected[1] in reason


# ---- AAB 与 APK 合集 ---------------------------------------------------------------------------


def _zip(path: Path, members: dict[str, bytes]) -> Path:
    import zipfile

    with zipfile.ZipFile(path, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return path


def test_a_library_from_an_aab_reads_every_modules_dex(monkeypatch, tmp_path) -> None:
    from test_dex_contract import build_dex

    native = {"Lcom/example/probe/Native;": JAVA["Lcom/example/probe/Native;"]}
    util = {"Lcom/example/my_app/Util;": JAVA["Lcom/example/my_app/Util;"]}
    aab = _zip(
        tmp_path / "app.aab",
        {
            "BundleConfig.pb": b"",
            "base/manifest/AndroidManifest.xml": b"",
            "base/dex/classes.dex": build_dex(native),
            "feature/dex/classes.dex": build_dex(util),
            "base/lib/arm64-v8a/libprobe.so": b"\x7fELF",
            "classes.dex": b"top-level dex is not part of a bundle",
        },
    )
    source = {"file_id": "a" * 32, "member": "base/lib/arm64-v8a/libprobe.so"}
    tools, _ = tools_with(
        monkeypatch, FakeProgram(), make_scan(), store=FakeStore(aab, "aab"), source=source
    )

    report = tools["jni_natives"].handler("p1")

    assert report["java_side"]["dex_files"] == ["base/dex/classes.dex", "feature/dex/classes.dex"]
    rows = {row["symbol"]: row for row in report["static_exports"]}
    assert rows["Java_com_example_my_1app_Util_is_1debugged_1"]["java_declaration"]["static"]


def test_a_library_from_an_abi_split_reads_the_dex_of_the_whole_apk_set(
    monkeypatch, tmp_path
) -> None:
    from test_dex_contract import build_dex

    base = _zip(tmp_path / "base.apk", {"AndroidManifest.xml": b"", "classes.dex": build_dex(JAVA)})
    split = _zip(
        tmp_path / "split.apk", {"AndroidManifest.xml": b"", "lib/arm64-v8a/libprobe.so": b"x"}
    )
    bundle = _zip(
        tmp_path / "app.xapk",
        {
            "manifest.json": b"{}",
            "config.arm64_v8a.apk": split.read_bytes(),
            "com.example.probe.apk": base.read_bytes(),
            "broken.apk": b"PK\x03\x04 not a zip",
        },
    )
    store = FakeStore(
        files={"s" * 32: (bundle, "apk_set", None), "a" * 32: (split, "apk", "s" * 32)}
    )
    tools, _ = tools_with(monkeypatch, FakeProgram(), make_scan(), store=store, source=APK_SOURCE)

    side = tools["jni_natives"].handler("p1")["java_side"]

    assert side["dex_files"] == ["com.example.probe.apk!/classes.dex"]
    assert side["native_declarations"] == 4
    assert [error.split("：")[0] for error in side["errors"]] == ["broken.apk"]


def test_apk_set_reading_is_capped(monkeypatch, tmp_path) -> None:
    from ghidra_mcp import dex
    from test_dex_contract import build_dex

    one = _zip(tmp_path / "one.apk", {"classes.dex": build_dex(JAVA)}).read_bytes()
    bundle = _zip(tmp_path / "many.apks", {f"splits/s{i}.apk": one for i in range(5)})
    monkeypatch.setattr(dex, "MAX_SET_APKS", 2)

    found = dex.natives_in_apk_set(bundle)

    assert found.truncated and len(found.dex_files) == 2

    monkeypatch.setattr(dex, "MAX_SET_APKS", 64)
    monkeypatch.setattr(dex, "MAX_SET_APK_BYTES", 100)
    capped = dex.natives_in_apk_set(bundle)
    assert capped.dex_files == [] and all("超过上限 100" in error for error in capped.errors)


def test_a_nested_apk_with_an_oversized_directory_is_refused_like_an_upload(
    monkeypatch, tmp_path
) -> None:
    from ghidra_mcp import dex, formats
    from test_dex_contract import build_dex

    crowded = _zip(
        tmp_path / "crowded.apk",
        {"classes.dex": build_dex(JAVA), **{f"r/{i}": b"" for i in range(20)}},
    )
    bundle = _zip(tmp_path / "app.xapk", {"base.apk": crowded.read_bytes()})
    monkeypatch.setattr(formats, "MAX_ZIP_MEMBERS", 10)

    found = dex.natives_in_apk_set(bundle)

    assert found.dex_files == [] and "成员数超过上限" in found.errors[0]


def test_scan_native_tables_reports_truncation_when_max_tables_exceeded(monkeypatch) -> None:
    entries = [("m0", "()V", 0x1100), ("m1", "()V", 0x1200), ("m2", "()V", 0x1300)]
    memory, _, _ = image(entries, gap_after_first=2)
    # Build 3 separate tables by inserting gaps between all 3 entries
    rodata = next(b for b in memory.blocks if b.name == ".rodata")
    text = next(b for b in memory.blocks if b.name == ".text")
    data = next(b for b in memory.blocks if b.name == ".data.rel.ro")
    # Extract the 3 method triples from data (first triple at 0..24, gap of 2 words = 16 bytes, then 2 triples)
    triple0 = data.data[:24]
    triple1 = data.data[40:64]
    triple2 = data.data[64:88]
    gap = bytes(16)
    three_tables = jni.MemoryImage(
        (text, rodata, jni.Block(".data.rel.ro", data.start, triple0 + gap + triple1 + gap + triple2, False)),
        8,
    )

    monkeypatch.setattr(jni, "_MAX_TABLES", 3)
    exact = jni.scan_native_tables(three_tables)
    assert len(exact.tables) == 3 and exact.truncated is False

    monkeypatch.setattr(jni, "_MAX_TABLES", 2)
    capped = jni.scan_native_tables(three_tables)
    assert len(capped.tables) == 2 and capped.truncated is True


def test_jni_natives_surfaces_method_table_and_memory_truncation(monkeypatch) -> None:
    import ghidra_mcp.tools.android as android

    # Case 1: 0 static exports, 1 table with 3 methods, limit=2 -> top-level truncated must be True!
    scan = make_scan(statics=[])
    tools, _ = tools_with(monkeypatch, FakeProgram(), scan)
    report = tools["jni_natives"].handler("p1", limit=2)
    assert len(report["registered_tables"]) == 1
    assert report["registered_tables"][0]["truncated"] is True
    assert report["truncated"] is True
    assert report["tables_truncated"] is False
    assert report["memory_truncated"] is False

    # Case 2: tables_truncated and memory skipped blocks surfaced with warnings
    truncated_scan = android.JniScan(
        (),
        None,
        None,
        scan.tables,
        tables_truncated=True,
        memory_skipped_blocks=2,
        memory_skipped_bytes=1024 * 1024,
    )
    tools2, _ = tools_with(monkeypatch, FakeProgram(), truncated_scan)
    report2 = tools2["jni_natives"].handler("p1", limit=100)
    assert report2["truncated"] is True
    assert report2["tables_truncated"] is True
    assert report2["memory_truncated"] is True
    assert report2["memory_skipped_blocks"] == 2
    assert report2["memory_skipped_bytes"] == 1024 * 1024
    assert report2["warning"] is not None
    assert "跳过" in report2["warning"] and "上限" in report2["warning"]


def test_memory_image_tracks_skipped_blocks_and_bytes(monkeypatch) -> None:
    import sys
    import ghidra_mcp.tools.android as android

    class FakeJArray:
        def __init__(self, _kind):
            pass

        def __call__(self, size: int):
            return bytearray(size)

    monkeypatch.setitem(sys.modules, "jpype", SimpleNamespace(JArray=FakeJArray, JByte=object()))
    monkeypatch.setattr(android, "_MAX_IMAGE_BYTES", 100)

    def make_block(name: str, start: int, payload: bytes, *, init: bool = True, overlay: bool = False):
        def get_bytes(_start, buf):
            buf[:] = payload

        return SimpleNamespace(
            getName=lambda: name,
            getStart=lambda: SimpleNamespace(getOffset=lambda: start),
            getSize=lambda: len(payload),
            isInitialized=lambda: init,
            isOverlay=lambda: overlay,
            isExecute=lambda: False,
            getBytes=get_bytes,
        )

    program = SimpleNamespace(
        getMemory=lambda: SimpleNamespace(
            getBlocks=lambda: [
                make_block(".rodata", 0x1000, b"a" * 60),
                make_block(".huge", 0x2000, b"b" * 80),  # exceeds remaining 40-byte budget
                make_block(".small", 0x3000, b"c" * 30),  # fits in remaining 40-byte budget
                make_block(".bss", 0x4000, b"\0" * 200, init=False),  # uninitialized -> ignored
            ]
        ),
        getDefaultPointerSize=lambda: 8,
        getLanguage=lambda: SimpleNamespace(isBigEndian=lambda: False, getProcessor=lambda: "AARCH64"),
    )

    img = android._memory_image(program)
    assert [b.name for b in img.blocks] == [".rodata", ".small"]
    assert img.skipped_blocks == 1
    assert img.skipped_bytes == 80
    assert img.truncated is True
