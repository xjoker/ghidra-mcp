"""JNI 约定里不依赖 JVM 的部分：导出名解码、方法描述符、JNINativeMethod 表扫描与 JNI 类型声明。

函数表布局按 JNI 规范的函数表顺序（索引 4 为 GetVersion，最后一个为 GetStringUTFLengthAsLong）
自行书写，没有复制任何第三方头文件。
"""

from __future__ import annotations

from array import array
from bisect import bisect_right
from collections.abc import Sequence
from dataclasses import dataclass
import re
import sys

# ---- 描述符 -------------------------------------------------------------------------------------

_PRIMITIVES = {
    "Z": "boolean",
    "B": "byte",
    "C": "char",
    "S": "short",
    "I": "int",
    "J": "long",
    "F": "float",
    "D": "double",
}
_C_PRIMITIVES = {key: f"j{value}" for key, value in _PRIMITIVES.items()}
_C_ARRAYS = {f"[{key}": f"j{value}Array" for key, value in _PRIMITIVES.items()}
_C_OBJECTS = {
    "Ljava/lang/String;": "jstring",
    "Ljava/lang/Class;": "jclass",
    "Ljava/lang/Throwable;": "jthrowable",
}
_MAX_DESCRIPTOR_CHARS = 1024
_MAX_ARGUMENTS = 255
_CLASS_BODY = re.compile(r"[^;\[./()<>]+(?:/[^;\[./()<>]+)*")


def split_arguments(text: str) -> list[str] | None:
    """参数描述符串（如 `Ljava/lang/String;I[B`）拆成每个参数的描述符；不合法返回 None。"""

    if len(text) > _MAX_DESCRIPTOR_CHARS:
        return None
    found: list[str] = []
    index = 0
    while index < len(text):
        start = index
        while index < len(text) and text[index] == "[":
            index += 1
        if index >= len(text):
            return None
        kind = text[index]
        if kind == "L":
            end = text.find(";", index)
            if end <= index + 1 or not _CLASS_BODY.fullmatch(text, index + 1, end):
                return None
            index = end + 1
        elif kind in _PRIMITIVES:
            index += 1
        else:
            return None
        found.append(text[start:index])
        if len(found) > _MAX_ARGUMENTS:
            return None
    return found


@dataclass(frozen=True, slots=True)
class MethodDescriptor:
    arguments: tuple[str, ...]
    result: str  # 返回值描述符，`V` 表示 void

    @property
    def text(self) -> str:
        return f"({''.join(self.arguments)}){self.result}"


def parse_method_descriptor(text: str) -> MethodDescriptor | None:
    """`(Ljava/lang/String;I)V` 形式的方法描述符；不合法返回 None。"""

    if not text.startswith("(") or len(text) > _MAX_DESCRIPTOR_CHARS:
        return None
    close = text.find(")")
    if close < 0:
        return None
    arguments = split_arguments(text[1:close])
    result = text[close + 1 :]
    if arguments is None:
        return None
    if result != "V" and split_arguments(result) != [result]:
        return None
    return MethodDescriptor(tuple(arguments), result)


def java_type(descriptor: str) -> str:
    """描述符转 Java 源码里的类型名：`[Ljava/lang/String;` -> `java.lang.String[]`。"""

    dimensions = len(descriptor) - len(descriptor.lstrip("["))
    base = descriptor[dimensions:]
    if base == "V":
        name = "void"
    elif base in _PRIMITIVES:
        name = _PRIMITIVES[base]
    else:
        name = base[1:-1].replace("/", ".")
    return name + "[]" * dimensions


def c_type(descriptor: str) -> str:
    """描述符对应的 JNI C 类型名；`V` 为 void。"""

    if descriptor == "V":
        return "void"
    if descriptor in _C_PRIMITIVES:
        return _C_PRIMITIVES[descriptor]
    if descriptor in _C_ARRAYS:
        return _C_ARRAYS[descriptor]
    if descriptor.startswith("["):
        return "jobjectArray"
    return _C_OBJECTS.get(descriptor, "jobject")


def prototype(
    name: str, descriptor: MethodDescriptor | list[str], result: str, *, static: bool = False
) -> str:
    """native 方法的 C 原型文本；`result` 是返回类型的 C 写法。static 方法的第二个参数是 jclass。"""

    arguments = descriptor.arguments if isinstance(descriptor, MethodDescriptor) else descriptor
    parameters = ["JNIEnv *env", "jclass clazz" if static else "jobject thiz"]
    parameters += [f"{c_type(item)} arg{index}" for index, item in enumerate(arguments)]
    return f"{result} {name}({', '.join(parameters)})"


# ---- 导出名解码 ---------------------------------------------------------------------------------

_HEX4 = re.compile(r"[0-9a-fA-F]{4}")
_ESCAPES = {"1": "_", "2": ";", "3": "["}
_SEPARATOR = object()


@dataclass(frozen=True, slots=True)
class DecodedExport:
    java_class: str
    method: str
    argument_descriptors: str | None  # 长名（带 __）才有；短名为 None
    arguments: tuple[str, ...] | None  # 每个参数的描述符
    valid_arguments: bool = True  # 长名的参数部分是否是合法描述符串

    @property
    def overloaded(self) -> bool:
        return self.argument_descriptors is not None

    @property
    def java_arguments(self) -> list[str] | None:
        return None if self.arguments is None else [java_type(item) for item in self.arguments]


def _tokens(text: str) -> list[object] | None:
    """按 JNI 的名称转义切分：普通字符、转义还原的字符和 `_` 分隔符；非法转义返回 None。"""

    tokens: list[object] = []
    index = 0
    while index < len(text):
        char = text[index]
        if char != "_":
            tokens.append(char)
            index += 1
            continue
        following = text[index + 1 : index + 2]
        if following in _ESCAPES:
            tokens.append(_ESCAPES[following])
            index += 2
        elif following == "0":
            digits = text[index + 2 : index + 6]
            if not _HEX4.fullmatch(digits):
                return None
            tokens.append(chr(int(digits, 16)))
            index += 6
        else:
            tokens.append(_SEPARATOR)
            index += 1
    return tokens


def _join(tokens: Sequence[object], separator: str) -> str:
    return "".join(separator if item is _SEPARATOR else str(item) for item in tokens)


def decode_export(symbol: str) -> DecodedExport | None:
    """`Java_<类>_<方法>[__<参数>]` 解码为 Java 类、方法与参数；不是合法的 JNI 导出名返回 None。

    类路径中的 `_` 分隔符还原为 `.`，`_1` 为 `_`，`_2` 为 `;`，`_3` 为 `[`，`_0xxxx` 为 Unicode 字符。
    导出名只含参数、不含返回类型，所以返回类型无法从名称得知。
    """

    if not symbol.startswith("Java_"):
        return None
    tokens = _tokens(symbol[5:])
    if tokens is None:
        return None
    boundary = next(
        (
            index
            for index in range(len(tokens) - 1)
            if tokens[index] is _SEPARATOR and tokens[index + 1] is _SEPARATOR
        ),
        None,
    )
    short = tokens if boundary is None else tokens[:boundary]
    last = max((index for index, item in enumerate(short) if item is _SEPARATOR), default=None)
    if last is None or last == 0 or last == len(short) - 1:
        return None
    java_class = _join(short[:last], ".")
    method = _join(short[last + 1 :], "")
    if boundary is None:
        return DecodedExport(java_class, method, None, None)
    descriptors = _join(tokens[boundary + 2 :], "/")
    arguments = split_arguments(descriptors)
    return DecodedExport(
        java_class,
        method,
        descriptors,
        None if arguments is None else tuple(arguments),
        arguments is not None,
    )


# ---- JNINativeMethod 表 -------------------------------------------------------------------------

_IDENTIFIER = re.compile(r"(?:[^\W\d]|\$)[\w$]*")  # javac 生成的名字可以以 $ 开头
_MAX_NAME_BYTES = 256
_MAX_SIGNATURE_BYTES = _MAX_DESCRIPTOR_CHARS
_MAX_TABLES = 256
_MAX_TABLE_ENTRIES = 5000


@dataclass(frozen=True, slots=True)
class Block:
    """镜像里的一段已初始化内存。"""

    name: str
    start: int
    data: bytes
    executable: bool

    @property
    def end(self) -> int:
        return self.start + len(self.data)


@dataclass(frozen=True, slots=True)
class MemoryImage:
    """扫描用的内存快照：每个已初始化块的字节，指针宽度与字节序。"""

    blocks: tuple[Block, ...]
    pointer_size: int  # 4 或 8
    big_endian: bool = False
    clear_low_bit: bool = False  # ARM32：函数指针最低位是 Thumb 标记，不属于地址
    skipped_blocks: int = 0
    skipped_bytes: int = 0

    def __post_init__(self) -> None:
        if self.pointer_size not in (4, 8):
            raise ValueError("pointer_size 必须是 4 或 8")

    @property
    def truncated(self) -> bool:
        return self.skipped_blocks > 0


@dataclass(frozen=True, slots=True)
class NativeTableScan:
    """JNINativeMethod 表扫描结果，含是否达到表数量上限。"""

    tables: tuple[NativeTable, ...]
    truncated: bool = False


@dataclass(frozen=True, slots=True)
class NativeMethod:
    entry_address: int  # 这一项在表里的地址
    name: str
    signature: str
    descriptor: MethodDescriptor
    implementation: int  # 已清除 Thumb 标记


@dataclass(frozen=True, slots=True)
class NativeTable:
    address: int
    methods: tuple[NativeMethod, ...]


class _Lookup:
    def __init__(self, image: MemoryImage) -> None:
        ordered = sorted(image.blocks, key=lambda block: block.start)
        self._blocks = ordered
        self._starts = [block.start for block in ordered]
        executable = [block for block in ordered if block.executable]
        self._exec_low = min((block.start for block in executable), default=0)
        self._exec_high = max((block.end for block in executable), default=0)
        self._mask = ~1 if image.clear_low_bit else ~0

    def block_at(self, address: int) -> Block | None:
        index = bisect_right(self._starts, address) - 1
        if index < 0:
            return None
        block = self._blocks[index]
        return block if address < block.end else None

    def is_code(self, address: int) -> bool:
        address &= self._mask
        if not self._exec_low <= address < self._exec_high:
            return False
        block = self.block_at(address)
        return block is not None and block.executable

    def is_mapped(self, address: int) -> bool:
        return self.block_at(address) is not None

    def c_string(self, address: int, limit: int) -> bytes | None:
        block = self.block_at(address)
        if block is None:
            return None
        offset = address - block.start
        end = block.data.find(b"\0", offset, offset + limit + 1)
        return None if end < 0 else block.data[offset:end]

    def code_address(self, value: int) -> int:
        return value & self._mask


def _words(block: Block, pointer_size: int, big_endian: bool) -> tuple[array[int], int]:
    """块按指针宽度切成整数数组，返回数组与首个对齐字的块内偏移。"""

    skip = -block.start % pointer_size
    usable = (len(block.data) - skip) // pointer_size * pointer_size
    words = array("I" if pointer_size == 4 else "Q")
    words.frombytes(block.data[skip : skip + usable])
    if big_endian != (sys.byteorder == "big"):
        words.byteswap()
    return words, skip


def _entry(lookup: _Lookup, name_pointer: int, signature_pointer: int, code_pointer: int):
    # 字符串可以在任何已初始化的块里：没有节头的库，Ghidra 按程序头建块，.rodata 与代码同在一个块。
    if not (
        lookup.is_code(code_pointer)
        and lookup.is_mapped(name_pointer)
        and lookup.is_mapped(signature_pointer)
    ):
        return None
    raw_signature = lookup.c_string(signature_pointer, _MAX_SIGNATURE_BYTES)
    if not raw_signature or raw_signature[:1] != b"(":
        return None
    raw_name = lookup.c_string(name_pointer, _MAX_NAME_BYTES)
    if not raw_name:
        return None
    name, signature = _modified_utf8(raw_name), _modified_utf8(raw_signature)
    if name is None or signature is None:
        return None
    descriptor = parse_method_descriptor(signature)
    if descriptor is None or not _IDENTIFIER.fullmatch(name):
        return None
    return name, signature, descriptor


def _modified_utf8(raw: bytes) -> str | None:
    """JNI 的字符串是 modified UTF-8：补充平面字符写成两个各 3 字节的代理项，这里合成一个字符。"""

    try:
        text = raw.decode("utf-8", "surrogatepass")
        return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le")
    except UnicodeError:
        return None


def scan_native_tables(image: MemoryImage) -> NativeTableScan:
    """在非可执行的已初始化内存里找 `{name, signature, fnPtr}` 三元组连成的 JNINativeMethod 表。

    三元组要求：前两个指针指向 C 字符串，名称是 Java 标识符，签名是合法方法描述符，
    第三个指针指向可执行内存。连续的合法三元组合并为一张表。运行时才在栈或堆上拼出来的表找不到。
    """

    lookup = _Lookup(image)
    stride = image.pointer_size
    tables: list[NativeTable] = []
    for block in sorted(image.blocks, key=lambda item: item.start):
        if block.executable or len(block.data) < 3 * stride:
            continue
        words, skip = _words(block, stride, image.big_endian)
        index = 0
        while index + 3 <= len(words):
            methods: list[NativeMethod] = []
            cursor = index
            while cursor + 3 <= len(words) and len(methods) < _MAX_TABLE_ENTRIES:
                found = _entry(lookup, words[cursor], words[cursor + 1], words[cursor + 2])
                if found is None:
                    break
                if len(tables) >= _MAX_TABLES:
                    return NativeTableScan(tuple(tables), True)
                name, signature, descriptor = found
                methods.append(
                    NativeMethod(
                        block.start + skip + cursor * stride,
                        name,
                        signature,
                        descriptor,
                        lookup.code_address(words[cursor + 2]),
                    )
                )
                cursor += 3
            if methods:
                tables.append(NativeTable(methods[0].entry_address, tuple(methods)))
                index = cursor
            else:
                index += 1
    return NativeTableScan(tuple(tables), False)


def find_native_tables(image: MemoryImage) -> list[NativeTable]:
    """返回扫描到的 JNINativeMethod 表列表；需要截断标记时改用 scan_native_tables。"""

    return list(scan_native_tables(image).tables)


# ---- JNI 类型声明 -------------------------------------------------------------------------------

_JNI_TYPES = """
typedef unsigned char jboolean;
typedef signed char jbyte;
typedef unsigned short jchar;
typedef short jshort;
typedef int jint;
typedef long long jlong;
typedef float jfloat;
typedef double jdouble;
typedef jint jsize;
typedef void *jobject;
typedef jobject jclass;
typedef jobject jstring;
typedef jobject jarray;
typedef jarray jobjectArray;
typedef jarray jbooleanArray;
typedef jarray jbyteArray;
typedef jarray jcharArray;
typedef jarray jshortArray;
typedef jarray jintArray;
typedef jarray jlongArray;
typedef jarray jfloatArray;
typedef jarray jdoubleArray;
typedef jobject jthrowable;
typedef jobject jweak;
typedef void *jfieldID;
typedef void *jmethodID;
typedef union jvalue {
    jboolean z;
    jbyte b;
    jchar c;
    jshort s;
    jint i;
    jlong j;
    jfloat f;
    jdouble d;
    jobject l;
} jvalue;
typedef enum jobjectRefType {
    JNIInvalidRefType = 0,
    JNILocalRefType = 1,
    JNIGlobalRefType = 2,
    JNIWeakGlobalRefType = 3
} jobjectRefType;
typedef struct JNINativeMethod {
    char *name;
    char *signature;
    void *fnPtr;
} JNINativeMethod;
struct JNINativeInterface;
struct JNIInvokeInterface;
typedef struct JNINativeInterface *JNIEnv;
typedef struct JNIInvokeInterface *JavaVM;
struct JNIInvokeInterface {
    void *reserved0;
    void *reserved1;
    void *reserved2;
    jint (*DestroyJavaVM)(JavaVM *vm);
    jint (*AttachCurrentThread)(JavaVM *vm, JNIEnv **penv, void *args);
    jint (*DetachCurrentThread)(JavaVM *vm);
    jint (*GetEnv)(JavaVM *vm, JNIEnv **penv, jint version);
    jint (*AttachCurrentThreadAsDaemon)(JavaVM *vm, JNIEnv **penv, void *args);
};
"""

# 函数表按 JNI 规范的顺序：4 个保留槽，之后每个函数一个槽。每组 Call*Method 在 Object、Boolean、
# Byte、Char、Short、Int、Long、Float、Double、Void 之后各三个变体（`...`、`V` 即 va_list、`A` 即 jvalue 数组）。
_TYPES = ("Object", "Boolean", "Byte", "Char", "Short", "Int", "Long", "Float", "Double")
_C_RESULT = {
    "Object": "jobject",
    "Boolean": "jboolean",
    "Byte": "jbyte",
    "Char": "jchar",
    "Short": "jshort",
    "Int": "jint",
    "Long": "jlong",
    "Float": "jfloat",
    "Double": "jdouble",
    "Void": "void",
}
_ARRAY_C = {
    "Boolean": "jboolean",
    "Byte": "jbyte",
    "Char": "jchar",
    "Short": "jshort",
    "Int": "jint",
    "Long": "jlong",
    "Float": "jfloat",
    "Double": "jdouble",
}


def _slot(result: str, name: str, parameters: str) -> str:
    separator = ", " if parameters else ""
    return f"    {result} (*{name})(JNIEnv *env{separator}{parameters});"


def _call_family(prefix: str, receiver: str) -> list[str]:
    """Call<Type>Method 家族：每种返回类型三个槽。"""

    lines: list[str] = []
    for kind in (*_TYPES, "Void"):
        result = _C_RESULT[kind]
        base = f"{prefix}{kind}Method"
        lines.append(_slot(result, base, f"{receiver}, jmethodID methodID, ..."))
        lines.append(_slot(result, f"{base}V", f"{receiver}, jmethodID methodID, void *args"))
        lines.append(_slot(result, f"{base}A", f"{receiver}, jmethodID methodID, jvalue *args"))
    return lines


def _function_table() -> list[str]:
    lines = [f"    void *reserved{index};" for index in range(4)]
    add = lines.append
    for line in (
        _slot("jint", "GetVersion", ""),
        _slot("jclass", "DefineClass", "char *name, jobject loader, jbyte *buf, jsize len"),
        _slot("jclass", "FindClass", "char *name"),
        _slot("jmethodID", "FromReflectedMethod", "jobject method"),
        _slot("jfieldID", "FromReflectedField", "jobject field"),
        _slot(
            "jobject",
            "ToReflectedMethod",
            "jclass cls, jmethodID methodID, jboolean isStatic",
        ),
        _slot("jclass", "GetSuperclass", "jclass sub"),
        _slot("jboolean", "IsAssignableFrom", "jclass sub, jclass sup"),
        _slot("jobject", "ToReflectedField", "jclass cls, jfieldID fieldID, jboolean isStatic"),
        _slot("jint", "Throw", "jthrowable obj"),
        _slot("jint", "ThrowNew", "jclass clazz, char *msg"),
        _slot("jthrowable", "ExceptionOccurred", ""),
        _slot("void", "ExceptionDescribe", ""),
        _slot("void", "ExceptionClear", ""),
        _slot("void", "FatalError", "char *msg"),
        _slot("jint", "PushLocalFrame", "jint capacity"),
        _slot("jobject", "PopLocalFrame", "jobject result"),
        _slot("jobject", "NewGlobalRef", "jobject obj"),
        _slot("void", "DeleteGlobalRef", "jobject globalRef"),
        _slot("void", "DeleteLocalRef", "jobject localRef"),
        _slot("jboolean", "IsSameObject", "jobject ref1, jobject ref2"),
        _slot("jobject", "NewLocalRef", "jobject ref"),
        _slot("jint", "EnsureLocalCapacity", "jint capacity"),
        _slot("jobject", "AllocObject", "jclass clazz"),
        _slot("jobject", "NewObject", "jclass clazz, jmethodID methodID, ..."),
        _slot("jobject", "NewObjectV", "jclass clazz, jmethodID methodID, void *args"),
        _slot("jobject", "NewObjectA", "jclass clazz, jmethodID methodID, jvalue *args"),
        _slot("jclass", "GetObjectClass", "jobject obj"),
        _slot("jboolean", "IsInstanceOf", "jobject obj, jclass clazz"),
        _slot("jmethodID", "GetMethodID", "jclass clazz, char *name, char *sig"),
    ):
        add(line)
    lines += _call_family("Call", "jobject obj")
    lines += _call_family("CallNonvirtual", "jobject obj, jclass clazz")
    add(_slot("jfieldID", "GetFieldID", "jclass clazz, char *name, char *sig"))
    for kind in _TYPES:
        add(_slot(_C_RESULT[kind], f"Get{kind}Field", "jobject obj, jfieldID fieldID"))
    for kind in _TYPES:
        add(
            _slot(
                "void", f"Set{kind}Field", f"jobject obj, jfieldID fieldID, {_C_RESULT[kind]} value"
            )
        )
    add(_slot("jmethodID", "GetStaticMethodID", "jclass clazz, char *name, char *sig"))
    lines += _call_family("CallStatic", "jclass clazz")
    add(_slot("jfieldID", "GetStaticFieldID", "jclass clazz, char *name, char *sig"))
    for kind in _TYPES:
        add(_slot(_C_RESULT[kind], f"GetStatic{kind}Field", "jclass clazz, jfieldID fieldID"))
    for kind in _TYPES:
        add(
            _slot(
                "void",
                f"SetStatic{kind}Field",
                f"jclass clazz, jfieldID fieldID, {_C_RESULT[kind]} value",
            )
        )
    for line in (
        _slot("jstring", "NewString", "jchar *unicodeChars, jsize len"),
        _slot("jsize", "GetStringLength", "jstring string"),
        _slot("jchar *", "GetStringChars", "jstring string, jboolean *isCopy"),
        _slot("void", "ReleaseStringChars", "jstring string, jchar *chars"),
        _slot("jstring", "NewStringUTF", "char *bytes"),
        _slot("jsize", "GetStringUTFLength", "jstring string"),
        _slot("char *", "GetStringUTFChars", "jstring string, jboolean *isCopy"),
        _slot("void", "ReleaseStringUTFChars", "jstring string, char *utf"),
        _slot("jsize", "GetArrayLength", "jarray array"),
        _slot(
            "jobjectArray",
            "NewObjectArray",
            "jsize length, jclass elementClass, jobject initialElement",
        ),
        _slot("jobject", "GetObjectArrayElement", "jobjectArray array, jsize index"),
        _slot("void", "SetObjectArrayElement", "jobjectArray array, jsize index, jobject value"),
    ):
        add(line)
    for kind, element in _ARRAY_C.items():
        add(_slot(f"j{kind.lower()}Array", f"New{kind}Array", "jsize length"))
    for kind, element in _ARRAY_C.items():
        add(
            _slot(
                f"{element} *",
                f"Get{kind}ArrayElements",
                f"j{kind.lower()}Array array, jboolean *isCopy",
            )
        )
    for kind, element in _ARRAY_C.items():
        add(
            _slot(
                "void",
                f"Release{kind}ArrayElements",
                f"j{kind.lower()}Array array, {element} *elems, jint mode",
            )
        )
    for kind, element in _ARRAY_C.items():
        add(
            _slot(
                "void",
                f"Get{kind}ArrayRegion",
                f"j{kind.lower()}Array array, jsize start, jsize len, {element} *buf",
            )
        )
    for kind, element in _ARRAY_C.items():
        add(
            _slot(
                "void",
                f"Set{kind}ArrayRegion",
                f"j{kind.lower()}Array array, jsize start, jsize len, {element} *buf",
            )
        )
    for line in (
        _slot("jint", "RegisterNatives", "jclass clazz, JNINativeMethod *methods, jint nMethods"),
        _slot("jint", "UnregisterNatives", "jclass clazz"),
        _slot("jint", "MonitorEnter", "jobject obj"),
        _slot("jint", "MonitorExit", "jobject obj"),
        _slot("jint", "GetJavaVM", "JavaVM **vm"),
        _slot("void", "GetStringRegion", "jstring str, jsize start, jsize len, jchar *buf"),
        _slot("void", "GetStringUTFRegion", "jstring str, jsize start, jsize len, char *buf"),
        _slot("void *", "GetPrimitiveArrayCritical", "jarray array, jboolean *isCopy"),
        _slot("void", "ReleasePrimitiveArrayCritical", "jarray array, void *carray, jint mode"),
        _slot("jchar *", "GetStringCritical", "jstring string, jboolean *isCopy"),
        _slot("void", "ReleaseStringCritical", "jstring string, jchar *carray"),
        _slot("jweak", "NewWeakGlobalRef", "jobject obj"),
        _slot("void", "DeleteWeakGlobalRef", "jweak obj"),
        _slot("jboolean", "ExceptionCheck", ""),
        _slot("jobject", "NewDirectByteBuffer", "void *address, jlong capacity"),
        _slot("void *", "GetDirectBufferAddress", "jobject buf"),
        _slot("jlong", "GetDirectBufferCapacity", "jobject buf"),
        _slot("jobjectRefType", "GetObjectRefType", "jobject obj"),
        _slot("jobject", "GetModule", "jclass clazz"),
        _slot("jboolean", "IsVirtualThread", "jobject obj"),
        _slot("jlong", "GetStringUTFLengthAsLong", "jstring string"),
    ):
        add(line)
    return lines


JNI_NATIVE_INTERFACE = "struct JNINativeInterface {\n" + "\n".join(_function_table()) + "\n};\n"
JNI_C_SOURCE = _JNI_TYPES + JNI_NATIVE_INTERFACE
JNI_CATEGORY = "/JNI"

_FIELD = re.compile(r"^    [^;(]*\(\*(\w+)\)|^    void \*(reserved\d+);", re.MULTILINE)


def function_table_order() -> tuple[str, ...]:
    """JNINativeInterface 各槽的名称，下标即槽号；前 4 个是保留槽。"""

    return tuple(left or right for left, right in _FIELD.findall(JNI_NATIVE_INTERFACE))


# JNI_OnLoad 与 JNI_OnUnload 的原型，参数名取自规范。
ON_LOAD_PROTOTYPE = "jint JNI_OnLoad(JavaVM *vm, void *reserved)"
ON_UNLOAD_PROTOTYPE = "void JNI_OnUnload(JavaVM *vm, void *reserved)"
