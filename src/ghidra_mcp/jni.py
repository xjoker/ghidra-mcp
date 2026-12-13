"""JNI 约定：导出名解码、方法描述符、JNINativeMethod 表扫描与 JNI 类型声明。"""
from __future__ import annotations
from array import array
from bisect import bisect_right
from collections.abc import Sequence
from dataclasses import dataclass, make_dataclass
import re
import sys

_PRIMITIVES = {"Z": "boolean", "B": "byte", "C": "char", "S": "short", "I": "int", "J": "long", "F": "float", "D": "double"}
_C_PRIMITIVES = {k: f"j{v}" for k, v in _PRIMITIVES.items()}
_C_ARRAYS = {f"[{k}": f"j{v}Array" for k, v in _PRIMITIVES.items()}
_C_OBJECTS = {"Ljava/lang/String;": "jstring", "Ljava/lang/Class;": "jclass", "Ljava/lang/Throwable;": "jthrowable"}
_MAX_DESCRIPTOR_CHARS, _MAX_ARGUMENTS = 1024, 255
_CLASS_BODY = re.compile(r"[^;\[./()<>]+(?:/[^;\[./()<>]+)*")
_HEX4, _ESCAPES, _SEPARATOR = re.compile(r"[0-9a-fA-F]{4}"), {"1": "_", "2": ";", "3": "["}, object()
_IDENTIFIER = re.compile(r"(?:[^\W\d]|\$)[\w$]*")
_MAX_NAME_BYTES, _MAX_SIGNATURE_BYTES, _MAX_TABLES, _MAX_TABLE_ENTRIES = 256, _MAX_DESCRIPTOR_CHARS, 256, 5000

def split_arguments(text: str) -> list[str] | None:
    if len(text) > _MAX_DESCRIPTOR_CHARS:
        return None
    found: list[str] = []
    i = 0
    while i < len(text):
        start = i
        while i < len(text) and text[i] == "[":
            i += 1
        if i >= len(text):
            return None
        if text[i] == "L":
            end = text.find(";", i)
            if end <= i + 1 or not _CLASS_BODY.fullmatch(text, i + 1, end):
                return None
            i = end + 1
        elif text[i] in _PRIMITIVES:
            i += 1
        else:
            return None
        found.append(text[start:i])
        if len(found) > _MAX_ARGUMENTS:
            return None
    return found

@dataclass(frozen=True, slots=True)
class MethodDescriptor:
    arguments: tuple[str, ...]
    result: str
    @property
    def text(self) -> str:
        return f"({''.join(self.arguments)}){self.result}"

def parse_method_descriptor(text: str) -> MethodDescriptor | None:
    if not text.startswith("(") or len(text) > _MAX_DESCRIPTOR_CHARS or (close := text.find(")")) < 0:
        return None
    args, res = split_arguments(text[1:close]), text[close + 1 :]
    if args is None or (res != "V" and split_arguments(res) != [res]):
        return None
    return MethodDescriptor(tuple(args), res)

def java_type(descriptor: str) -> str:
    dims = len(descriptor) - len(descriptor.lstrip("["))
    base = descriptor[dims:]
    name = "void" if base == "V" else _PRIMITIVES.get(base, base[1:-1].replace("/", "."))
    return name + "[]" * dims

def c_type(descriptor: str) -> str:
    if descriptor == "V":
        return "void"
    if descriptor in _C_PRIMITIVES:
        return _C_PRIMITIVES[descriptor]
    if descriptor in _C_ARRAYS:
        return _C_ARRAYS[descriptor]
    return "jobjectArray" if descriptor.startswith("[") else _C_OBJECTS.get(descriptor, "jobject")

def prototype(name: str, descriptor: MethodDescriptor | list[str], result: str, *, static: bool = False) -> str:
    args = descriptor.arguments if isinstance(descriptor, MethodDescriptor) else descriptor
    params = ["JNIEnv *env", "jclass clazz" if static else "jobject thiz", *(f"{c_type(x)} arg{i}" for i, x in enumerate(args))]
    return f"{result} {name}({', '.join(params)})"

@dataclass(frozen=True, slots=True)
class DecodedExport:
    java_class: str
    method: str
    argument_descriptors: str | None
    arguments: tuple[str, ...] | None
    valid_arguments: bool = True
    @property
    def overloaded(self) -> bool:
        return self.argument_descriptors is not None
    @property
    def java_arguments(self) -> list[str] | None:
        return None if self.arguments is None else [java_type(x) for x in self.arguments]

def _tokens(text: str) -> list[object] | None:
    tokens: list[object] = []
    i = 0
    while i < len(text):
        if text[i] != "_":
            tokens.append(text[i])
            i += 1
        elif (nxt := text[i + 1 : i + 2]) in _ESCAPES:
            tokens.append(_ESCAPES[nxt])
            i += 2
        elif nxt == "0":
            digits = text[i + 2 : i + 6]
            if not _HEX4.fullmatch(digits):
                return None
            tokens.append(chr(int(digits, 16)))
            i += 6
        else:
            tokens.append(_SEPARATOR)
            i += 1
    return tokens

def _join(tokens: Sequence[object], sep: str) -> str:
    return "".join(sep if x is _SEPARATOR else str(x) for x in tokens)

def decode_export(symbol: str) -> DecodedExport | None:
    if not symbol.startswith("Java_") or (tokens := _tokens(symbol[5:])) is None:
        return None
    boundary = next((i for i in range(len(tokens) - 1) if tokens[i] is _SEPARATOR and tokens[i + 1] is _SEPARATOR), None)
    short = tokens if boundary is None else tokens[:boundary]
    last = max((i for i, x in enumerate(short) if x is _SEPARATOR), default=None)
    if last is None or last == 0 or last == len(short) - 1:
        return None
    java_class, method = _join(short[:last], "."), _join(short[last + 1 :], "")
    if boundary is None:
        return DecodedExport(java_class, method, None, None)
    desc = _join(tokens[boundary + 2 :], "/")
    args = split_arguments(desc)
    return DecodedExport(java_class, method, desc, None if args is None else tuple(args), args is not None)

@dataclass(frozen=True, slots=True)
class Block:
    name: str
    start: int
    data: bytes
    executable: bool
    @property
    def end(self) -> int:
        return self.start + len(self.data)

@dataclass(frozen=True, slots=True)
class MemoryImage:
    blocks: tuple[Block, ...]
    pointer_size: int
    big_endian: bool = False
    clear_low_bit: bool = False
    skipped_blocks: int = 0
    skipped_bytes: int = 0
    def __post_init__(self) -> None:
        if self.pointer_size not in (4, 8):
            raise ValueError("pointer_size 必须是 4 或 8")
    @property
    def truncated(self) -> bool:
        return self.skipped_blocks > 0

NativeTableScan = make_dataclass("NativeTableScan", [("tables", tuple), ("truncated", bool, False)], frozen=True, slots=True)
NativeMethod = make_dataclass(
    "NativeMethod",
    [("entry_address", int), ("name", str), ("signature", str), ("descriptor", MethodDescriptor),
     ("implementation", int), ("isa_mode", str | None, None), ("interworking_address", int | None, None)],
    frozen=True, slots=True,
)
NativeTable = make_dataclass("NativeTable", [("address", int), ("methods", tuple[NativeMethod, ...])], frozen=True, slots=True)

class _Lookup:
    def __init__(self, image: MemoryImage) -> None:
        self._blocks = sorted(image.blocks, key=lambda b: b.start)
        self._starts = [b.start for b in self._blocks]
        ex = [b for b in self._blocks if b.executable]
        self._exec_low, self._exec_high = min((b.start for b in ex), default=0), max((b.end for b in ex), default=0)
        self._mask = ~1 if image.clear_low_bit else ~0
    def block_at(self, addr: int) -> Block | None:
        idx = bisect_right(self._starts, addr) - 1
        return self._blocks[idx] if idx >= 0 and addr < self._blocks[idx].end else None
    def is_code(self, addr: int) -> bool:
        addr &= self._mask
        return self._exec_low <= addr < self._exec_high and (b := self.block_at(addr)) is not None and b.executable
    def c_string(self, addr: int, limit: int) -> bytes | None:
        if (b := self.block_at(addr)) is None:
            return None
        off = addr - b.start
        end = b.data.find(b"\0", off, off + limit + 1)
        return None if end < 0 else b.data[off:end]
    def code_address(self, val: int) -> int:
        return val & self._mask

def _modified_utf8(raw: bytes) -> str | None:
    try:
        return raw.decode("utf-8", "surrogatepass").encode("utf-16-le", "surrogatepass").decode("utf-16-le")
    except UnicodeError:
        return None

def _entry(lookup: _Lookup, name_ptr: int, sig_ptr: int, code_ptr: int):
    if not (lookup.is_code(code_ptr) and lookup.block_at(name_ptr) and lookup.block_at(sig_ptr)):
        return None
    raw_sig = lookup.c_string(sig_ptr, _MAX_SIGNATURE_BYTES)
    if not raw_sig or raw_sig[:1] != b"(" or not (raw_name := lookup.c_string(name_ptr, _MAX_NAME_BYTES)):
        return None
    name, sig = _modified_utf8(raw_name), _modified_utf8(raw_sig)
    if name is None or sig is None or (desc := parse_method_descriptor(sig)) is None or not _IDENTIFIER.fullmatch(name):
        return None
    return name, sig, desc

def scan_native_tables(image: MemoryImage) -> NativeTableScan:
    lookup, stride, tables = _Lookup(image), image.pointer_size, []
    for block in sorted(image.blocks, key=lambda b: b.start):
        if block.executable or len(block.data) < 3 * stride:
            continue
        skip = -block.start % stride
        words = array("I" if stride == 4 else "Q")
        words.frombytes(block.data[skip : skip + (len(block.data) - skip) // stride * stride])
        if image.big_endian != (sys.byteorder == "big"):
            words.byteswap()
        idx = 0
        while idx + 3 <= len(words):
            methods, cur = [], idx
            while cur + 3 <= len(words) and len(methods) < _MAX_TABLE_ENTRIES:
                if (found := _entry(lookup, words[cur], words[cur + 1], words[cur + 2])) is None:
                    break
                if len(tables) >= _MAX_TABLES:
                    return NativeTableScan(tuple(tables), True)
                name, sig, desc = found
                raw_fn, impl = words[cur + 2], lookup.code_address(words[cur + 2])
                isa = ("thumb" if raw_fn & 1 else "arm") if image.clear_low_bit else None
                iw = (impl | 1 if raw_fn & 1 else impl) if image.clear_low_bit else None
                methods.append(NativeMethod(block.start + skip + cur * stride, name, sig, desc, impl, isa_mode=isa, interworking_address=iw))
                cur += 3
            if methods:
                tables.append(NativeTable(methods[0].entry_address, tuple(methods)))
                idx = cur
            else:
                idx += 1
    return NativeTableScan(tuple(tables), False)

def find_native_tables(image: MemoryImage) -> list[NativeTable]:
    return list(scan_native_tables(image).tables)

_TYPES = ("Object", "Boolean", "Byte", "Char", "Short", "Int", "Long", "Float", "Double")
_JNI_TYPES = "\n".join([
    "typedef unsigned char jboolean;", "typedef signed char jbyte;", "typedef unsigned short jchar;",
    "typedef short jshort;", "typedef int jint;", "typedef long long jlong;", "typedef float jfloat;",
    "typedef double jdouble;", "typedef jint jsize;", "typedef void *jobject;", "typedef jobject jclass;",
    "typedef jobject jstring;", "typedef jobject jarray;",
    *(f"typedef jarray j{t.lower()}Array;" for t in _TYPES),
    "typedef jobject jthrowable;", "typedef jobject jweak;", "typedef void *jfieldID;", "typedef void *jmethodID;",
    "typedef union jvalue { jboolean z; jbyte b; jchar c; jshort s; jint i; jlong j; jfloat f; jdouble d; jobject l; } jvalue;",
    "typedef enum jobjectRefType { JNIInvalidRefType = 0, JNILocalRefType = 1, JNIGlobalRefType = 2, JNIWeakGlobalRefType = 3 } jobjectRefType;",
    "typedef struct JNINativeMethod { char *name; char *signature; void *fnPtr; } JNINativeMethod;",
    "struct JNINativeInterface;", "struct JNIInvokeInterface;",
    "typedef struct JNINativeInterface *JNIEnv;", "typedef struct JNIInvokeInterface *JavaVM;",
    "struct JNIInvokeInterface { void *reserved0; void *reserved1; void *reserved2; "
    "jint (*DestroyJavaVM)(JavaVM *vm); jint (*AttachCurrentThread)(JavaVM *vm, JNIEnv **penv, void *args); "
    "jint (*DetachCurrentThread)(JavaVM *vm); jint (*GetEnv)(JavaVM *vm, JNIEnv **penv, jint version); "
    "jint (*AttachCurrentThreadAsDaemon)(JavaVM *vm, JNIEnv **penv, void *args); };", "",
])
_JNI_TABLE_SPEC = (
    "jint|GetVersion|;jclass|DefineClass|char *name, jobject loader, jbyte *buf, jsize len;jclass|FindClass|char *name;"
    "jmethodID|FromReflectedMethod|jobject method;jfieldID|FromReflectedField|jobject field;"
    "jobject|ToReflectedMethod|jclass cls, jmethodID methodID, jboolean isStatic;jclass|GetSuperclass|jclass sub;"
    "jboolean|IsAssignableFrom|jclass sub, jclass sup;jobject|ToReflectedField|jclass cls, jfieldID fieldID, jboolean isStatic;"
    "jint|Throw|jthrowable obj;jint|ThrowNew|jclass clazz, char *msg;jthrowable|ExceptionOccurred|;void|ExceptionDescribe|;"
    "void|ExceptionClear|;void|FatalError|char *msg;jint|PushLocalFrame|jint capacity;jobject|PopLocalFrame|jobject result;"
    "jobject|NewGlobalRef|jobject obj;void|DeleteGlobalRef|jobject globalRef;void|DeleteLocalRef|jobject localRef;"
    "jboolean|IsSameObject|jobject ref1, jobject ref2;jobject|NewLocalRef|jobject ref;jint|EnsureLocalCapacity|jint capacity;"
    "jobject|AllocObject|jclass clazz;jobject|NewObject|jclass clazz, jmethodID methodID, ...;"
    "jobject|NewObjectV|jclass clazz, jmethodID methodID, void *args;jobject|NewObjectA|jclass clazz, jmethodID methodID, jvalue *args;"
    "jclass|GetObjectClass|jobject obj;jboolean|IsInstanceOf|jobject obj, jclass clazz;"
    "jmethodID|GetMethodID|jclass clazz, char *name, char *sig;@call|Call|jobject obj;@call|CallNonvirtual|jobject obj, jclass clazz;"
    "jfieldID|GetFieldID|jclass clazz, char *name, char *sig;@fields||jobject obj;"
    "jmethodID|GetStaticMethodID|jclass clazz, char *name, char *sig;@call|CallStatic|jclass clazz;"
    "jfieldID|GetStaticFieldID|jclass clazz, char *name, char *sig;@fields|Static|jclass clazz;"
    "jstring|NewString|jchar *unicodeChars, jsize len;jsize|GetStringLength|jstring string;"
    "jchar *|GetStringChars|jstring string, jboolean *isCopy;void|ReleaseStringChars|jstring string, jchar *chars;"
    "jstring|NewStringUTF|char *bytes;jsize|GetStringUTFLength|jstring string;"
    "char *|GetStringUTFChars|jstring string, jboolean *isCopy;void|ReleaseStringUTFChars|jstring string, char *utf;"
    "jsize|GetArrayLength|jarray array;jobjectArray|NewObjectArray|jsize length, jclass elementClass, jobject initialElement;"
    "jobject|GetObjectArrayElement|jobjectArray array, jsize index;void|SetObjectArrayElement|jobjectArray array, jsize index, jobject value;"
    "@arrays||;jint|RegisterNatives|jclass clazz, JNINativeMethod *methods, jint nMethods;jint|UnregisterNatives|jclass clazz;"
    "jint|MonitorEnter|jobject obj;jint|MonitorExit|jobject obj;jint|GetJavaVM|JavaVM **vm;"
    "void|GetStringRegion|jstring str, jsize start, jsize len, jchar *buf;void|GetStringUTFRegion|jstring str, jsize start, jsize len, char *buf;"
    "void *|GetPrimitiveArrayCritical|jarray array, jboolean *isCopy;void|ReleasePrimitiveArrayCritical|jarray array, void *carray, jint mode;"
    "jchar *|GetStringCritical|jstring string, jboolean *isCopy;void|ReleaseStringCritical|jstring string, jchar *carray;"
    "jweak|NewWeakGlobalRef|jobject obj;void|DeleteWeakGlobalRef|jweak obj;jboolean|ExceptionCheck|;"
    "jobject|NewDirectByteBuffer|void *address, jlong capacity;void *|GetDirectBufferAddress|jobject buf;"
    "jlong|GetDirectBufferCapacity|jobject buf;jobjectRefType|GetObjectRefType|jobject obj;jobject|GetModule|jclass clazz;"
    "jboolean|IsVirtualThread|jobject obj;jlong|GetStringUTFLengthAsLong|jstring string"
)

def _slot(res: str, name: str, params: str) -> str:
    return f"    {res} (*{name})(JNIEnv *env{', ' + params if params else ''});"

def _function_table() -> list[str]:
    lines = [f"    void *reserved{i};" for i in range(4)]
    for raw in _JNI_TABLE_SPEC.split(";"):
        head, mid, tail = raw.split("|")
        if head == "@call":
            for k in (*_TYPES, "Void"):
                res = "void" if k == "Void" else f"j{k.lower()}"
                lines += [_slot(res, f"{mid}{k}Method{s}", f"{tail}, jmethodID methodID, {ex}") for s, ex in (("", "..."), ("V", "void *args"), ("A", "jvalue *args"))]
        elif head == "@fields":
            lines += [_slot(f"j{k.lower()}", f"Get{mid}{k}Field", f"{tail}, jfieldID fieldID") for k in _TYPES]
            lines += [_slot("void", f"Set{mid}{k}Field", f"{tail}, jfieldID fieldID, j{k.lower()} value") for k in _TYPES]
        elif head == "@arrays":
            for rf, nf, pf in (
                ("j{lo}Array", "New{k}Array", "jsize length"), ("{el} *", "Get{k}ArrayElements", "j{lo}Array array, jboolean *isCopy"),
                ("void", "Release{k}ArrayElements", "j{lo}Array array, {el} *elems, jint mode"),
                ("void", "Get{k}ArrayRegion", "j{lo}Array array, jsize start, jsize len, {el} *buf"),
                ("void", "Set{k}ArrayRegion", "j{lo}Array array, jsize start, jsize len, {el} *buf"),
            ):
                lines += [_slot(rf.format(lo=k.lower(), el=f"j{k.lower()}"), nf.format(k=k), pf.format(lo=k.lower(), el=f"j{k.lower()}")) for k in _TYPES[1:]]
        else:
            lines.append(_slot(head, mid, tail))
    return lines

JNI_NATIVE_INTERFACE = "struct JNINativeInterface {\n" + "\n".join(_function_table()) + "\n};\n"
JNI_C_SOURCE, JNI_CATEGORY = _JNI_TYPES + JNI_NATIVE_INTERFACE, "/JNI"
_FIELD = re.compile(r"^    [^;(]*\(\*(\w+)\)|^    void \*(reserved\d+);", re.MULTILINE)

def function_table_order() -> tuple[str, ...]:
    return tuple(a or b for a, b in _FIELD.findall(JNI_NATIVE_INTERFACE))

ON_LOAD_PROTOTYPE = "jint JNI_OnLoad(JavaVM *vm, void *reserved)"
ON_UNLOAD_PROTOTYPE = "void JNI_OnUnload(JavaVM *vm, void *reserved)"
