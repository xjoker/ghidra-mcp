"""class-dump 风格的 Objective-C 头文件：类型编码解码与头文件渲染。纯函数，不触碰 Ghidra。

数据形状（Java 读取层把 Ghidra 的元数据整理成这些模型）：
``MethodModel(selector, types, address)``，``PropertyModel(name, attributes)``，
``IvarModel(name, type, offset)``，``ClassModel`` / ``ProtocolModel`` / ``CategoryModel``。
"""

from __future__ import annotations

from dataclasses import dataclass, field

_PRIMITIVES = {
    "c": "char",
    "i": "int",
    "s": "short",
    "l": "long",
    "q": "long long",
    "C": "unsigned char",
    "I": "unsigned int",
    "S": "unsigned short",
    "L": "unsigned long",
    "Q": "unsigned long long",
    "f": "float",
    "d": "double",
    "D": "long double",
    "B": "BOOL",
    "v": "void",
    "*": "char *",
    "#": "Class",
    ":": "SEL",
    "?": "void /* unknown */",
    "%": "const char *",
    "t": "__int128",
    "T": "unsigned __int128",
}
# 类型限定符：前缀字符到 C 修饰词。
_QUALIFIERS = {
    "r": "const",
    "n": "in",
    "N": "inout",
    "o": "out",
    "O": "bycopy",
    "R": "byref",
    "V": "oneway",
    "A": "_Atomic",
    "j": "_Complex",
}
_MAX_DEPTH = 8
# 拆分只需走过编码；比显示深度宽松，过深的编码才整串归为一项。
_MAX_SKIP_DEPTH = 64


class _Cursor:
    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0

    def peek(self) -> str:
        return self.text[self.pos] if self.pos < len(self.text) else ""

    def take(self) -> str:
        char = self.peek()
        self.pos += 1 if char else 0
        return char

    def number(self) -> str:
        start = self.pos
        while self.peek().isdigit():
            self.pos += 1
        return self.text[start : self.pos]

    def until(self, closer: str) -> str:
        """读到配对的右括号前（不含）；沿途跳过嵌套的同类括号。"""

        opener = {"}": "{", ")": "(", "]": "["}[closer]
        depth, start = 1, self.pos
        while self.pos < len(self.text):
            char = self.text[self.pos]
            if char == opener:
                depth += 1
            elif char == closer:
                depth -= 1
                if depth == 0:
                    inner = self.text[start : self.pos]
                    self.pos += 1
                    return inner
            elif char == '"':  # 引号里的类名/成员名不会含括号，直接跳过
                end = self.text.find('"', self.pos + 1)
                self.pos = end if end != -1 else len(self.text)
            self.pos += 1
        return self.text[start:]


def _declare(base: str, name: str | None) -> str:
    """把名字接在 C 类型后面；指针类型的星号贴着名字。"""

    if not name:
        return base
    return f"{base}{name}" if base.endswith("*") else f"{base} {name}"


def _decode(cursor: _Cursor, depth: int) -> str:
    qualifiers: list[str] = []
    while cursor.peek() in _QUALIFIERS:
        qualifiers.append(_QUALIFIERS[cursor.take()])
    prefix = "".join(f"{item} " for item in qualifiers)
    kind = cursor.take()
    if kind == "":
        return f"{prefix}void /* truncated */".strip()
    if depth > _MAX_DEPTH:
        return f"{prefix}void /* nested too deeply */"
    if kind in _PRIMITIVES:
        return prefix + _PRIMITIVES[kind]
    if kind == "@":
        if cursor.peek() == "?":
            cursor.take()
            return prefix + "id /* block */"
        if cursor.peek() == '"':
            cursor.take()
            name = ""
            while cursor.peek() not in ('"', ""):
                name += cursor.take()
            cursor.take()
            if name.startswith("<") and name.endswith(">"):
                return f"{prefix}id{name}"
            return f"{prefix}{name} *"
        return prefix + "id"
    if kind == "^":
        pointee = _decode(cursor, depth + 1)
        return f"{prefix}{pointee} *" if not pointee.endswith("*") else f"{prefix}{pointee}*"
    if kind == "b":
        return f"{prefix}unsigned int /* : {cursor.number()} */"
    if kind == "[":
        count = cursor.number()
        element = _decode(cursor, depth + 1)
        cursor.until("]")
        return f"{prefix}{element} /* [{count}] */"
    if kind in "{(":
        inner = cursor.until("}" if kind == "{" else ")")
        name = inner.partition("=")[0]
        word = "struct" if kind == "{" else "union"
        tag = "" if name in ("", "?") else f" {name}"
        return f"{prefix}{word}{tag}"
    return f"{prefix}void /* ?{kind} */"


def decode_type(encoding: str) -> str:
    """单个类型编码的 C 类型：`@"NSString"` -> `NSString *`，`^v` -> `void *`，`{CGPoint=dd}` -> `struct CGPoint`。"""

    return _decode(_Cursor(encoding), 0)


def split_encodings(text: str) -> list[str]:
    """把方法类型串 `v24@0:8@16` 拆成各个类型编码（去掉偏移数字）：['v', '@', ':', '@']。"""

    cursor = _Cursor(text)
    items: list[str] = []
    while cursor.peek():
        start = cursor.pos
        while cursor.peek() in _QUALIFIERS:
            cursor.take()
        _skip_one(cursor, 0)
        items.append(text[start : cursor.pos])
        cursor.number()
    return items


def _skip_one(cursor: _Cursor, depth: int) -> None:
    if depth > _MAX_SKIP_DEPTH:
        # 嵌套过深：余下整串归入这一项，decode_type 会把它显示为 nested too deeply。
        cursor.pos = len(cursor.text)
        return
    kind = cursor.take()
    if kind in "{(":
        cursor.until("}" if kind == "{" else ")")
    elif kind == "[":
        cursor.number()
        while cursor.peek() not in ("]", ""):
            _skip_one(cursor, depth + 1)
        cursor.take()
    elif kind == "^":
        while cursor.peek() in _QUALIFIERS:
            cursor.take()
        _skip_one(cursor, depth + 1)
    elif kind == "b":
        cursor.number()
    elif kind == "@":
        if cursor.peek() == "?":
            cursor.take()
        elif cursor.peek() == '"':
            cursor.take()
            while cursor.peek() not in ('"', ""):
                cursor.take()
            cursor.take()


def method_declaration(selector: str, types: str, *, is_class: bool) -> str:
    """`- (void)setName:(NSString *)arg2;`：按选择子冒号数把参数类型配到选择子片段上。"""

    sign = "+" if is_class else "-"
    encodings = split_encodings(types) if types else []
    returns = decode_type(encodings[0]) if encodings else "id"
    arguments = [decode_type(item) for item in encodings[3:]]  # 跳过 self 与 _cmd
    if ":" not in selector:
        return f"{sign} ({returns}){selector};"
    parts = selector.split(":")[:-1] if selector.endswith(":") else selector.split(":")
    pieces = []
    for index, part in enumerate(parts):
        argument = arguments[index] if index < len(arguments) else "id /* ? */"
        pieces.append(f"{part}:({argument})arg{index + 1}")
    return f"{sign} ({returns}){' '.join(pieces)};"


_PROPERTY_FLAGS = {
    "R": "readonly",
    "C": "copy",
    "&": "retain",
    "N": "nonatomic",
    "W": "weak",
    "D": "@dynamic",
}


def property_declaration(name: str, attributes: str) -> str:
    """`@property (nonatomic, copy) NSString *name;`，由 `T@"NSString",C,N,V_name` 解码。"""

    type_text, flags, getter, setter = "id", [], None, None
    for item in _split_attributes(attributes):
        code, value = item[:1], item[1:]
        if code == "T":
            type_text = decode_type(value)
        elif code == "G":
            getter = value
        elif code == "S":
            setter = value
        elif code in _PROPERTY_FLAGS and code != "D":
            flags.append(_PROPERTY_FLAGS[code])
    if getter:
        flags.append(f"getter={getter}")
    if setter:
        flags.append(f"setter={setter}")
    head = f"@property ({', '.join(flags)}) " if flags else "@property "
    return f"{head}{_declare(type_text, name)};"


def _split_attributes(text: str) -> list[str]:
    """按逗号拆属性特征串，但不拆开引号和花括号里的逗号。"""

    items, current, depth, quoted = [], "", 0, False
    for char in text:
        if char == '"':
            quoted = not quoted
        elif not quoted and char in "{([":
            depth += 1
        elif not quoted and char in "})]":
            depth -= 1
        if char == "," and depth == 0 and not quoted:
            items.append(current)
            current = ""
        else:
            current += char
    if current:
        items.append(current)
    return items


# ---- 模型与渲染 ---------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class MethodModel:
    selector: str
    types: str
    address: str | None = None


@dataclass(frozen=True, slots=True)
class PropertyModel:
    name: str
    attributes: str


@dataclass(frozen=True, slots=True)
class IvarModel:
    name: str
    type: str
    offset: int | None = None


@dataclass(slots=True)
class ClassModel:
    name: str
    superclass: str | None = None
    protocols: list[str] = field(default_factory=list)
    ivars: list[IvarModel] = field(default_factory=list)
    properties: list[PropertyModel] = field(default_factory=list)
    instance_methods: list[MethodModel] = field(default_factory=list)
    class_methods: list[MethodModel] = field(default_factory=list)


@dataclass(slots=True)
class ProtocolModel:
    name: str
    protocols: list[str] = field(default_factory=list)
    properties: list[PropertyModel] = field(default_factory=list)
    instance_methods: list[MethodModel] = field(default_factory=list)
    class_methods: list[MethodModel] = field(default_factory=list)
    optional_instance_methods: list[MethodModel] = field(default_factory=list)
    optional_class_methods: list[MethodModel] = field(default_factory=list)


@dataclass(slots=True)
class CategoryModel:
    name: str
    class_name: str | None = None
    protocols: list[str] = field(default_factory=list)
    properties: list[PropertyModel] = field(default_factory=list)
    instance_methods: list[MethodModel] = field(default_factory=list)
    class_methods: list[MethodModel] = field(default_factory=list)


def _methods(items: list[MethodModel], *, is_class: bool) -> list[str]:
    return [
        f"{method_declaration(item.selector, item.types, is_class=is_class)}"
        + (f" // {item.address}" if item.address else "")
        for item in items
    ]


def _conformance(protocols: list[str]) -> str:
    return f" <{', '.join(protocols)}>" if protocols else ""


def _ivar_lines(ivars: list[IvarModel]) -> list[str]:
    return [
        f"    {_declare(decode_type(item.type), item.name)};"
        + (f" // +0x{item.offset:x}" if item.offset is not None else "")
        for item in ivars
    ]


def _body(
    properties: list[PropertyModel],
    class_methods: list[MethodModel],
    instance_methods: list[MethodModel],
) -> list[str]:
    lines = [property_declaration(item.name, item.attributes) for item in properties]
    lines += _methods(class_methods, is_class=True)
    lines += _methods(instance_methods, is_class=False)
    return lines


def render_class(model: ClassModel) -> str:
    head = f"@interface {model.name}"
    if model.superclass:
        head += f" : {model.superclass}"
    head += _conformance(model.protocols)
    lines = [head]
    if model.ivars:
        lines += ["{", *_ivar_lines(model.ivars), "}"]
    lines += _body(model.properties, model.class_methods, model.instance_methods)
    return "\n".join([*lines, "@end"])


def render_protocol(model: ProtocolModel) -> str:
    lines = [f"@protocol {model.name}{_conformance(model.protocols)}"]
    lines += _body(model.properties, model.class_methods, model.instance_methods)
    optional = _body([], model.optional_class_methods, model.optional_instance_methods)
    if optional:
        lines += ["@optional", *optional]
    return "\n".join([*lines, "@end"])


def render_category(model: CategoryModel) -> str:
    target = model.class_name or "/* unresolved class */"
    lines = [f"@interface {target} ({model.name}){_conformance(model.protocols)}"]
    lines += _body(model.properties, model.class_methods, model.instance_methods)
    return "\n".join([*lines, "@end"])


def render_header(
    protocols: list[ProtocolModel],
    classes: list[ClassModel],
    categories: list[CategoryModel],
    *,
    title: str,
) -> str:
    """整份头文件：先前向声明，再协议、类、分类。"""

    forward = sorted({item.name for item in classes})
    blocks = [f"// class-dump style header for {title}", "#import <Foundation/Foundation.h>"]
    if forward:
        blocks.append("\n".join(f"@class {name};" for name in forward))
    blocks += [render_protocol(item) for item in protocols]
    blocks += [render_class(item) for item in classes]
    blocks += [render_category(item) for item in categories]
    return "\n\n".join(blocks) + "\n"
