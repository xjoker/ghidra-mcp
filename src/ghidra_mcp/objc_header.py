"""class-dump style Objective-C type decoding and header rendering."""
from __future__ import annotations
from dataclasses import field, make_dataclass

_PRIMITIVES = {
    "c": "char", "i": "int", "s": "short", "l": "long", "q": "long long",
    "C": "unsigned char", "I": "unsigned int", "S": "unsigned short",
    "L": "unsigned long", "Q": "unsigned long long", "f": "float", "d": "double",
    "D": "long double", "B": "BOOL", "v": "void", "*": "char *", "#": "Class",
    ":": "SEL", "?": "void /* unknown */", "%": "const char *",
    "t": "__int128", "T": "unsigned __int128",
}
_QUALIFIERS = {
    "r": "const", "n": "in", "N": "inout", "o": "out", "O": "bycopy",
    "R": "byref", "V": "oneway", "A": "_Atomic", "j": "_Complex",
}
_PROPERTY_FLAGS = {"R": "readonly", "C": "copy", "&": "retain", "N": "nonatomic", "W": "weak", "D": "@dynamic"}
_MAX_DEPTH, _MAX_SKIP_DEPTH = 8, 64

class _Cursor:
    def __init__(self, text: str) -> None:
        self.text, self.pos = text, 0
    def peek(self) -> str:
        return self.text[self.pos] if self.pos < len(self.text) else ""
    def take(self) -> str:
        c = self.peek()
        self.pos += bool(c)
        return c
    def number(self) -> str:
        start = self.pos
        while self.peek().isdigit():
            self.pos += 1
        return self.text[start : self.pos]
    def until(self, closer: str) -> str:
        opener, depth, start = {"}": "{", ")": "(", "]": "["}[closer], 1, self.pos
        while self.pos < len(self.text):
            c = self.text[self.pos]
            if c == opener:
                depth += 1
            elif c == closer:
                depth -= 1
                if depth == 0:
                    inner = self.text[start : self.pos]
                    self.pos += 1
                    return inner
            elif c == '"':
                end = self.text.find('"', self.pos + 1)
                self.pos = end if end != -1 else len(self.text)
            self.pos += 1
        return self.text[start:]

def _declare(base: str, name: str | None) -> str:
    return base if not name else (f"{base}{name}" if base.endswith("*") else f"{base} {name}")

def _decode(cursor: _Cursor, depth: int) -> str:
    prefix = ""
    while cursor.peek() in _QUALIFIERS:
        prefix += _QUALIFIERS[cursor.take()] + " "
    kind = cursor.take()
    if not kind:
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
            start = cursor.pos
            while cursor.peek() not in ('"', ""):
                cursor.take()
            name = cursor.text[start : cursor.pos]
            cursor.take()
            return f"{prefix}id{name}" if name.startswith("<") and name.endswith(">") else f"{prefix}{name} *"
        return prefix + "id"
    if kind == "^":
        pt = _decode(cursor, depth + 1)
        return f"{prefix}{pt}*" if pt.endswith("*") else f"{prefix}{pt} *"
    if kind == "b":
        return f"{prefix}unsigned int /* : {cursor.number()} */"
    if kind == "[":
        count, elem = cursor.number(), _decode(cursor, depth + 1)
        cursor.until("]")
        return f"{prefix}{elem} /* [{count}] */"
    if kind in "{(":
        name = cursor.until("}" if kind == "{" else ")").partition("=")[0]
        return f"{prefix}{'struct' if kind == '{' else 'union'}{'' if name in ('', '?') else f' {name}'}"
    return f"{prefix}void /* ?{kind} */"

def decode_type(encoding: str) -> str:
    return _decode(_Cursor(encoding), 0)

def split_encodings(text: str) -> list[str]:
    cursor, items = _Cursor(text), []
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
    elif kind == "@" and cursor.peek() in ("?", '"'):
        if cursor.take() == '"':
            while cursor.peek() not in ('"', ""):
                cursor.take()
            cursor.take()

def method_declaration(selector: str, types: str, *, is_class: bool) -> str:
    sign = "+" if is_class else "-"
    encs = split_encodings(types) if types else []
    ret = decode_type(encs[0]) if encs else "id"
    args = [decode_type(item) for item in encs[3:]]
    if ":" not in selector:
        return f"{sign} ({ret}){selector};"
    parts = selector.split(":")[:-1] if selector.endswith(":") else selector.split(":")
    pieces = [f"{p}:({args[i] if i < len(args) else 'id /* ? */'})arg{i + 1}" for i, p in enumerate(parts)]
    return f"{sign} ({ret}){' '.join(pieces)};"

def property_declaration(name: str, attributes: str) -> str:
    type_text, flags, getter, setter = "id", [], None, None
    for item in _split_attributes(attributes):
        code, val = item[:1], item[1:]
        if code == "T":
            type_text = decode_type(val)
        elif code == "G":
            getter = val
        elif code == "S":
            setter = val
        elif code in _PROPERTY_FLAGS and code != "D":
            flags.append(_PROPERTY_FLAGS[code])
    flags += ([f"getter={getter}"] if getter else []) + ([f"setter={setter}"] if setter else [])
    return f"@property {'(' + ', '.join(flags) + ') ' if flags else ''}{_declare(type_text, name)};"

def _split_attributes(text: str) -> list[str]:
    items, cur, depth, quoted = [], "", 0, False
    for ch in text:
        if ch == '"':
            quoted = not quoted
        elif not quoted and ch in "{([":
            depth += 1
        elif not quoted and ch in "})]":
            depth -= 1
        if ch == "," and depth == 0 and not quoted:
            items.append(cur)
            cur = ""
        else:
            cur += ch
    return items + ([cur] if cur else [])

def _fl() -> list:
    return field(default_factory=list)

MethodModel = make_dataclass("MethodModel", [("selector", str), ("types", str), ("address", str | None, None)], frozen=True, slots=True)
PropertyModel = make_dataclass("PropertyModel", [("name", str), ("attributes", str)], frozen=True, slots=True)
IvarModel = make_dataclass("IvarModel", [("name", str), ("type", str), ("offset", int | None, None)], frozen=True, slots=True)
ClassModel = make_dataclass(
    "ClassModel",
    [("name", str), ("superclass", str | None, None), ("protocols", list[str], _fl()),
     ("ivars", list[IvarModel], _fl()), ("properties", list[PropertyModel], _fl()),
     ("instance_methods", list[MethodModel], _fl()), ("class_methods", list[MethodModel], _fl())],
    slots=True,
)
ProtocolModel = make_dataclass(
    "ProtocolModel",
    [("name", str), ("protocols", list[str], _fl()), ("properties", list[PropertyModel], _fl()),
     ("instance_methods", list[MethodModel], _fl()), ("class_methods", list[MethodModel], _fl()),
     ("optional_instance_methods", list[MethodModel], _fl()), ("optional_class_methods", list[MethodModel], _fl())],
    slots=True,
)
CategoryModel = make_dataclass(
    "CategoryModel",
    [("name", str), ("class_name", str | None, None), ("protocols", list[str], _fl()),
     ("properties", list[PropertyModel], _fl()), ("instance_methods", list[MethodModel], _fl()),
     ("class_methods", list[MethodModel], _fl())],
    slots=True,
)

def _body(props: list[PropertyModel], cls_m: list[MethodModel], inst_m: list[MethodModel]) -> list[str]:
    lines = [property_declaration(p.name, p.attributes) for p in props]
    for is_cls, items in ((True, cls_m), (False, inst_m)):
        lines += [f"{method_declaration(m.selector, m.types, is_class=is_cls)}" + (f" // {m.address}" if m.address else "") for m in items]
    return lines

def _conf(protocols: list[str]) -> str:
    return f" <{', '.join(protocols)}>" if protocols else ""

def render_class(model: ClassModel) -> str:
    lines = [f"@interface {model.name}{f' : {model.superclass}' if model.superclass else ''}{_conf(model.protocols)}"]
    if model.ivars:
        lines += ["{", *[f"    {_declare(decode_type(iv.type), iv.name)};" + (f" // +0x{iv.offset:x}" if iv.offset is not None else "") for iv in model.ivars], "}"]
    return "\n".join([*lines, *_body(model.properties, model.class_methods, model.instance_methods), "@end"])

def render_protocol(model: ProtocolModel) -> str:
    lines = [f"@protocol {model.name}{_conf(model.protocols)}", *_body(model.properties, model.class_methods, model.instance_methods)]
    opt = _body([], model.optional_class_methods, model.optional_instance_methods)
    return "\n".join([*lines, *(["@optional", *opt] if opt else []), "@end"])

def render_category(model: CategoryModel) -> str:
    head = f"@interface {model.class_name or '/* unresolved class */'} ({model.name}){_conf(model.protocols)}"
    return "\n".join([head, *_body(model.properties, model.class_methods, model.instance_methods), "@end"])

def render_header(protocols: list[ProtocolModel], classes: list[ClassModel], categories: list[CategoryModel], *, title: str) -> str:
    forward = sorted({c.name for c in classes})
    blocks = [f"// class-dump style header for {title}", "#import <Foundation/Foundation.h>"]
    if forward:
        blocks.append("\n".join(f"@class {n};" for n in forward))
    blocks += [render_protocol(p) for p in protocols] + [render_class(c) for c in classes] + [render_category(c) for c in categories]
    return "\n\n".join(blocks) + "\n"
