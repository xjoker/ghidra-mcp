"""Swift 静态分析工具：swift_types 读取 Ghidra 解析的类型元数据，swift_demangle 调用原生 demangler。"""
from bisect import bisect_right
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
import struct
from typing import Any, Literal

from mcp.types import ToolAnnotations

from .. import memory_cache, swift_demangler
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from .binary import _require_macho
from .listing import _load_fast_listing_helper, _page, _try_get_memory_mirror
from .navigation import ToolInputError

_READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
_MAX_DEMANGLE_NAMES, _MAX_METHODS, _MAX_NAME_BYTES = 500, 500, 512
_KIND_LETTERS = {"class": "C", "struct": "V", "enum": "O", "protocol": "P"}
_KIND_BY_CODE = {16: "class", 17: "struct", 18: "enum", 3: "protocol"}
_POINTER_MASK = 0xFFFFFFFFF
_DESCRIPTOR_PREFIXES = ("nominal type descriptor for ", "protocol descriptor for ")
_SUFFIXES = {"Sg": "?", "Sa": "[]"}

def _load_swift_metadata(workspace: ProgramWorkspace, program: Any) -> Any:
    from ghidra.app.util.bin.format.swift import SwiftTypeMetadata
    from ghidra.app.util.importer import MessageLog
    return SwiftTypeMetadata(program, workspace.runtime.pyghidra.task_monitor(), MessageLog())

def _address(api: Any, offset: int) -> Any:
    import jpype
    return api.toAddr(jpype.JLong(offset) if jpype.isJVMStarted() else offset)

class _Image:
    def __init__(self, api: Any, *, mirror: Any | None = None) -> None:
        self.api = api
        self.program = api.getCurrentProgram()
        self.memory = self.program.getMemory()
        e = ">" if callable(fn := getattr(self.memory, "isBigEndian", None)) and bool(fn()) else "<"
        self._fmt_u16, self._fmt_u32, self._fmt_i32, self._fmt_u64 = f"{e}H", f"{e}I", f"{e}i", f"{e}Q"
        self._mirror_mapping: Any | None = None
        self._block_ranges: list[tuple[int, int, int]] = []
        self._block_starts: list[int] = []
        self._symbol_cache: dict[int, str | None] = {}
        self._function_cache: dict[int, str | None] = {}
        if mirror is not None and (mapping := getattr(mirror, "mapping", None)) is not None:
            ranges = [
                (start, start + int(b.size), int(b.file_offset))
                for b in getattr(mirror, "blocks", ())
                if (start := memory_cache._parse_hex_address(str(b.start_text))) is not None and int(b.size) > 0
            ]
            if ranges:
                ranges.sort(key=lambda x: x[0])
                self._block_ranges, self._block_starts, self._mirror_mapping = ranges, [x[0] for x in ranges], mapping

    def _mirror_offset(self, offset: int, size: int) -> int | None:
        if self._mirror_mapping is None or not self._block_starts:
            return None
        idx = bisect_right(self._block_starts, offset) - 1
        if idx < 0:
            return None
        start, end, foff = self._block_ranges[idx]
        return foff + (offset - start) if offset + size <= end else None

    def _read_int(self, offset: int, size: int, fmt: str | None, mem_attr: str, mask: int | None = None) -> int | None:
        if (pos := self._mirror_offset(offset, size)) is not None:
            return int(self._mirror_mapping[pos]) if fmt is None else int(struct.unpack_from(fmt, self._mirror_mapping, pos)[0])
        try:
            val = int(getattr(self.memory, mem_attr)(_address(self.api, offset)))
            return val if mask is None else (val & mask)
        except Exception:  # noqa: BLE001
            return None

    def s32(self, offset: int) -> int | None:
        return self._read_int(offset, 4, self._fmt_i32, "getInt")
    i32 = s32
    def u8(self, offset: int) -> int | None:
        return self._read_int(offset, 1, None, "getByte", 0xFF)
    def u16(self, offset: int) -> int | None:
        return self._read_int(offset, 2, self._fmt_u16, "getShort", 0xFFFF)
    def u32(self, offset: int) -> int | None:
        return self._read_int(offset, 4, self._fmt_u32, "getInt", 0xFFFFFFFF)
    def u64(self, offset: int) -> int | None:
        return self._read_int(offset, 8, self._fmt_u64, "getLong", 0xFFFFFFFFFFFFFFFF)

    def relative(self, field_offset: int) -> int | None:
        val = self.s32(field_offset)
        return None if not val else field_offset + val

    def cstring(self, offset: int | None) -> str | None:
        if offset is None:
            return None
        if self._mirror_mapping is not None and self._block_starts:
            idx = bisect_right(self._block_starts, offset) - 1
            if idx >= 0 and offset < (end := self._block_ranges[idx][1]):
                start, _, foff = self._block_ranges[idx]
                pos, max_len = foff + (offset - start), min(_MAX_NAME_BYTES, end - offset)
                if callable(find_fn := getattr(self._mirror_mapping, "find", None)):
                    if (nul := find_fn(b"\x00", pos, pos + max_len)) != -1:
                        raw_b = self._mirror_mapping[pos:nul]
                        return raw_b.decode("utf-8", errors="replace") if raw_b else None
                else:
                    chunk = bytes(self._mirror_mapping[pos : pos + max_len])
                    if (rn := chunk.find(b"\x00")) != -1:
                        return chunk[:rn].decode("utf-8", errors="replace") if rn else None
                if max_len == _MAX_NAME_BYTES:
                    raw_b = bytes(self._mirror_mapping[pos : pos + _MAX_NAME_BYTES])
                    return raw_b.decode("utf-8", errors="replace") if raw_b else None
        raw = bytearray()
        for i in range(_MAX_NAME_BYTES):
            if not (b := self.u8(offset + i)):
                break
            raw.append(b)
        return raw.decode("utf-8", errors="replace") if raw else None

    def prefetch_names(self, offsets: Iterable[int]) -> bool:
        unique = list(dict.fromkeys(int(o) for o in offsets if o not in self._symbol_cache or o not in self._function_cache))
        if not unique:
            return True
        if (helper := _load_fast_listing_helper()) is None:
            return False
        try:
            try:
                import jpype
                j_off: Any = jpype.JArray(jpype.JLong)(unique) if jpype.isJVMStarted() else unique
            except Exception:
                j_off = unique
            if callable(both := getattr(helper, "resolveSymbolAndFunctionNames", None)):
                res = both(self.program, j_off)
                if res is not None and len(res) == len(unique) * 2:
                    for i, off in enumerate(unique):
                        self._symbol_cache[off] = None if res[i * 2] is None else str(res[i * 2])
                        self._function_cache[off] = None if res[i * 2 + 1] is None else str(res[i * 2 + 1])
                    return True
            if callable(single := getattr(helper, "resolveAddressNames", None)):
                res = single(self.program, j_off)
                if res is not None and len(res) == len(unique):
                    for off, name in zip(unique, res, strict=True):
                        if off not in self._symbol_cache:
                            self._symbol_cache[off] = None if name is None else str(name)
                    return True
        except Exception:
            return False
        return False

    def symbol_name(self, offset: int) -> str | None:
        if offset in self._symbol_cache:
            return self._symbol_cache[offset]
        addr = _address(self.api, offset)
        if (sym := self.program.getSymbolTable().getPrimarySymbol(addr)) is not None:
            self._symbol_cache[offset] = str(sym.getName())
            return self._symbol_cache[offset]
        for ref in self.program.getReferenceManager().getReferencesFrom(addr):
            if ref.isExternalReference():
                self._symbol_cache[offset] = str(ref.getExternalLocation().getLabel())
                return self._symbol_cache[offset]
        self._symbol_cache[offset] = None
        return None

    def function_name(self, offset: int) -> str | None:
        if offset not in self._function_cache:
            fn = self.program.getFunctionManager().getFunctionAt(_address(self.api, offset))
            self._function_cache[offset] = None if fn is None else str(fn.getName(True))
        return self._function_cache[offset]

class _Demangling:
    def __init__(self) -> None:
        self.pending: list[tuple[dict[str, object], str, str, bool]] = []
    def want(self, item: dict[str, object], key: str, mangled: str, *, strip: bool = False) -> None:
        item[key] = None
        self.pending.append((item, key, mangled, strip))
    def resolve(self) -> None:
        by_mangled: dict[str, object] = {}
        if self.pending and swift_demangler.demangler_available():
            uniq = list(dict.fromkeys(m for _, _, m, _ in self.pending))
            try:
                res = swift_demangler.demangle_many(uniq)
            except swift_demangler.SwiftDemanglerError:
                res = []
            if len(res) == len(uniq):
                by_mangled = {m: r["demangled"] for m, r in zip(uniq, res, strict=True)}
        for item, key, mangled, strip in self.pending:
            text = by_mangled.get(mangled)
            if text is None and strip:
                item[key] = mangled
                continue
            if isinstance(text, str) and strip:
                text = next((text.removeprefix(p) for p in _DESCRIPTOR_PREFIXES if p in text[:30]), text)
            item[key] = text

@dataclass
class _Types:
    image: _Image
    by_address: dict[int, tuple[str, str]]
    def path(self, address: int | None, depth: int = 0) -> list[tuple[str, str]] | None:
        if address is None or depth > 16 or (flags := self.image.s32(address)) is None:
            return None
        kind, parent = flags & 0x1F, self.image.relative(address + 4)
        if kind == 0:
            name = self.image.cstring(self.image.relative(address + 8))
            return None if name is None else [(name, "")]
        known = self.by_address.get(address)
        if known is None and kind in _KIND_BY_CODE:
            name = self.image.cstring(self.image.relative(address + 8))
            known = None if name is None else (name, _KIND_BY_CODE[kind])
        if known is not None:
            above = self.path(parent, depth + 1)
            return None if above is None else [*above, (known[0], _KIND_LETTERS[known[1]])]
        return self.path(parent, depth + 1) if kind == 1 else None

    def target(self, address: int | None, *, indirect: bool) -> tuple[str | None, str | None]:
        if address is None:
            return None, None
        slot = address
        if indirect:
            val = self.image.u64(slot)
            address = val & _POINTER_MASK if val else None
        if (res := self.reference(address)) is not None:
            return str(res["qualified_name"]), None
        return None, self.image.symbol_name(slot) if indirect else None

    def reference(self, address: int | None) -> dict[str, object] | None:
        if (path := self.path(address)) is None:
            return None
        return {
            "qualified_name": ".".join(n for n, _ in path),
            "mangled_name": "$s" + "".join(f"{len(n)}{n}{s}" for n, s in path),
        }

def _mangled_segments(image: _Image, start: int | None) -> list[tuple[str, int | str]] | None:
    if start is None:
        return None
    segs, text, pos = [], bytearray(), start
    while len(text) + (pos - start) < _MAX_NAME_BYTES:
        if (b := image.u8(pos)) is None:
            return None
        if b == 0:
            break
        if 1 <= b <= 0x17:
            if text:
                segs.append(("text", text.decode("latin-1")))
                text = bytearray()
            if (rel := image.s32(pos + 1)) is None:
                return None
            segs.append(("direct" if b == 1 else "indirect", pos + 1 + rel))
            pos += 5
        elif 0x18 <= b <= 0x1F:
            return None
        else:
            text.append(b)
            pos += 1
    if text:
        segs.append(("text", text.decode("latin-1")))
    return segs

def _decorate(name: str, suffix: str) -> str:
    return f"[{name}]" if suffix == "Sa" else name + _SUFFIXES.get(suffix, suffix)

def _type_name(image: _Image, types: _Types, demangling: _Demangling, item: dict[str, object], key: str, start: int | None) -> None:
    if not (segs := _mangled_segments(image, start)):
        item[key] = None
        return
    fk, fv = segs[0]
    if fk == "text":
        text = str(fv)
        if len(segs) == 1:
            demangling.want(item, key, text if text.startswith(("$s", "_$s")) else f"$s{text}D")
        else:
            item[key] = None
        item[f"{key}_mangled"] = text
        return
    suffix = str(segs[1][1]) if len(segs) == 2 and segs[1][0] == "text" else ""
    if len(segs) > 2 or (len(segs) == 2 and not suffix):
        item[key] = None
        return
    addr = int(fv)
    if fk == "direct":
        name = None if (r := types.reference(addr)) is None else str(r["qualified_name"])
        if name is not None and suffix and suffix not in _SUFFIXES:
            item[key], item[f"{key}_mangled"] = None, f"<{name}>{suffix}"
        else:
            item[key] = None if name is None else _decorate(name, suffix)
        return
    name, sym = types.target(addr, indirect=True)
    if name is not None:
        item[key] = _decorate(name, suffix)
    elif sym is None or suffix:
        item[key] = None if sym is None else f"{sym}{suffix}"
    else:
        demangling.want(item, key, sym, strip=True)

def _descriptor_kind(descriptor: Any) -> str:
    return {"TargetClassDescriptor": "class", "TargetStructDescriptor": "struct"}.get(type(descriptor).__name__.rsplit(".", 1)[-1], "enum")

def _generic_count(descriptor: Any) -> int:
    hdr = g() if callable(g := getattr(descriptor, "getGenericHeader", None)) else None
    return 0 if hdr is None else int(hdr.getBaseHeader().getNumParams())

def _method_json(image: _Image, descriptor: Any, demangling: _Demangling, *, field_offset: int, kind: str, instance: bool | None) -> dict[str, object]:
    addr = image.relative(int(descriptor.getBase()) + field_offset)
    fn = None if addr is None else (image.function_name(addr) or image.symbol_name(addr))
    item: dict[str, object] = {"kind": kind, "instance": instance, "implementation": None if addr is None else hex(addr), "function": fn}
    if isinstance(fn, str) and fn.startswith(("$s", "_$s")):
        demangling.want(item, "function_demangled", fn)
    return item

def _name_or_symbol(demangling: _Demangling, item: dict[str, object], key: str, name: str | None, symbol: str | None) -> None:
    if name is not None:
        item[key] = name
    elif symbol is not None:
        demangling.want(item, key, symbol, strip=True)
    else:
        item[key] = None

def _conformance_json(image: _Image, types: _Types, demangling: _Demangling, conformance: Any) -> dict[str, object]:
    base, raw_proto = int(conformance.getBase()), int(conformance.getProtocol())
    item: dict[str, object] = {"conformance": hex(base), "witness_table": None}
    _name_or_symbol(demangling, item, "protocol", *types.target((base + raw_proto) & ~1, indirect=bool(raw_proto & 1)))
    kind, taddr = str(conformance.getConformanceFlags().getKind()), image.relative(base + 4)
    if "ObjC" in kind:
        item["type"] = image.cstring(taddr)
    else:
        _name_or_symbol(demangling, item, "type", *types.target(taddr, indirect="Indirect" in kind))
    item["type_kind"] = kind
    if (wtp := int(conformance.getWitnessTablePattern())):
        item["witness_table"] = hex(base + 8 + wtp)
    return item

def _build_types(image: _Image, metadata: Any) -> _Types:
    by_addr = {int(d.getBase()): (str(d.getName()), _descriptor_kind(d)) for d in metadata.getTargetTypeContextDescriptors().values()}
    for p in metadata.getTargetProtocolDescriptors():
        by_addr[int(p.getBase())] = (str(p.getName()), "protocol")
    return _Types(image, by_addr)

def _sorted_by_address(items: Any) -> Iterator[Any]:
    return iter(sorted(items, key=lambda e: int(e.getBase())))

def _extract_type_record(image: _Image, types: _Types, descriptor: Any, field_descriptors: Any) -> dict[str, Any]:
    base, kind = int(descriptor.getBase()), _descriptor_kind(descriptor)
    parent = types.reference(base)
    base_item: dict[str, object] = {
        "kind": kind, "name": str(descriptor.getName()),
        "qualified_name": None if parent is None else parent["qualified_name"],
        "mangled_name": None if parent is None else parent["mangled_name"],
        "descriptor": hex(base), "generic_param_count": _generic_count(descriptor),
    }
    super_dem = None
    if kind == "class":
        base_item["superclass"] = None
        if int(descriptor.getSuperclassType()):
            p = _Demangling()
            _type_name(image, types, p, base_item, "superclass", image.relative(base + 20))
            super_dem = (p.pending[0][2], p.pending[0][3]) if p.pending else None
    fields = []
    fdesc = descriptor.getFieldDescriptor(field_descriptors)
    for rec in (fdesc.getFieldRecords() if fdesc is not None else []):
        fi: dict[str, object] = {"name": str(rec.getFieldName() or ""), "is_var": bool(int(rec.getFlags()) & 2)}
        p = _Demangling()
        _type_name(image, types, p, fi, "type", image.relative(int(rec.getBase()) + 4))
        fields.append((fi, (p.pending[0][2], p.pending[0][3]) if p.pending else None))
    methods = []
    if kind == "class":
        vtable, overrides = list(descriptor.getMethodDescriptors() or []), list(descriptor.getMethodOverrideDescriptors() or [])
        for m in vtable[:_MAX_METHODS]:
            p = _Demangling()
            mi = _method_json(image, m, p, field_offset=4, kind=str(m.getFlags().getKind()), instance=bool(m.getFlags().isInstance()))
            methods.append((mi, p.pending[0][2] if p.pending else None))
        for ov in overrides[: max(0, _MAX_METHODS - len(methods))]:
            p = _Demangling()
            mi = _method_json(image, ov, p, field_offset=8, kind="Override", instance=None)
            methods.append((mi, p.pending[0][2] if p.pending else None))
    return {
        "base_item": base_item, "superclass_demangle": super_dem,
        "qualified_demangle": None if parent is None else str(parent["mangled_name"]),
        "fields": tuple(fields), "methods": tuple(methods),
    }

def _render_type_record(record: dict[str, Any], demangling: _Demangling, *, include_fields: bool, include_methods: bool) -> dict[str, object]:
    item: dict[str, object] = dict(record["base_item"])
    if (sd := record["superclass_demangle"]) is not None:
        demangling.want(item, "superclass", sd[0], strip=sd[1])
    if include_fields:
        out_f = []
        for fd, fdem in record["fields"]:
            fi = dict(fd)
            if fdem is not None:
                demangling.want(fi, "type", fdem[0], strip=fdem[1])
            out_f.append(fi)
        item["fields"] = out_f
    if include_methods and item["kind"] == "class":
        out_m = []
        for md, mdem in record["methods"]:
            mi = dict(md)
            if mdem is not None:
                demangling.want(mi, "function_demangled", mdem)
            out_m.append(mi)
        item["methods"] = out_m
    if (qd := record["qualified_demangle"]) is not None:
        demangling.want(item, "qualified_name_demangled", qd)
    return item

def _extract_protocol_record(image: _Image, types: _Types, protocol: Any) -> dict[str, Any]:
    base = int(protocol.getBase())
    path = types.path(base)
    return {
        "item": {
            "name": str(protocol.getName()), "qualified_name": None if path is None else ".".join(n for n, _ in path),
            "descriptor": hex(base), "requirement_count": int(protocol.getNumRequirements()),
        },
        "requirements": tuple(
            {"kind": str(r.getFlags().getKind()), "instance": bool(r.getFlags().isInstance()), "has_default_implementation": bool(int(r.getImpl()))}
            for r in list(protocol.getRequirements())[:_MAX_METHODS]
        ),
    }

def _collect_swift_name_offsets(image: _Image, descriptors: list[Any], field_descriptors: Any, conformances: list[Any]) -> set[int]:
    offsets: set[int] = set()
    for d in descriptors:
        base = int(d.getBase())
        if _descriptor_kind(d) == "class":
            if int(d.getSuperclassType()) and (segs := _mangled_segments(image, image.relative(base + 20))) and segs[0][0] == "indirect":
                offsets.add(int(segs[0][1]))
            vt = list(d.getMethodDescriptors() or [])[:_MAX_METHODS]
            ov = list(d.getMethodOverrideDescriptors() or [])[: max(0, _MAX_METHODS - len(vt))]
            for m, off in [*( (x, 4) for x in vt), *((x, 8) for x in ov)]:
                if (a := image.relative(int(m.getBase()) + off)) is not None:
                    offsets.add(a)
        fdesc = d.getFieldDescriptor(field_descriptors)
        for rec in (fdesc.getFieldRecords() if fdesc is not None else []):
            if (segs := _mangled_segments(image, image.relative(int(rec.getBase()) + 4))) and segs[0][0] == "indirect":
                offsets.add(int(segs[0][1]))
    for c in conformances:
        base, rp = int(c.getBase()), int(c.getProtocol())
        if rp & 1:
            offsets.add((base + rp) & ~1)
        ck = str(c.getConformanceFlags().getKind())
        if "ObjC" not in ck and "Indirect" in ck and (ta := image.relative(base + 4)) is not None:
            offsets.add(ta)
    return offsets

def register_swift_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def swift_types(
        program_id: str, kind: Literal["types", "protocols", "conformances"] = "types",
        contains: str | None = None, include_fields: bool = True, include_methods: bool = True,
        offset: int = 0, limit: int = 50,
    ) -> list[dict[str, object]]:
        if kind not in {"types", "protocols", "conformances"}:
            raise ToolInputError("kind 必须是 types、protocols 或 conformances")
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        _require_macho(program, "swift_types")

        def _build_index() -> dict[str, Any]:
            meta = _load_swift_metadata(workspace, program)
            descs = list(meta.getTargetTypeContextDescriptors().values())
            protos = list(meta.getTargetProtocolDescriptors())
            confs = list(meta.getTargetProtocolConformanceDescriptors())
            if not (descs or protos or confs or any(str(lang.getIdAsString()) == "Swift" for lang in program.getSourceLanguageIDs())):
                raise ToolInputError("程序没有 Swift 类型元数据（缺少 __swift5_types 等节）")
            image = _Image(api, mirror=_try_get_memory_mirror(workspace, program_id, api, program))
            types, fdescs = _build_types(image, meta), meta.getFieldDescriptors()
            if _load_fast_listing_helper() is not None:
                image.prefetch_names(_collect_swift_name_offsets(image, descs, fdescs, confs))
            def _conf_rec(c: Any) -> dict[str, Any]:
                p = _Demangling()
                return {"item": _conformance_json(image, types, p, c), "demangles": tuple((k, m, s) for _, k, m, s in p.pending)}
            return {
                "sorted_types": tuple((str(d.getName() or "").lower(), _extract_type_record(image, types, d, fdescs)) for d in _sorted_by_address(descs)),
                "sorted_protocols": tuple((str(p.getName() or "").lower(), _extract_protocol_record(image, types, p)) for p in _sorted_by_address(protos)),
                "raw_conformances": tuple(_conf_rec(c) for c in _sorted_by_address(confs)),
            }

        ca = getattr(workspace, "cached_artifact", None)
        idx = ca(program_id, "swift_types_index", _build_index) if callable(ca) else _build_index()
        demangling, wanted = _Demangling(), (None if contains is None else contains.lower())

        if kind == "types":
            sel = (r for ln, r in idx["sorted_types"] if wanted is None or wanted in ln)
            result = [_render_type_record(r, demangling, include_fields=include_fields, include_methods=include_methods) for r in _page(sel, offset=offset, limit=limit)]
        elif kind == "protocols":
            sel = (r for ln, r in idx["sorted_protocols"] if wanted is None or wanted in ln)
            result = [{**r["item"], **({"requirements": [dict(q) for q in r["requirements"]]} if include_methods else {})} for r in _page(sel, offset=offset, limit=limit)]
        else:
            def _build_confs() -> tuple[dict[str, object], ...]:
                cd, items = _Demangling(), []
                for rec in idx["raw_conformances"]:
                    it = dict(rec["item"])
                    for k, m, s in rec["demangles"]:
                        cd.want(it, k, m, strip=s)
                    items.append(it)
                cd.resolve()
                return tuple(items)
            resolved = ca(program_id, "swift_conformances_index", _build_confs) if callable(ca) else _build_confs()
            result = _page((dict(e) for e in resolved if wanted is None or any(wanted in str(e.get(k) or "").lower() for k in ("type", "protocol"))), offset=offset, limit=limit)
        demangling.resolve()
        return result

    def swift_demangle(names: list[str]) -> list[dict[str, object]]:
        if not 1 <= len(names) <= _MAX_DEMANGLE_NAMES:
            raise ToolInputError(f"names 必须包含 1 到 {_MAX_DEMANGLE_NAMES} 个名称")
        if not all(isinstance(n, str) for n in names):
            raise ToolInputError("names 只能包含字符串")
        try:
            return swift_demangler.demangle_many(names)
        except swift_demangler.SwiftDemanglerError as error:
            raise ToolInputError(str(error)) from error

    for name, summary, io, when, fn, kw in (
        ("swift_types", "分页列出 Mach-O 程序中的 Swift 类型、协议与协议遵循，读取 Ghidra 解析好的 Swift 类型元数据。", "输入程序会话标识、kind（types/protocols/conformances）、contains、include_fields/include_methods 与 offset/limit；只读；非 Mach-O 或无 Swift 元数据报错。", "逆向 Swift iOS 应用还原类型、字段布局与 vtable 入口；ObjC 类改用 objc_classes。", swift_types, {}),
        ("swift_demangle", "用服务内置的原生 swift-demangle 还原一批 Swift 重整名。", "输入 1..500 个重整名；返回同序还原列表；只读，不访问程序；缺失时指明 GHIDRA_SWIFT_DEMANGLER。", "还原字符串或符号中的 Swift 重整名；程序类型改用 swift_types。", swift_demangle, {"execution_lane": "control"}),
    ):
        registry.register(ToolDefinition(name, f"{summary}\n\n输入输出与副作用：{io}\n\n何时使用：{when}\n", fn, annotations=_READ_ONLY, **kw))
