"""Android 原生库（.so）工具：ELF 概要、JNI 入口枚举，以及把 JNI 类型与原型写进程序。"""
from __future__ import annotations

from dataclasses import dataclass
import inspect
from typing import Any

from mcp.types import ToolAnnotations

from .. import archives, dex, elf, jni
from ..files import FileStore, FileStoreError
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from ..transaction import program_transaction
from .binary import _read_file_bytes
from .listing import _try_get_memory_mirror
from .navigation import ToolInputError
from .reverse import _apply_signature, _define_types, _parse_signature

_MAX_INIT_ENTRIES, _MAX_REFERENCES, _CALL_SEARCH_INSTRUCTIONS = 256, 8, 64
_MAX_IMAGE_BYTES, _MAX_LISTED, _DEFAULT_NAME_PREFIX = 256 * 1024 * 1024, 5000, "FUN_"
_READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
_WRITE_IDEMPOTENT = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False)
_JAVA_ARCHIVES = frozenset({"apk", "aar", "jar", "zip"})

def _require_elf(program: Any, tool: str) -> None:
    if "ELF" not in str(program.getExecutableFormat()):
        raise ToolInputError(f"{tool} 只支持 ELF 程序；当前程序不是 ELF")

def _read_elf(program: Any, max_sections: int) -> elf.ElfReport:
    all_fb = program.getMemory().getAllFileBytes()
    if not all_fb:
        raise ToolInputError("程序没有保留原始文件字节，无法解析 ELF")
    return elf.parse_elf(lambda off, length: _read_file_bytes(program, off, length), int(all_fb[0].getSize()), max_sections=max_sections)

def _address_at(program: Any, offset: int) -> Any:
    return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset)

def _loaded_address(program: Any, report: elf.ElfReport, vaddr: int) -> Any:
    return _address_at(program, vaddr) if report.info["header"]["file_type"] == "exec" else program.getImageBase().add(vaddr)

def _function_name(program: Any, address: Any) -> str | None:
    if (fn := program.getFunctionManager().getFunctionAt(address)) is not None:
        return str(fn.getName())
    sym = program.getSymbolTable().getPrimarySymbol(address)
    return None if sym is None else str(sym.getName())

def _is_arm32(program: Any) -> bool:
    return str(program.getLanguage().getProcessor()) == "ARM" and program.getDefaultPointerSize() == 4

def _arm32_fields(raw_val: int, entry_offset: int) -> dict[str, str]:
    thumb = bool(raw_val & 1)
    return {"isa_mode": "thumb" if thumb else "arm", "interworking_address": hex(entry_offset | 1 if thumb else entry_offset)}

def _init_entries(program: Any, report: elf.ElfReport) -> dict[str, Any]:
    memory, word, arm32 = program.getMemory(), report.layout.bits // 8, _is_arm32(program)
    mask, result = (~1 if arm32 else ~0), {}
    for key, vaddr in (("init", report.init), ("fini", report.fini)):
        if vaddr is not None:
            aligned = vaddr & mask
            addr = _loaded_address(program, report, aligned)
            item: dict[str, Any] = {"address": str(addr), "function": _function_name(program, addr)}
            if arm32:
                off = int(go()) if callable(go := getattr(addr, "getOffset", None)) else aligned
                item.update(_arm32_fields(vaddr, off))
            result[key] = item
    for name, table in report.init_tables.items():
        entries = []
        for idx in range(min(table.count, _MAX_INIT_ENTRIES)):
            slot = _loaded_address(program, report, table.address + idx * word)
            try:
                raw = int(memory.getLong(slot) if word == 8 else memory.getInt(slot))
            except Exception:  # noqa: BLE001
                entries.append({"index": idx, "address": None, "function": None})
                continue
            uraw = raw & ((1 << (word * 8)) - 1)
            aligned = uraw & mask
            target = _address_at(program, aligned)
            entry: dict[str, Any] = {"index": idx, "address": str(target), "function": _function_name(program, target)}
            if arm32:
                entry.update(_arm32_fields(uraw, aligned))
            entries.append(entry)
        result[name] = {"count": table.count, "entries": entries, "truncated": table.count > len(entries)}
    return result

@dataclass(frozen=True, slots=True)
class StaticSymbol:
    name: str
    address: int
    exported: bool

@dataclass(frozen=True, slots=True)
class JniScan:
    statics: tuple[StaticSymbol, ...]
    on_load: int | None
    on_unload: int | None
    tables: tuple[jni.NativeTable, ...]
    tables_truncated: bool = False
    memory_skipped_blocks: int = 0
    memory_skipped_bytes: int = 0

def _global_address(program: Any, name: str) -> int | None:
    syms = list(program.getSymbolTable().getGlobalSymbols(name))
    return int(syms[0].getAddress().getOffset()) if syms else None

class _MappedSlice:
    __slots__ = ("_mirror", "_mm", "_start", "_end")
    def __init__(self, mirror: Any, mm: Any, start: int, size: int) -> None:
        self._mirror, self._mm, self._start, self._end = mirror, mm, start, start + size
    def __len__(self) -> int:
        return self._end - self._start
    def view(self) -> memoryview:
        return memoryview(self._mm)[self._start : self._end]
    def __buffer__(self, flags: int) -> memoryview:
        return self.view()
    def _clamp(self, start: int | None, end: int | None) -> tuple[int, int]:
        sz = self._end - self._start
        return (0 if start is None else max(0, sz + start) if start < 0 else min(sz, start)), (sz if end is None else max(0, sz + end) if end < 0 else min(sz, end))
    def find(self, sub: bytes, start: int | None = None, end: int | None = None) -> int:
        s, e = self._clamp(start, end)
        if s > e or (pos := self._mm.find(sub, self._start + s, self._start + e)) < 0:
            return -1
        return pos - self._start
    def count(self, sub: bytes, start: int | None = None, end: int | None = None) -> int:
        s, e = self._clamp(start, end)
        if s > e:
            return 0
        if not sub:
            return e - s + 1
        step, total, cur, lim = len(sub), 0, self._start + s, self._start + e
        while (pos := self._mm.find(sub, cur, lim)) >= 0:
            total, cur = total + 1, pos + step
        return total
    def __getitem__(self, key: int | slice) -> Any:
        sz = self._end - self._start
        if isinstance(key, slice):
            s, e, step = key.indices(sz)
            return self._mm[self._start + s : self._start + e] if step == 1 else self._mm[self._start : self._end][key]
        idx = key + sz if key < 0 else key
        if not 0 <= idx < sz:
            raise IndexError("index out of range")
        return self._mm[self._start + idx]

def _memory_image(program: Any, *, workspace: ProgramWorkspace | None = None, program_id: str | None = None) -> jni.MemoryImage:
    init_blocks = [b for b in program.getMemory().getBlocks() if b.isInitialized() and int(b.getSize()) > 0 and not b.isOverlay()]
    ptr_sz, big_end, arm32 = int(program.getDefaultPointerSize()), bool(program.getLanguage().isBigEndian()), _is_arm32(program)
    mirror = _try_get_memory_mirror(workspace, program_id, workspace.get(program_id), program) if workspace is not None and program_id else None
    if mirror is not None and getattr(mirror, "mapping", None) is not None:
        mm, meta_by_key = mirror.mapping, {(m.start_text, m.size): m for m in mirror.blocks}
        mapped: list[jni.Block] = []
        for b in init_blocks:
            if (meta := meta_by_key.get((str(b.getStart()), int(b.getSize())))) is None:
                mapped = []
                break
            mapped.append(jni.Block(str(b.getName()), int(b.getStart().getOffset()), _MappedSlice(mirror, mm, meta.file_offset, meta.size), bool(b.isExecute())))  # type: ignore[arg-type]
        if len(mapped) == len(init_blocks):
            return jni.MemoryImage(tuple(mapped), ptr_sz, big_end, arm32)

    from jpype import JArray, JByte
    blocks, budget, skipped_blocks, skipped_bytes = [], _MAX_IMAGE_BYTES, 0, 0
    for b in sorted(init_blocks, key=lambda blk: bool(blk.isExecute())):
        sz = int(b.getSize())
        if sz > budget:
            skipped_blocks, skipped_bytes = skipped_blocks + 1, skipped_bytes + sz
            continue
        budget -= sz
        buf = JArray(JByte)(sz)
        b.getBytes(b.getStart(), buf)
        blocks.append(jni.Block(str(b.getName()), int(b.getStart().getOffset()), memoryview(buf).tobytes(), bool(b.isExecute())))
    return jni.MemoryImage(tuple(blocks), ptr_sz, big_end, arm32, skipped_blocks=skipped_blocks, skipped_bytes=skipped_bytes)

def _scan_jni(program: Any, *, workspace: ProgramWorkspace | None = None, program_id: str | None = None) -> JniScan:
    table = program.getSymbolTable()
    statics = sorted(
        (StaticSymbol(str(s.getName()), int(s.getAddress().getOffset()), bool(s.isExternalEntryPoint())) for s in table.getSymbolIterator("Java_*", True) if not s.isExternal()),
        key=lambda x: (x.address, x.name),
    )
    img = _memory_image(program, workspace=workspace, program_id=program_id)
    tscan = jni.scan_native_tables(img)
    return JniScan(
        tuple(statics), _global_address(program, "JNI_OnLoad"), _global_address(program, "JNI_OnUnload"),
        tscan.tables, tables_truncated=tscan.truncated, memory_skipped_blocks=img.skipped_blocks, memory_skipped_bytes=img.skipped_bytes,
    )

def _run_scan_jni(program: Any, *, workspace: ProgramWorkspace, program_id: str) -> JniScan:
    params = inspect.signature(_scan_jni).parameters
    if "workspace" in params or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return _scan_jni(program, workspace=workspace, program_id=program_id)
    return _scan_jni(program)

def _label(program: Any, offset: int) -> dict[str, Any]:
    addr = _address_at(program, offset)
    return {"address": str(addr), "function": _function_name(program, addr)}

def _first_call_after(program: Any, origin: Any, function: Any) -> str | None:
    body = function.getBody()
    for idx, insn in enumerate(program.getListing().getInstructions(origin, True)):
        if idx >= _CALL_SEARCH_INSTRUCTIONS or not body.contains(insn.getAddress()):
            return None
        if insn.getFlowType().isCall():
            return str(insn.getAddress())
    return None

def _table_callers(program: Any, offset: int) -> list[dict[str, Any]]:
    funcs, callers = program.getFunctionManager(), []
    for ref in program.getReferenceManager().getReferencesTo(_address_at(program, offset)):
        origin = ref.getFromAddress()
        if (fn := funcs.getFunctionContaining(origin)) is None:
            continue
        callers.append({"from": str(origin), "function": str(fn.getName()), "function_address": str(fn.getEntryPoint()), "register_natives_call": _first_call_after(program, origin, fn)})
        if len(callers) >= _MAX_REFERENCES:
            break
    return callers

@dataclass(frozen=True, slots=True)
class FunctionInfo:
    name: str
    result: str
    thunk: bool

def _function_info(program: Any, offset: int) -> FunctionInfo | None:
    if (fn := program.getFunctionManager().getFunctionAt(_address_at(program, offset))) is None:
        return None
    return FunctionInfo(str(fn.getName()), str(fn.getReturnType().getName()), bool(fn.isThunk()))

def _thunk_target(program: Any, offset: int) -> tuple[int | None, str]:
    thunk = program.getFunctionManager().getFunctionAt(_address_at(program, offset))
    target = thunk.getThunkedFunction(True)
    if target is None or target.isExternal() or target.isThunk():
        return None, "是跳转桩（thunk），目标是外部函数或无法解析"
    entry = target.getEntryPoint()
    if len(list(target.getFunctionThunkAddresses(True) or ())) > 1:
        return None, f"是跳转桩（thunk），目标 {entry} 还有别的跳转桩，可能被共用"
    body = thunk.getBody()
    for idx, ref in enumerate(program.getReferenceManager().getReferencesTo(entry)):
        origin = ref.getFromAddress()
        if idx >= _MAX_REFERENCES or not body.contains(origin):
            return None, f"是跳转桩（thunk），目标 {entry} 还被 {origin} 引用，可能被共用"
    return int(entry.getOffset()), ""

def _define_jni_types(program: Any) -> list[Any]:
    return _define_types(program, jni.JNI_C_SOURCE, jni.JNI_CATEGORY)

def _apply_prototype(program: Any, offset: int, text: str) -> dict[str, str]:
    fn = program.getFunctionManager().getFunctionAt(_address_at(program, offset))
    before = str(fn.getPrototypeString(False, False))
    _apply_signature(program, fn.getEntryPoint(), _parse_signature(program, fn, text))
    return {"name": str(fn.getName()), "old": before, "new": str(fn.getPrototypeString(False, False))}

def _java_declaration(decoded: jni.DecodedExport, java: dex.JavaNatives | None) -> tuple[dex.NativeDeclaration | None, str | None]:
    if java is None:
        return None, None
    cands = java.lookup(decoded.java_class, decoded.method)
    if decoded.overloaded:
        cands = [c for c in cands if c.descriptor.arguments == decoded.arguments]
    if len(cands) == 1:
        return cands[0], None
    if not cands:
        return None, ("DEX 里没有这个 native 声明" if java.dex_files else None)
    return None, f"DEX 里有 {len(cands)} 个同名 native 重载，短名无法区分"

def _declaration_json(d: dex.NativeDeclaration) -> dict[str, Any]:
    return {
        "descriptor": d.descriptor.text,
        "java_arguments": [jni.java_type(x) for x in d.descriptor.arguments],
        "java_return": jni.java_type(d.descriptor.result), "static": d.static,
    }

def _static_row(program: Any, item: StaticSymbol, java: dex.JavaNatives | None = None) -> dict[str, Any]:
    decoded = jni.decode_export(item.name)
    row: dict[str, Any] = {
        "symbol": item.name, **_label(program, item.address), "exported": item.exported, "decoded": decoded is not None,
        "java_class": None, "method": None, "overloaded": None, "argument_descriptors": None, "java_arguments": None,
    }
    if decoded is not None:
        row.update(java_class=decoded.java_class, method=decoded.method, overloaded=decoded.overloaded, argument_descriptors=decoded.argument_descriptors, java_arguments=decoded.java_arguments)
        if decoded.overloaded and not decoded.valid_arguments:
            row["warning"] = "长名里的参数部分不是合法的 JNI 描述符"
        decl, note = _java_declaration(decoded, java)
        if java is not None:
            row["java_declaration"] = None if decl is None else _declaration_json(decl)
            if note is not None:
                row["java_declaration_note"] = note
    return row

def _method_row(program: Any, method: jni.NativeMethod) -> dict[str, Any]:
    impl = _label(program, method.implementation)
    row: dict[str, Any] = {
        "name": method.name, "signature": method.signature,
        "java_arguments": [jni.java_type(x) for x in method.descriptor.arguments],
        "java_return": jni.java_type(method.descriptor.result),
        "implementation": impl["address"], "function": impl["function"],
        "entry_address": str(_address_at(program, method.entry_address)),
    }
    if method.isa_mode is not None:
        row["isa_mode"] = method.isa_mode
    if method.interworking_address is not None:
        row["interworking_address"] = hex(method.interworking_address)
    return row

def _natives_report(program: Any, scan: JniScan, limit: int, java: dex.JavaNatives | None = None) -> dict[str, Any]:
    statics, remaining, tables, registered = scan.statics[:limit], limit, [], 0
    for table in scan.tables:
        registered += len(table.methods)
        if remaining > 0:
            shown = table.methods[:remaining]
            remaining -= len(shown)
            tables.append({
                "table_address": str(_address_at(program, table.address)), "entry_count": len(table.methods),
                "referenced_from": _table_callers(program, table.address),
                "methods": [_method_row(program, m) for m in shown], "truncated": len(shown) < len(table.methods),
            })
    warnings = []
    if scan.memory_skipped_blocks > 0:
        warnings.append(f"内存扫描预算（{_MAX_IMAGE_BYTES // (1024 * 1024)} MiB）已满：跳过了 {scan.memory_skipped_blocks} 个内存块（{scan.memory_skipped_bytes} 字节），部分动态注册的 JNI 表可能未扫描")
    if scan.tables_truncated:
        warnings.append(f"动态注册表数量达到上限（{jni._MAX_TABLES} 张），后续表未扫描")
    return {
        "on_load": None if scan.on_load is None else _label(program, scan.on_load),
        "on_unload": None if scan.on_unload is None else _label(program, scan.on_unload),
        "static_exports": [_static_row(program, x, java) for x in statics],
        "java_side": None if java is None else java.summary(),
        "registered_tables": tables,
        "counts": {"static_exports": len(scan.statics), "registered_tables": len(scan.tables), "registered_methods": registered},
        "tables_truncated": scan.tables_truncated, "memory_truncated": scan.memory_skipped_blocks > 0,
        "memory_skipped_blocks": scan.memory_skipped_blocks, "memory_skipped_bytes": scan.memory_skipped_bytes,
        "warning": "；".join(warnings) if warnings else None,
        "truncated": len(scan.statics) > len(statics) or len(tables) < len(scan.tables) or any(t["truncated"] for t in tables) or scan.tables_truncated or scan.memory_skipped_blocks > 0,
    }

@dataclass(frozen=True, slots=True)
class _Target:
    kind: str
    offset: int
    label: str
    build: Any

def _static_target(item: StaticSymbol, java: dex.JavaNatives | None) -> _Target | None:
    decoded = jni.decode_export(item.name)
    if decoded is None or not decoded.valid_arguments:
        return None
    decl, _ = _java_declaration(decoded, java)
    def build(name: str, result: str) -> tuple[str, str | None]:
        if decl is not None:
            return jni.prototype(name, decl.descriptor, jni.c_type(decl.descriptor.result), static=decl.static), None
        return jni.prototype(name, list(decoded.arguments or ()), result), None
    return _Target("static", item.address, item.name, build)

def _registered_target(m: jni.NativeMethod) -> _Target:
    def build(name: str, _result: str) -> tuple[str, str | None]:
        renamed = f"jni_{m.name}_{m.implementation:x}" if name.startswith(_DEFAULT_NAME_PREFIX) else None
        return jni.prototype(renamed or name, m.descriptor, jni.c_type(m.descriptor.result)), renamed
    return _Target("registered", m.implementation, m.name, build)

def _targets(scan: JniScan, java: dex.JavaNatives | None = None) -> list[_Target]:
    found, seen = [], set()
    def add(t: _Target | None) -> None:
        if t is not None and t.offset not in seen:
            seen.add(t.offset)
            found.append(t)
    for item in scan.statics:
        add(_static_target(item, java))
    for table in scan.tables:
        for method in table.methods:
            add(_registered_target(method))
    for kind, offset, proto, label in (
        ("on_load", scan.on_load, jni.ON_LOAD_PROTOTYPE, "JNI_OnLoad"),
        ("on_unload", scan.on_unload, jni.ON_UNLOAD_PROTOTYPE, "JNI_OnUnload"),
    ):
        if offset is not None:
            add(_Target(kind, offset, label, lambda _n, _r, text=proto: (text, None)))
    return found

def register_android_tools(
    registry: ToolRegistry, workspace: ProgramWorkspace, store: FileStore | None = None, *, jadx_enabled: bool = False
) -> None:
    def java_side(program_id: str) -> dex.JavaNatives | None:
        source = (workspace.source_of(program_id) or {}) if store is not None else {}
        if store is None or not source.get("member"):
            return None
        try:
            pid = str(source["file_id"])
            parent = store.get(pid)
            kind = parent.format.format
            if kind == "aab":
                return dex.natives_in_archive(store.blob_path(pid), bundle=True)
            if kind not in _JAVA_ARCHIVES:
                return None
            if (gid := parent.parent_file_id) is not None and store.get(gid).format.format == "apk_set":
                return dex.natives_in_apk_set(store.blob_path(gid))
            return dex.natives_in_archive(store.blob_path(pid))
        except (FileStoreError, archives.ArchiveError, dex.DexError) as error:
            return dex.JavaNatives(errors=[str(error)])

    def elf_info(program_id: str, max_sections: int = 200) -> dict[str, Any]:
        if not 1 <= max_sections <= 2000:
            raise ToolInputError("max_sections 必须在 1 到 2000 之间")
        program = workspace.get(program_id).getCurrentProgram()
        _require_elf(program, "elf_info")
        try:
            report = _read_elf(program, max_sections)
        except elf.ElfError as error:
            raise ToolInputError(str(error)) from error
        return {**report.info, "init": _init_entries(program, report)}

    def jni_natives(program_id: str, limit: int = 1000) -> dict[str, Any]:
        if not 1 <= limit <= _MAX_LISTED:
            raise ToolInputError(f"limit 必须在 1 到 {_MAX_LISTED} 之间")
        program = workspace.get(program_id).getCurrentProgram()
        _require_elf(program, "jni_natives")
        report = _natives_report(program, _run_scan_jni(program, workspace=workspace, program_id=program_id), limit, java_side(program_id))
        if jadx_enabled:
            report["jadx_hint"] = "已启用 JADX/Delamain 引擎：可调用 analyze(engine='jadx', action='jni_bridge', program_id=...) 或在 ghidra_exec 中使用 jadx.* 关联 Java 调用链与 System.loadLibrary 映射。"
        return report

    def jni_apply_types(program_id: str) -> dict[str, Any]:
        program = workspace.get(program_id).getCurrentProgram()
        _require_elf(program, "jni_apply_types")
        scan, java, applied, skipped = _run_scan_jni(program, workspace=workspace, program_id=program_id), java_side(program_id), [], []
        with program_transaction(program, "Apply JNI types", persist=lambda: workspace.save(program_id)):
            defined = _define_jni_types(program)
            for t in _targets(scan, java):
                addr = str(_address_at(program, t.offset))
                if (info := _function_info(program, t.offset)) is None:
                    skipped.append({"address": addr, "name": t.label, "reason": "该地址没有函数"})
                    continue
                offset, via_thunk = t.offset, None
                if info.thunk:
                    resolved, reason = _thunk_target(program, t.offset)
                    if resolved is None:
                        skipped.append({"address": addr, "name": info.name, "reason": f"{reason}；请对跳转目标用 function_signature_set 单独设置"})
                        continue
                    offset, via_thunk = resolved, addr
                    info, addr = _function_info(program, offset), str(_address_at(program, offset))
                text, renamed = t.build(info.name, info.result)
                try:
                    out = _apply_prototype(program, offset, text)
                except (ToolInputError, RuntimeError) as error:
                    skipped.append({"address": addr, "name": info.name, "reason": str(error)})
                    continue
                applied.append({
                    "kind": t.kind, "address": addr, "name": out["name"], "renamed_from": info.name if renamed else None,
                    "via_thunk": via_thunk, "old_signature": out["old"], "signature": out["new"], "changed": out["old"] != out["new"],
                })
        return {
            "category": jni.JNI_CATEGORY, "types_defined": len(defined), "applied": applied, "skipped": skipped,
            "counts": {"applied": len(applied), "changed": sum(1 for x in applied if x["changed"]), "skipped": len(skipped)},
        }

    for name, summary, io, when, fn, ann in (
        ("elf_info", "读取 ELF 程序（Android .so 与 Linux 可执行文件）的头部、依赖、保护措施、初始化函数与节熵。", "输入程序会话标识与 max_sections（默认 200）；返回头信息、依赖、安全缓解、init/fini 数组、节熵与加壳提示；只读；非 ELF 报错。", "分析 Android 原生库第一步；找 JNI 入口改用 jni_natives。", elf_info, _READ_ONLY),
        ("jni_natives", "列出原生库里 Java 能调用的全部入口：静态导出、JNI_OnLoad 与动态注册的 native 方法表。", "输入程序会话标识与 limit（1..5000，默认 1000）；返回 static_exports（含母 APK/AAB DEX 声明关联）、on_load/on_unload 与 registered_tables；只读；非 ELF 报错。", "逆向 Android 原生库定位所有 Java 可达入口；写回原型改用 jni_apply_types。", jni_natives, _READ_ONLY),
        ("jni_apply_types", "把 JNI 类型与函数原型写进程序，使反编译结果以 `(*env)->FindClass(...)` 形式显示。", "输入程序会话标识；单事务在 /JNI 定义 JNI 类型并为静态/动态 JNI 入口与 JNI_OnLoad/Unload 设置原型并保存；幂等；非 ELF 报错。", "用 jni_natives 确认入口后、反编译 JNI 代码之前调用。", jni_apply_types, _WRITE_IDEMPOTENT),
    ):
        registry.register(ToolDefinition(name, f"{summary}\n\n输入输出与副作用：{io}\n\n何时使用：{when}\n", fn, annotations=ann))
