"""逆向写入与导出工具：函数原型、变量、类型、等价符号、补丁和导出。"""
from pathlib import Path, PurePath
import re
import shutil
import tempfile
from typing import Any, BinaryIO, Literal

from mcp.types import ToolAnnotations

from .. import search_index
from ..files import FileTransfer
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from ..transaction import program_transaction
from .analysis import decompiled
from .navigation import ToolInputError, unsigned_bytes
from .objc_export import export_objc_header, preview
from .operations import _data_type
from .writes import _address, _address_set, _name, _user_defined_source

_MAX_PATCH_BYTES, _MAX_ASSEMBLY_LINES = 4096, 256
_KINDS = (("structure", "struct"), ("union", "union"), ("enum", "enum"), ("typedef", "typedef"), ("functiondefinition", "function"))

def _bump_program_generation(program_id: str) -> None:
    getattr(search_index, "bump_program_generation", lambda _pid: None)(program_id)

def _dummy_monitor() -> Any:
    from ghidra.util.task import TaskMonitor
    return TaskMonitor.DUMMY

def _timeout_monitor(seconds: int) -> Any:
    from java.util.concurrent import TimeUnit
    from ghidra.util.task import TimeoutTaskMonitor
    return TimeoutTaskMonitor.timeoutIn(seconds, TimeUnit.SECONDS)

def _function_at(api: Any, address: str) -> Any:
    if (fn := api.getFunctionContaining(_address(api, address))) is None:
        raise ToolInputError(f"地址未包含在函数中：{address}")
    return fn

def _prototype(function: Any) -> str:
    return str(function.getPrototypeString(False, False))

def _parser_message(error: Any) -> str:
    msg = error.getMessage() if hasattr(error, "getMessage") else None
    return str(error if msg is None else msg)

def _parse_signature(program: Any, function: Any, text: str) -> Any:
    from ghidra.app.util.cparser.C import ParseException
    from ghidra.app.util.parser import FunctionSignatureParser
    try:
        return FunctionSignatureParser(program.getDataTypeManager(), None).parse(function.getSignature(), text)
    except ParseException as error:
        reason = _parser_message(error)
        raise ToolInputError(f"无法解析函数签名 {text!r}：{reason}") from error

def _apply_signature(program: Any, entry: Any, definition: Any) -> None:
    from ghidra.app.cmd.function import ApplyFunctionSignatureCmd, FunctionRenameOption
    cmd = ApplyFunctionSignatureCmd(entry, definition, _user_defined_source(), True, FunctionRenameOption.RENAME)
    if not cmd.applyTo(program, _dummy_monitor()):
        raise RuntimeError(f"应用函数签名失败：{cmd.getStatusMsg()}")

def _commit_params(high: Any) -> None:
    from ghidra.program.model.pcode import HighFunctionDBUtil
    HighFunctionDBUtil.commitParamsToDatabase(high, True, HighFunctionDBUtil.ReturnCommitOption.NO_COMMIT, _user_defined_source())

def _update_variable(symbol: Any, new_name: str | None, data_type: Any) -> None:
    from ghidra.program.model.pcode import HighFunctionDBUtil
    HighFunctionDBUtil.updateDBVariable(symbol, new_name, data_type, _user_defined_source())

def _variable_view(sym: Any) -> dict[str, str]:
    return {"name": str(sym.getName()), "data_type": str(sym.getDataType()), "storage": str(sym.getStorage())}

def _type_kind(value: Any) -> str:
    simple = str(value.getClass().getSimpleName()).lower()
    return next((k for p, k in _KINDS if simple.startswith(p)), "other")

def _define_types(program: Any, c_source: str, category: str) -> list[Any]:
    from java.io import ByteArrayInputStream
    from ghidra.app.util.cparser.C import CParser, ParseException
    from ghidra.program.model.data import CategoryPath, DataTypeConflictHandler
    mgr = program.getDataTypeManager()
    parser = CParser(mgr)
    try:
        parser.parse(ByteArrayInputStream(c_source.encode("utf-8")))
    except ParseException as error:
        reason = _parser_message(error)
        raise ToolInputError(f"C 声明解析失败：{reason}") from error
    if not parser.didParseSucceed():
        raise ToolInputError(f"C 声明解析失败：{parser.getParseMessages()}")
    parsed = {
        str(v.getName()): v
        for m in (parser.getComposites(), parser.getEnums(), parser.getTypes(), parser.getFunctions())
        for v in m.values()
    }
    target, resolved = CategoryPath(category), []
    for v in parsed.values():
        v.setCategoryPath(target)
        resolved.append(mgr.resolve(v, DataTypeConflictHandler.REPLACE_HANDLER))
    return resolved

def _operand_scalars(instruction: Any, operand_index: int) -> list[Any]:
    return [x for x in instruction.getOpObjects(operand_index) if hasattr(x, "getSignedValue") and hasattr(x, "getUnsignedValue")]

def _assemble(program: Any, start: Any, lines: list[str]) -> bytes:
    from ghidra.app.plugin.assembler import Assemblers, AssemblySemanticException, AssemblySyntaxException
    assembler, output = Assemblers.getAssembler(program), bytearray()
    for line in lines:
        try:
            encoded = assembler.assembleLine(start.add(len(output)), line)
        except (AssemblySyntaxException, AssemblySemanticException) as error:
            reason = _parser_message(error)
            raise ToolInputError(f"汇编失败 {line!r}：{reason}") from error
        output += bytes(b & 0xFF for b in encoded)
    return bytes(output)

def _redisassemble(program: Any, start: Any, end: Any) -> tuple[bool, list[dict[str, str]]]:
    from ghidra.app.cmd.disassemble import DisassembleCommand
    patched = _address_set(start, end)
    ok = bool(DisassembleCommand(patched, None, False).applyTo(program, _dummy_monitor()))
    return ok, [{"address": str(i.getAddress()), "text": str(i)} for i in program.getListing().getInstructions(patched, True)]

def _java_file(path: Path) -> Any:
    from java.io import File
    return File(str(path))

def _export_c(program: Any, destination: Path, monitor: Any, *, header: bool) -> Path:
    from ghidra.app.util.exporter import CppExporter
    exp = CppExporter()
    opts = exp.getOptions(None)
    for o in opts:
        if o.getName() == CppExporter.CREATE_C_FILE:
            o.setValue(not header)
        elif o.getName() == CppExporter.CREATE_HEADER_FILE:
            o.setValue(header)
    exp.setOptions(opts)
    if not exp.export(_java_file(destination), program, None, monitor):
        raise RuntimeError(f"CppExporter 导出失败：{exp.getMessageLog()}")
    return destination.with_suffix(".h") if header else destination

def _export_original(program: Any, destination: Path, monitor: Any) -> Path:
    from ghidra.app.util.exporter import OriginalFileExporter
    exp = OriginalFileExporter()
    if not exp.export(_java_file(destination), program, None, monitor):
        raise RuntimeError(f"OriginalFileExporter 导出失败：{exp.getMessageLog()}")
    return destination

def _export_gzf(program: Any, target: Path, monitor: Any) -> Path:
    packed = target.with_suffix(".gzf")
    program.getDomainFile().packFile(_java_file(packed), monitor)
    return packed

def _export_name(program_name: str, kind: str) -> str:
    if kind == "binary":
        orig = PurePath(program_name)
        return f"{orig.stem}.patched{orig.suffix}"
    return f"{program_name}.gzf" if kind == "gzf" else f"{program_name}.{'h' if kind in {'header', 'objc_header'} else 'c'}"

def register_reverse_tools(registry: ToolRegistry, workspace: ProgramWorkspace, transfer: FileTransfer) -> None:
    def _save(program_id: str, **kw: bool) -> None:
        try:
            workspace.save(program_id, **kw)
        except TypeError:
            workspace.save(program_id)

    def function_signature_set(program_id: str, address: str, signature: str) -> dict[str, str]:
        if not (text := signature.strip()):
            raise ToolInputError("signature 不得为空")
        api = workspace.get(program_id)
        program, fn = api.getCurrentProgram(), _function_at(api, address)
        old_sig, old_name = _prototype(fn), str(fn.getName())
        defn = _parse_signature(program, fn, text)
        with program_transaction(
            program, "Set function signature",
            persist=lambda: _save(
                program_id,
                preserve_search_index=str(fn.getName()) == old_name and _prototype(fn) == old_sig,
                preserve_memory_mirror=True,
            ),
        ):
            _apply_signature(program, fn.getEntryPoint(), defn)
        _bump_program_generation(program_id)
        return {"entry_point": str(fn.getEntryPoint()), "old_signature": old_sig, "signature": _prototype(fn)}

    def variable_update(
        program_id: str, function_address: str, name: str, new_name: str | None = None, data_type: str | None = None
    ) -> dict[str, Any]:
        if new_name is None and data_type is None:
            raise ToolInputError("new_name 与 data_type 至少提供一个")
        renamed = _name(new_name) if new_name is not None else None
        api = workspace.get(program_id)
        program, fn = api.getCurrentProgram(), _function_at(api, function_address)
        retyped = _data_type(program, data_type.strip()) if data_type is not None else None
        with decompiled(program, fn, 60) as results:
            if (high := results.getHighFunction()) is None:
                raise RuntimeError("反编译结果没有高层函数，无法定位变量")
            syms = {str(s.getName()): s for s in high.getLocalSymbolMap().getSymbols()}
            if (sym := syms.get(name)) is None:
                known = ", ".join(sorted(syms)[:40])
                raise ToolInputError(f"反编译器未显示变量 {name}；可用变量：{known}")
            old = _variable_view(sym)
            with program_transaction(program, "Update variable", persist=lambda: _save(program_id, preserve_search_index=True, preserve_memory_mirror=True)):
                if sym.isParameter():
                    _commit_params(high)
                _update_variable(sym, renamed, retyped)
        _bump_program_generation(program_id)
        return {
            "function": {"name": str(fn.getName()), "entry_point": str(fn.getEntryPoint())}, "old": old,
            "new": {"name": renamed or old["name"], "data_type": str(retyped) if retyped is not None else old["data_type"], "storage": old["storage"]},
        }

    def data_type_define(program_id: str, c_source: str, category: str = "/mcp") -> dict[str, list[dict[str, Any]]]:
        if not c_source.strip():
            raise ToolInputError("c_source 不得为空")
        if not category.startswith("/"):
            raise ToolInputError("category 必须以 / 开头")
        program = workspace.get(program_id).getCurrentProgram()
        with program_transaction(
            program, "Define data types",
            persist=lambda: _save(program_id, preserve_search_index=True, preserve_memory_mirror=True, preserve_decompilers=True),
        ):
            defined = _define_types(program, c_source, category)
        _bump_program_generation(program_id)
        return {"types": [{"name": str(x.getName()), "path": str(x.getPathName()), "kind": _type_kind(x), "size": int(x.getLength())} for x in defined]}

    def equate_set(
        program_id: str, address: str, operand_index: int, name: str, value: int | None = None
    ) -> dict[str, Any]:
        equate_name = _name(name)
        api = workspace.get(program_id)
        program, resolved = api.getCurrentProgram(), _address(api, address)
        instruction = program.getListing().getInstructionAt(resolved)
        if instruction is None:
            raise ToolInputError(f"地址不是指令起点：{address}")
        if not 0 <= operand_index < int(instruction.getNumOperands()):
            raise ToolInputError(f"operand_index 超出范围 0 到 {instruction.getNumOperands() - 1}")
        if value is None:
            scalars = _operand_scalars(instruction, operand_index)
            if len(scalars) != 1:
                raise ToolInputError(f"操作数 {operand_index} 含 {len(scalars)} 个标量，需显式提供 value")
            value = int(scalars[0].getValue())
        table = program.getEquateTable()
        existing = table.getEquate(equate_name)
        if existing is not None and int(existing.getValue()) != value:
            raise ToolInputError(f"等价符号 {equate_name} 已存在且值为 {int(existing.getValue())}")
        prev = table.getEquate(resolved, operand_index, value)
        prev_name = str(prev.getName()) if prev is not None else None
        with program_transaction(
            program, "Set equate",
            persist=lambda: _save(program_id, preserve_search_index=True, preserve_memory_mirror=True, preserve_decompilers=True),
        ):
            if prev is not None and prev_name != equate_name:
                prev.removeReference(resolved, operand_index)
                if int(prev.getReferenceCount()) == 0:
                    table.removeEquate(prev_name)
            (existing if existing is not None else table.createEquate(equate_name, value)).addReference(resolved, operand_index)
        _bump_program_generation(program_id)
        return {"address": str(resolved), "operand_index": operand_index, "name": equate_name, "value": value, "previous_name": prev_name}

    def memory_patch(
        program_id: str, address: str, bytes_hex: str | None = None, assembly: str | None = None
    ) -> dict[str, Any]:
        if (bytes_hex is None) == (assembly is None):
            raise ToolInputError("bytes_hex 与 assembly 必须且只能提供一个")
        from ..patch_journal import get_patch_journal
        get_patch_journal(workspace).ensure_no_unresolved_pending(program_id)
        api = workspace.get(program_id)
        program, start = api.getCurrentProgram(), _address(api, address)
        if bytes_hex is not None:
            try:
                data = bytes.fromhex(re.sub(r"\s+", "", bytes_hex))
            except ValueError as error:
                raise ToolInputError("bytes_hex 必须是偶数位十六进制字节") from error
        else:
            lines = [x.strip() for x in re.split(r"[;\n]", assembly or "") if x.strip()]
            if not 1 <= len(lines) <= _MAX_ASSEMBLY_LINES:
                raise ToolInputError(f"assembly 指令数必须在 1 到 {_MAX_ASSEMBLY_LINES} 之间")
            data = _assemble(program, start, lines)
        if not 1 <= len(data) <= _MAX_PATCH_BYTES:
            raise ToolInputError(f"补丁长度必须在 1 到 {_MAX_PATCH_BYTES} 字节之间")
        end = start.add(len(data) - 1)
        block = program.getMemory().getBlock(start)
        if block is None or not block.isInitialized() or not block.contains(end):
            raise ToolInputError("补丁必须完整落在同一个已初始化内存块内")
        old, listing = unsigned_bytes(api.getBytes(start, len(data))), program.getListing()
        inv_mirror_fn = getattr(workspace, "invalidate_memory_mirror", None)

        def _inv_mirror() -> None:
            if callable(inv_mirror_fn):
                try:
                    inv_mirror_fn(program_id)
                except Exception:
                    pass

        def _persist_patch() -> None:
            inv_xref = getattr(workspace, "invalidate_xref_cache", None)
            xref_cleared = False
            if callable(inv_xref):
                try:
                    inv_xref(program_id)
                    xref_cleared = True
                except Exception:
                    pass
            if not xref_cleared:
                from .. import xref_cache
                from .listing import _resolve_xref_cache_path
                if (xp := _resolve_xref_cache_path(workspace, program_id)) is not None:
                    xref_cache.remove_xref_cache_file(xp)
            mark_dirty = getattr(workspace, "mark_memory_mirror_dirty", None)
            if callable(mark_dirty):
                try:
                    mark_dirty(program_id)
                except Exception:
                    pass
            try:
                _save(program_id, preserve_search_index=False, preserve_memory_mirror=True)
            except BaseException:
                _inv_mirror()
                raise
            gs, pfn = getattr(block, "getStart", None), getattr(workspace, "patch_memory_mirror", None)
            patched = False
            if callable(gs) and callable(pfn):
                try:
                    bs = gs()
                    patched = bool(pfn(program_id, str(bs), int(start.subtract(bs)), data))
                except Exception:
                    patched = False
            if patched:
                clear_dirty = getattr(workspace, "clear_memory_mirror_dirty", None)
                if callable(clear_dirty):
                    try:
                        clear_dirty(program_id)
                    except Exception:
                        pass
            else:
                _inv_mirror()

        with program_transaction(program, "Patch memory", persist=_persist_patch):
            first, last = listing.getCodeUnitContaining(start), listing.getCodeUnitContaining(end)
            listing.clearCodeUnits(first.getMinAddress() if first is not None else start, last.getMaxAddress() if last is not None else end, False)
            program.getMemory().setBytes(start, data)
            redisassembled, instructions = _redisassemble(program, start, end)
        _bump_program_generation(program_id)
        return {"address": str(start), "old_bytes": old.hex(), "new_bytes": data.hex(), "redisassembled": redisassembled, "instructions": instructions}

    def program_export(
        program_id: str,
        format: Literal["c", "header", "binary", "objc_header", "objc_h", "gzf"],
        timeout_seconds: int = 300,
        classes: list[str] | None = None,
    ) -> dict[str, object]:
        if format == "objc_h":
            format = "objc_header"
        if format not in {"c", "header", "binary", "objc_header", "gzf"}:
            raise ToolInputError("format 必须是 c、header、binary、objc_header（或 objc_h）或 gzf")
        if not 1 <= timeout_seconds <= 3600:
            raise ToolInputError("timeout_seconds 必须在 1 到 3600 之间")
        if classes is not None and format != "objc_header":
            raise ToolInputError("classes 只适用于 format=objc_header")
        if format == "objc_header":
            text, stats = export_objc_header(workspace, program_id, classes)
            name = _export_name(str(workspace.get(program_id).getCurrentProgram().getName()), format)
            stored = transfer.store.add_export(name, lambda s: s.write(text.encode()))
            return {**stored.to_json(), "objc": stats, "preview": preview(text)}
        program = workspace.get(program_id).getCurrentProgram()
        if format == "gzf":
            _save(program_id, preserve_search_index=True, preserve_memory_mirror=True, preserve_decompilers=True, preserve_decompile_cache=True)
        monitor = _timeout_monitor(timeout_seconds)
        try:
            def write(stream: BinaryIO) -> None:
                with tempfile.TemporaryDirectory(prefix="ghidra-mcp-export-") as scratch:
                    target = Path(scratch) / "export.c"
                    if format == "gzf":
                        produced = _export_gzf(program, target, monitor)
                    elif format == "binary":
                        produced = _export_original(program, target, monitor)
                    else:
                        produced = _export_c(program, target, monitor, header=format == "header")
                    if monitor.isCancelled():
                        raise RuntimeError(f"导出超过 {timeout_seconds} 秒被取消")
                    with produced.open("rb") as src:
                        shutil.copyfileobj(src, stream)

            return transfer.store.add_export(_export_name(str(program.getName()), format), write).to_json()
        finally:
            if callable(cancel := getattr(monitor, "cancel", None)):
                cancel()

    patch_ann = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=False)
    export_ann = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)
    for name, summary, io, when, fn, kw in (
        ("function_signature_set", "用 C 原型设置函数的返回类型、参数和名称。", "输入程序会话、函数内地址和 C 原型；按数据类型管理器解析并在单事务写回保存；失败回滚。", "确认函数真实签名后同步反编译输出；仅改单个变量用 variable_update。", function_signature_set, {}),
        ("variable_update", "重命名或重新指定反编译器所显示变量的类型。", "输入程序会话、函数内地址、变量名及可选 new_name/data_type；先反编译定位再单事务写回保存。", "看懂局部变量或参数用途后调用；改整个原型用 function_signature_set。", variable_update, {}),
        ("data_type_define", "解析 C 声明并写入程序数据类型管理器。", "输入程序会话、C 声明源码和 category（默认 /mcp）；解析并替换同名类型，单事务写回保存。", "需要自定义结构体/枚举/typedef 时调用；随后用 variable_update 或 data_type_apply 应用。", data_type_define, {}),
        ("equate_set", "给指令操作数中的常量命名（等价符号）。", "输入程序会话、指令起点、操作数序号、名称和可选常量值；单事务写回保存。", "已识别常量含义时调用；给地址或变量命名用 symbol_rename/variable_update。", equate_set, {}),
        ("memory_patch", "用字节或汇编改写已初始化内存，并重新反汇编。", "输入程序会话、起始地址及 bytes_hex 或 assembly 之一；单事务清码写入并重反汇编后保存；破坏性修改。", "修改分支/补丁字节后配合 program_export(binary) 导出；仅查看字节用 memory_read。", memory_patch, {"annotations": patch_ann}),
        ("program_export", "把程序导出为 C 源码、C 头文件、Objective-C 类头文件、补丁二进制或 .gzf 打包文件。", "输入程序会话、format（c/header/binary/objc_header/objc_h/gzf）、timeout_seconds（objc_header 直接读内存元数据，不使用该超时）与可选 classes；写入文件存储并返回 file_id。", "导出反编译源码、补丁文件、class-dump 头文件或备份恢复分析项目时调用；配合 file_download_create 下载。", program_export, {"contract_version": 3, "annotations": export_ann}),
    ):
        registry.register(ToolDefinition(name, f"{summary}\n\n输入输出与副作用：{io}\n\n何时使用：{when}\n", fn, **kw))
