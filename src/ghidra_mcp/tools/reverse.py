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

_MAX_PATCH_BYTES = 4096
_MAX_ASSEMBLY_LINES = 256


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
    function = api.getFunctionContaining(_address(api, address))
    if function is None:
        raise ToolInputError(f"地址未包含在函数中：{address}")
    return function


def _prototype(function: Any) -> str:
    return str(function.getPrototypeString(False, False))


def _parser_message(error: Any) -> str:
    """Ghidra 解析或汇编异常的说明。输入是内存中的客户端文本（不读文件），所以不含宿主机路径。"""

    message = error.getMessage() if hasattr(error, "getMessage") else None
    return str(error if message is None else message)


def _parse_signature(program: Any, function: Any, text: str) -> Any:
    from ghidra.app.util.cparser.C import ParseException
    from ghidra.app.util.parser import FunctionSignatureParser

    parser = FunctionSignatureParser(program.getDataTypeManager(), None)
    try:
        return parser.parse(function.getSignature(), text)
    except ParseException as error:
        reason = _parser_message(error)
        raise ToolInputError(f"无法解析函数签名 {text!r}：{reason}") from error


def _apply_signature(program: Any, entry: Any, definition: Any) -> None:
    from ghidra.app.cmd.function import ApplyFunctionSignatureCmd, FunctionRenameOption

    command = ApplyFunctionSignatureCmd(
        entry, definition, _user_defined_source(), True, FunctionRenameOption.RENAME
    )
    if not command.applyTo(program, _dummy_monitor()):
        raise RuntimeError(f"应用函数签名失败：{command.getStatusMsg()}")


def _commit_params(high: Any) -> None:
    from ghidra.program.model.pcode import HighFunctionDBUtil

    HighFunctionDBUtil.commitParamsToDatabase(
        high, True, HighFunctionDBUtil.ReturnCommitOption.NO_COMMIT, _user_defined_source()
    )


def _update_variable(symbol: Any, new_name: str | None, data_type: Any) -> None:
    from ghidra.program.model.pcode import HighFunctionDBUtil

    HighFunctionDBUtil.updateDBVariable(symbol, new_name, data_type, _user_defined_source())


def _variable_view(symbol: Any) -> dict[str, str]:
    return {
        "name": str(symbol.getName()),
        "data_type": str(symbol.getDataType()),
        "storage": str(symbol.getStorage()),
    }


_KINDS = (
    ("structure", "struct"),
    ("union", "union"),
    ("enum", "enum"),
    ("typedef", "typedef"),
    ("functiondefinition", "function"),
)


def _type_kind(value: Any) -> str:
    simple = str(value.getClass().getSimpleName()).lower()
    return next((kind for prefix, kind in _KINDS if simple.startswith(prefix)), "other")


def _define_types(program: Any, c_source: str, category: str) -> list[Any]:
    from java.io import ByteArrayInputStream
    from ghidra.app.util.cparser.C import CParser, ParseException
    from ghidra.program.model.data import CategoryPath, DataTypeConflictHandler

    manager = program.getDataTypeManager()
    parser = CParser(manager)
    try:
        parser.parse(ByteArrayInputStream(c_source.encode("utf-8")))
    except ParseException as error:
        reason = _parser_message(error)
        raise ToolInputError(f"C 声明解析失败：{reason}") from error
    if not parser.didParseSucceed():
        raise ToolInputError(f"C 声明解析失败：{parser.getParseMessages()}")
    parsed: dict[str, Any] = {}
    for mapping in (
        parser.getComposites(),
        parser.getEnums(),
        parser.getTypes(),
        parser.getFunctions(),
    ):
        for value in mapping.values():
            parsed[str(value.getName())] = value
    target = CategoryPath(category)
    resolved = []
    for value in parsed.values():
        value.setCategoryPath(target)
        resolved.append(manager.resolve(value, DataTypeConflictHandler.REPLACE_HANDLER))
    return resolved


def _operand_scalars(instruction: Any, operand_index: int) -> list[Any]:
    return [
        item
        for item in instruction.getOpObjects(operand_index)
        if hasattr(item, "getSignedValue") and hasattr(item, "getUnsignedValue")
    ]


def _assemble(program: Any, start: Any, lines: list[str]) -> bytes:
    from ghidra.app.plugin.assembler import (
        Assemblers,
        AssemblySemanticException,
        AssemblySyntaxException,
    )

    assembler = Assemblers.getAssembler(program)
    output = bytearray()
    for line in lines:
        try:
            encoded = assembler.assembleLine(start.add(len(output)), line)
        except (AssemblySyntaxException, AssemblySemanticException) as error:
            reason = _parser_message(error)
            raise ToolInputError(f"汇编失败 {line!r}：{reason}") from error
        output += bytes(item & 0xFF for item in encoded)
    return bytes(output)


def _redisassemble(program: Any, start: Any, end: Any) -> tuple[bool, list[dict[str, str]]]:
    from ghidra.app.cmd.disassemble import DisassembleCommand

    patched = _address_set(start, end)
    ok = bool(DisassembleCommand(patched, None, False).applyTo(program, _dummy_monitor()))
    instructions = [
        {"address": str(item.getAddress()), "text": str(item)}
        for item in program.getListing().getInstructions(patched, True)
    ]
    return ok, instructions


def _export_c(program: Any, destination: Path, monitor: Any, *, header: bool) -> Path:
    from ghidra.app.util.exporter import CppExporter

    exporter = CppExporter()
    options = exporter.getOptions(None)
    for option in options:
        if option.getName() == CppExporter.CREATE_C_FILE:
            option.setValue(not header)
        elif option.getName() == CppExporter.CREATE_HEADER_FILE:
            option.setValue(header)
    exporter.setOptions(options)
    if not exporter.export(_java_file(destination), program, None, monitor):
        raise RuntimeError(f"CppExporter 导出失败：{exporter.getMessageLog()}")
    return destination.with_suffix(".h") if header else destination


def _export_original(program: Any, destination: Path, monitor: Any) -> Path:
    from ghidra.app.util.exporter import OriginalFileExporter

    exporter = OriginalFileExporter()
    if not exporter.export(_java_file(destination), program, None, monitor):
        raise RuntimeError(f"OriginalFileExporter 导出失败：{exporter.getMessageLog()}")
    return destination


def _java_file(path: Path) -> Any:
    from java.io import File

    return File(str(path))


def _export_gzf(program: Any, target: Path, monitor: Any) -> Path:
    """把已保存的程序打包成 Ghidra 打包文件（含分析结果、重命名、注释与类型）。"""

    packed = target.with_suffix(".gzf")
    program.getDomainFile().packFile(_java_file(packed), monitor)
    return packed


def _export_name(program_name: str, kind: str) -> str:
    if kind == "binary":
        original = PurePath(program_name)
        return f"{original.stem}.patched{original.suffix}"
    if kind == "gzf":
        # Ghidra 的 GzfLoader 只认 .gzf 结尾的文件名。
        return f"{program_name}.gzf"
    return f"{program_name}.{'h' if kind in {'header', 'objc_header'} else 'c'}"


def register_reverse_tools(
    registry: ToolRegistry, workspace: ProgramWorkspace, transfer: FileTransfer
) -> None:
    def _save_with_options(
        program_id: str,
        *,
        preserve_search_index: bool = False,
        preserve_memory_mirror: bool = False,
        preserve_decompilers: bool = False,
        preserve_decompile_cache: bool = False,
    ) -> None:
        try:
            workspace.save(
                program_id,
                preserve_search_index=preserve_search_index,
                preserve_memory_mirror=preserve_memory_mirror,
                preserve_decompilers=preserve_decompilers,
                preserve_decompile_cache=preserve_decompile_cache,
            )
        except TypeError:
            workspace.save(program_id)

    def function_signature_set(program_id: str, address: str, signature: str) -> dict[str, str]:
        text = signature.strip()
        if not text:
            raise ToolInputError("signature 不得为空")
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        function = _function_at(api, address)
        old_signature = _prototype(function)
        old_name = str(function.getName())
        definition = _parse_signature(program, function, text)
        with program_transaction(
            program,
            "Set function signature",
            persist=lambda: _save_with_options(
                program_id,
                preserve_search_index=str(function.getName()) == old_name,
                preserve_memory_mirror=True,
            ),
        ):
            _apply_signature(program, function.getEntryPoint(), definition)
        _bump_program_generation(program_id)
        return {
            "entry_point": str(function.getEntryPoint()),
            "old_signature": old_signature,
            "signature": _prototype(function),
        }

    def variable_update(
        program_id: str,
        function_address: str,
        name: str,
        new_name: str | None = None,
        data_type: str | None = None,
    ) -> dict[str, Any]:
        if new_name is None and data_type is None:
            raise ToolInputError("new_name 与 data_type 至少提供一个")
        renamed = _name(new_name) if new_name is not None else None
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        function = _function_at(api, function_address)
        retyped = _data_type(program, data_type.strip()) if data_type is not None else None
        with decompiled(program, function, 60) as results:
            high = results.getHighFunction()
            if high is None:
                raise RuntimeError("反编译结果没有高层函数，无法定位变量")
            symbols = {str(item.getName()): item for item in high.getLocalSymbolMap().getSymbols()}
            symbol = symbols.get(name)
            if symbol is None:
                known = ", ".join(sorted(symbols)[:40])
                raise ToolInputError(f"反编译器未显示变量 {name}；可用变量：{known}")
            old = _variable_view(symbol)
            with program_transaction(
                program,
                "Update variable",
                persist=lambda: _save_with_options(
                    program_id, preserve_search_index=True, preserve_memory_mirror=True
                ),
            ):
                if symbol.isParameter():
                    _commit_params(high)
                _update_variable(symbol, renamed, retyped)
        _bump_program_generation(program_id)
        return {
            "function": {
                "name": str(function.getName()),
                "entry_point": str(function.getEntryPoint()),
            },
            "old": old,
            "new": {
                "name": renamed or old["name"],
                "data_type": str(retyped) if retyped is not None else old["data_type"],
                "storage": old["storage"],
            },
        }

    def data_type_define(
        program_id: str, c_source: str, category: str = "/mcp"
    ) -> dict[str, list[dict[str, Any]]]:
        if not c_source.strip():
            raise ToolInputError("c_source 不得为空")
        if not category.startswith("/"):
            raise ToolInputError("category 必须以 / 开头")
        program = workspace.get(program_id).getCurrentProgram()
        with program_transaction(
            program,
            "Define data types",
            persist=lambda: _save_with_options(
                program_id,
                preserve_search_index=True,
                preserve_memory_mirror=True,
                preserve_decompilers=True,
            ),
        ):
            defined = _define_types(program, c_source, category)
        _bump_program_generation(program_id)
        return {
            "types": [
                {
                    "name": str(item.getName()),
                    "path": str(item.getPathName()),
                    "kind": _type_kind(item),
                    "size": int(item.getLength()),
                }
                for item in defined
            ]
        }

    def equate_set(
        program_id: str, address: str, operand_index: int, name: str, value: int | None = None
    ) -> dict[str, Any]:
        equate_name = _name(name)
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        resolved = _address(api, address)
        instruction = program.getListing().getInstructionAt(resolved)
        if instruction is None:
            raise ToolInputError(f"地址不是指令起点：{address}")
        if not 0 <= operand_index < int(instruction.getNumOperands()):
            raise ToolInputError(f"operand_index 超出范围 0 到 {instruction.getNumOperands() - 1}")
        if value is None:
            scalars = _operand_scalars(instruction, operand_index)
            if len(scalars) != 1:
                raise ToolInputError(
                    f"操作数 {operand_index} 含 {len(scalars)} 个标量，需显式提供 value"
                )
            value = int(scalars[0].getValue())
        table = program.getEquateTable()
        existing = table.getEquate(equate_name)
        if existing is not None and int(existing.getValue()) != value:
            raise ToolInputError(f"等价符号 {equate_name} 已存在且值为 {int(existing.getValue())}")
        previous = table.getEquate(resolved, operand_index, value)
        previous_name = str(previous.getName()) if previous is not None else None
        with program_transaction(
            program,
            "Set equate",
            persist=lambda: _save_with_options(
                program_id,
                preserve_search_index=True,
                preserve_memory_mirror=True,
                preserve_decompilers=True,
            ),
        ):
            if previous is not None and previous_name != equate_name:
                previous.removeReference(resolved, operand_index)
                if int(previous.getReferenceCount()) == 0:
                    table.removeEquate(previous_name)
            equate = existing if existing is not None else table.createEquate(equate_name, value)
            equate.addReference(resolved, operand_index)
        _bump_program_generation(program_id)
        return {
            "address": str(resolved),
            "operand_index": operand_index,
            "name": equate_name,
            "value": value,
            "previous_name": previous_name,
        }

    def memory_patch(
        program_id: str,
        address: str,
        bytes_hex: str | None = None,
        assembly: str | None = None,
    ) -> dict[str, Any]:
        if (bytes_hex is None) == (assembly is None):
            raise ToolInputError("bytes_hex 与 assembly 必须且只能提供一个")
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        start = _address(api, address)
        if bytes_hex is not None:
            try:
                data = bytes.fromhex(re.sub(r"\s+", "", bytes_hex))
            except ValueError as error:
                raise ToolInputError("bytes_hex 必须是偶数位十六进制字节") from error
        else:
            lines = [item.strip() for item in re.split(r"[;\n]", assembly or "") if item.strip()]
            if not 1 <= len(lines) <= _MAX_ASSEMBLY_LINES:
                raise ToolInputError(f"assembly 指令数必须在 1 到 {_MAX_ASSEMBLY_LINES} 之间")
            data = _assemble(program, start, lines)
        if not 1 <= len(data) <= _MAX_PATCH_BYTES:
            raise ToolInputError(f"补丁长度必须在 1 到 {_MAX_PATCH_BYTES} 字节之间")
        end = start.add(len(data) - 1)
        block = program.getMemory().getBlock(start)
        if block is None or not block.isInitialized() or not block.contains(end):
            raise ToolInputError("补丁必须完整落在同一个已初始化内存块内")
        old = unsigned_bytes(api.getBytes(start, len(data)))
        listing = program.getListing()
        get_start = getattr(block, "getStart", None)
        patch_fn = getattr(workspace, "patch_memory_mirror", None)
        invalidate_mirror_fn = getattr(workspace, "invalidate_memory_mirror", None)

        def _invalidate_mirror() -> None:
            if callable(invalidate_mirror_fn):
                try:
                    invalidate_mirror_fn(program_id)
                except Exception:
                    pass

        def _invalidate_xref_cache() -> None:
            invalidate_xref_fn = getattr(workspace, "invalidate_xref_cache", None)
            if callable(invalidate_xref_fn):
                try:
                    invalidate_xref_fn(program_id)
                    return
                except Exception:
                    pass
            from .. import xref_cache
            from .listing import _resolve_xref_cache_path

            xref_path = _resolve_xref_cache_path(workspace, program_id)
            if xref_path is not None:
                xref_cache.remove_xref_cache_file(xref_path)

        def _persist_patch() -> None:
            try:
                try:
                    workspace.save(
                        program_id,
                        preserve_search_index=True,
                        preserve_memory_mirror=True,
                    )
                except TypeError:
                    workspace.save(program_id)
            except BaseException:
                _invalidate_mirror()
                raise

            _invalidate_xref_cache()

            patched_in_place = False
            if callable(get_start) and callable(patch_fn):
                try:
                    block_start = get_start()
                    patch_offset = int(start.subtract(block_start))
                    patched_in_place = bool(
                        patch_fn(program_id, str(block_start), patch_offset, data)
                    )
                except Exception:
                    patched_in_place = False
            if not patched_in_place:
                _invalidate_mirror()

        with program_transaction(program, "Patch memory", persist=_persist_patch):
            first = listing.getCodeUnitContaining(start)
            last = listing.getCodeUnitContaining(end)
            listing.clearCodeUnits(
                first.getMinAddress() if first is not None else start,
                last.getMaxAddress() if last is not None else end,
                False,
            )
            program.getMemory().setBytes(start, data)
            redisassembled, instructions = _redisassemble(program, start, end)
        _bump_program_generation(program_id)
        return {
            "address": str(start),
            "old_bytes": old.hex(),
            "new_bytes": data.hex(),
            "redisassembled": redisassembled,
            "instructions": instructions,
        }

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
            name = _export_name(
                str(workspace.get(program_id).getCurrentProgram().getName()), format
            )
            stored = transfer.store.add_export(name, lambda stream: stream.write(text.encode()))
            return {**stored.to_json(), "objc": stats, "preview": preview(text)}
        program = workspace.get(program_id).getCurrentProgram()
        monitor = _timeout_monitor(timeout_seconds)
        if format == "gzf":
            _save_with_options(
                program_id,
                preserve_search_index=True,
                preserve_memory_mirror=True,
                preserve_decompilers=True,
                preserve_decompile_cache=True,
            )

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
                with produced.open("rb") as source:
                    shutil.copyfileobj(source, stream)

        stored = transfer.store.add_export(_export_name(str(program.getName()), format), write)
        return stored.to_json()

    patch_annotations = ToolAnnotations(
        readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=False
    )
    definitions = (
        ToolDefinition(
            "function_signature_set",
            """用 C 原型设置函数的返回类型、参数和名称。

输入输出与副作用：输入程序会话、函数内地址和如 "int checkPin(NSString *pin)" 的 C 原型，类型按程序数据类型管理器解析，未知类型报错并点名；原型里的函数名与当前名不同时一并重命名；返回入口、旧原型和新原型；在单个事务中修改并保存，失败回滚，再次调用旧原型即可撤销。

何时使用：已确认函数真实签名、希望反编译输出使用正确参数与类型时调用；仅改单个变量时改用 variable_update，只改函数名时改用 function_rename。
""",
            function_signature_set,
        ),
        ToolDefinition(
            "variable_update",
            """重命名或重新指定反编译器所显示变量的类型。

输入输出与副作用：输入程序会话、函数内地址、反编译输出中的变量名（如 local_18、param_1、uVar3）、可选新名称和可选数据类型（完整路径或 int、char * 等类型表达式，至少给一个）；返回函数及变量修改前后的名称、类型和存储位置；先反编译定位变量，再在单个事务中写回数据库并保存，失败回滚。

何时使用：已看懂某个局部变量或参数的用途后调用；要改整个函数原型时改用 function_signature_set，要定义新结构体时先用 data_type_define。
""",
            variable_update,
        ),
        ToolDefinition(
            "data_type_define",
            """解析 C 声明并写入程序数据类型管理器。

输入输出与副作用：输入程序会话、含 struct、union、enum、typedef 或函数 typedef 的 C 源码和目录路径（默认 /mcp）；已有类型可被引用，同名类型被替换；返回每个类型的名称、路径、种类和大小；解析错误以消息和行号报告；单个事务内写入并保存，失败回滚。

何时使用：需要为 Objective-C 对象、协议头或自定义结构建立类型时调用；随后用 variable_update 或 data_type_apply 应用它们。
""",
            data_type_define,
        ),
        ToolDefinition(
            "equate_set",
            """给指令操作数中的常量命名（等价符号）。

输入输出与副作用：输入程序会话、指令起点地址、操作数序号、名称和可选常量值；省略值时操作数必须恰好含一个标量；返回地址、操作数、名称、值及被替换的旧名称；在单个事务中修改并保存，失败回滚，换名再次调用即可替换。

何时使用：已识别 kSecAttrAccessible、errno、ioctl 编号等常量含义时调用；给地址或变量命名时改用 symbol_rename 或 variable_update。
""",
            equate_set,
        ),
        ToolDefinition(
            "memory_patch",
            """用字节或汇编改写已初始化内存，并重新反汇编。

输入输出与副作用：输入程序会话、起始地址，以及 bytes_hex 与 assembly 之一（assembly 可用 ; 或换行分隔多条指令，如 "mov w0,#0; ret"）；补丁必须整体落在同一个已初始化内存块内；返回旧字节、新字节、重新反汇编是否成功（redisassembled）以及重新反汇编后的指令；破坏性修改，在单个事务中清除并重建该范围的代码单元后保存，失败回滚，用返回的 old_bytes 再次调用即可还原。

何时使用：把越狱检测等分支改成 NOP 或固定返回值时调用；补丁后用 program_export 的 binary 格式取出修改后的文件，仅查看字节时改用 memory_read。
""",
            memory_patch,
            annotations=patch_annotations,
        ),
        ToolDefinition(
            "program_export",
            """把程序导出为 C 源码、C 头文件、Objective-C 类头文件、带补丁的原始二进制文件，或可下载、可恢复的 Ghidra 项目打包文件（.gzf）。

输入输出与副作用：输入程序会话、格式（c、header、binary、objc_header、gzf）和 1 到 3600 秒超时（仅作用于使用 Ghidra TaskMonitor 的 c、header、binary、gzf 格式；objc_header 直接在内存中读取 Objective-C 元数据，不使用该超时）；gzf 先保存程序，再打包成 Ghidra 打包文件（文件名为程序名加 .gzf），含分析结果、重命名、注释、类型、书签与分析档位，用 file_download_create 下载后可离线保存，之后用 file_upload_create 以 *.gzf 文件名上传并 program_open(file_id) 恢复（Ghidra 的 GzfLoader 导入，已记录的分析档位使 analyze=true 返回 already_analyzed，不重新分析）；objc_header 生成 class-dump 风格的 .h：只读 Objective-C 元数据（不修改程序、不需要等分析完成），含 @protocol（必选与可选方法）、@interface 类（父类、遵循的协议、实例变量及偏移、@property 与其特征、类方法与实例方法）与分类，方法选择子按类型编码解码成 C 声明（如 - (void)setName:(NSString *)arg1;）并在行尾注明实现地址，可选 classes（类名或 * ? 通配模式列表，作用于类、协议与分类的目标类，缺省导出全部）只导出一部分，结果额外含各项计数与开头几十行 preview，程序不是 Mach-O 时报错；c 与 header 经 Ghidra CppExporter 反编译全部函数，大程序耗时较长，超时被取消；binary 以原始文件字节叠加 memory_patch 的修改，文件名为原名加 .patched；通用（fat）Mach-O 只导出打开的那个切片，补丁会使代码签名失效，在设备上运行前需重新签名；结果写入文件存储并返回 file_id、名称、大小和 sha256，不修改程序。

何时使用：需要把反编译结果、补丁后的二进制或 iOS 应用的 Objective-C 类头文件取出时调用；要备份或迁移分析成果（避免重新分析大程序）时用 gzf；随后用 file_download_create 换取下载票据；只想在对话里浏览类与方法时改用 objc_classes，只看单个函数时改用 decompile_function。
""",
            program_export,
            contract_version=3,
            annotations=ToolAnnotations(
                readOnlyHint=False,
                destructiveHint=False,
                idempotentHint=False,
                openWorldHint=False,
            ),
        ),
    )
    for definition in definitions:
        registry.register(definition)
