"""函数、符号和注释的事务写工具。"""

from typing import Any

from .. import search_index
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from ..transaction import program_transaction
from .navigation import ToolInputError


def _user_defined_source() -> Any:
    from ghidra.program.model.symbol import SourceType

    return SourceType.USER_DEFINED


def _comment_type(value: str) -> Any:
    from ghidra.program.model.listing import CommentType

    try:
        return getattr(CommentType, value.upper())
    except AttributeError as error:
        raise ToolInputError("kind 必须是 eol、pre、post、plate 或 repeatable") from error


def _address_set(start: Any, end: Any) -> Any:
    from ghidra.program.model.address import AddressSet

    return AddressSet(start, end)


def _body_ranges(body: Any) -> list[dict[str, str]]:
    return [
        {"start": str(address_range.getMinAddress()), "end": str(address_range.getMaxAddress())}
        for address_range in body.getAddressRanges()
    ]


def _address(api: Any, value: str) -> Any:
    address = api.toAddr(value)
    if address is None:
        raise ToolInputError(f"无法解析地址：{value}")
    return address


def _name(value: str) -> str:
    name = value.strip()
    if not name:
        raise ToolInputError("name 不得为空")
    return name


def _bump_program_generation(program_id: str) -> None:
    getattr(search_index, "bump_program_generation", lambda _pid: None)(program_id)


def _address_offset(resolved: Any) -> int | None:
    get_offset = getattr(resolved, "getOffset", None)
    if callable(get_offset):
        return int(get_offset())
    text = str(resolved).strip()
    if ":" in text:
        text = text.rsplit(":", 1)[-1]
    try:
        return int(text, 16)
    except ValueError:
        return None


def _validate_function_create_target(program: Any, resolved: Any, address: str) -> None:
    """校验 function_create 目标地址位于已初始化可执行段且满足架构指令对齐。"""

    get_memory = getattr(program, "getMemory", None)
    if callable(get_memory):
        memory = get_memory()
        get_block = getattr(memory, "getBlock", None)
        if callable(get_block):
            block = get_block(resolved)
            if block is None:
                raise ToolInputError(f"地址不在任何已映射内存段中，不能创建函数：{address}")
            is_init_fn = getattr(block, "isInitialized", None)
            is_exec_fn = getattr(block, "isExecute", None)
            is_init = bool(is_init_fn()) if callable(is_init_fn) else True
            is_exec = bool(is_exec_fn()) if callable(is_exec_fn) else True
            if not is_init or not is_exec:
                get_name = getattr(block, "getName", None)
                name = str(get_name()) if callable(get_name) else "<unknown>"
                is_read_fn = getattr(block, "isRead", None)
                is_write_fn = getattr(block, "isWrite", None)
                r = "r" if (callable(is_read_fn) and is_read_fn()) else "-"
                w = "w" if (callable(is_write_fn) and is_write_fn()) else "-"
                x = "x" if is_exec else "-"
                init_label = "已初始化" if is_init else "未初始化"
                reason = f"rwx={r}{w}{x}，{init_label}"
                raise ToolInputError(
                    f"地址位于非可执行/未初始化段 {name}（{reason}），"
                    f"不能创建函数：{address}"
                )

    get_language = getattr(program, "getLanguage", None)
    if callable(get_language):
        language = get_language()
        get_align = getattr(language, "getInstructionAlignment", None)
        if callable(get_align):
            alignment = int(get_align())
            if alignment > 1:
                offset = _address_offset(resolved)
                if offset is not None and offset % alignment != 0:
                    reason = f"需要 {alignment} 字节对齐，当前偏移 0x{offset:x}"
                    raise ToolInputError(
                        f"地址未按指令对齐（{reason}），"
                        f"不能创建函数：{address}"
                    )


def register_write_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def function_rename(program_id: str, address: str, name: str) -> dict[str, str]:
        api = workspace.get(program_id)
        resolved = _address(api, address)
        function = api.getFunctionContaining(resolved)
        if function is None:
            raise ToolInputError(f"地址未包含在函数中：{address}")
        program = api.getCurrentProgram()
        old_name = str(function.getName())
        new_name = _name(name)
        entry_point = str(function.getEntryPoint())
        save_rename = getattr(workspace, "save_after_rename", None)

        def _persist_fn_rename() -> None:
            if callable(save_rename):
                save_rename(
                    program_id,
                    address=entry_point,
                    old_name=old_name,
                    new_name=new_name,
                    is_function=True,
                )
            else:
                workspace.save(program_id)

        with program_transaction(program, "Rename function", persist=_persist_fn_rename):
            function.setName(new_name, _user_defined_source())
        _bump_program_generation(program_id)
        return {
            "entry_point": entry_point,
            "old_name": old_name,
            "name": new_name,
        }

    def symbol_rename(program_id: str, address: str, name: str) -> dict[str, str]:
        api = workspace.get(program_id)
        resolved = _address(api, address)
        program = api.getCurrentProgram()
        symbol = program.getSymbolTable().getPrimarySymbol(resolved)
        if symbol is None:
            raise ToolInputError(f"地址没有主符号：{address}")
        old_name = str(symbol.getName())
        new_name = _name(name)
        sym_addr = str(symbol.getAddress())
        save_rename = getattr(workspace, "save_after_rename", None)

        def _persist_sym_rename() -> None:
            if callable(save_rename):
                save_rename(
                    program_id,
                    address=sym_addr,
                    old_name=old_name,
                    new_name=new_name,
                    is_function=False,
                )
            else:
                workspace.save(program_id)

        with program_transaction(program, "Rename symbol", persist=_persist_sym_rename):
            symbol.setName(new_name, _user_defined_source())
        _bump_program_generation(program_id)
        return {
            "address": sym_addr,
            "old_name": old_name,
            "name": new_name,
        }

    def comment_set(
        program_id: str, address: str, kind: str, text: str | None
    ) -> dict[str, str | None]:
        api = workspace.get(program_id)
        resolved = _address(api, address)
        program = api.getCurrentProgram()
        normalized_kind = kind.lower()
        comment_type = _comment_type(normalized_kind)
        def _persist_comment() -> None:
            try:
                workspace.save(
                    program_id,
                    preserve_search_index=True,
                    preserve_memory_mirror=True,
                    preserve_decompilers=True,
                )
            except TypeError:
                workspace.save(program_id)

        with program_transaction(program, "Set comment", persist=_persist_comment):
            program.getListing().setComment(resolved, comment_type, text)
        _bump_program_generation(program_id)
        return {"address": str(resolved), "kind": normalized_kind, "text": text}

    def function_create(program_id: str, address: str, name: str) -> dict[str, str]:
        api = workspace.get(program_id)
        resolved = _address(api, address)
        if api.getFunctionAt(resolved) is not None:
            raise ToolInputError(f"地址已有函数：{address}")
        get_containing = getattr(api, "getFunctionContaining", None)
        if callable(get_containing) and get_containing(resolved) is not None:
            raise ToolInputError(f"地址位于已有函数内部，不能创建重叠函数：{address}")
        program = api.getCurrentProgram()
        _validate_function_create_target(program, resolved, address)
        new_name = _name(name)
        created_meta: dict[str, Any] = {}

        def _persist_fn_create() -> None:
            index_synced = True
            path_fn = getattr(workspace, "search_index_path", None)
            lock_fn = getattr(workspace, "search_index_lock", None)
            db_path = path_fn(program_id) if callable(path_fn) else None
            if db_path is not None and db_path.is_file() and created_meta:
                if callable(lock_fn):
                    with lock_fn(program_id):
                        index_synced = search_index.insert_function(
                            db_path,
                            created_meta["entry_point"],
                            created_meta["name"],
                            signature=created_meta["signature"],
                            external=created_meta["external"],
                            thunk=created_meta["thunk"],
                        )
                else:
                    index_synced = search_index.insert_function(
                        db_path,
                        created_meta["entry_point"],
                        created_meta["name"],
                        signature=created_meta["signature"],
                        external=created_meta["external"],
                        thunk=created_meta["thunk"],
                    )
            try:
                workspace.save(
                    program_id,
                    preserve_search_index=index_synced,
                    preserve_memory_mirror=True,
                )
            except TypeError:
                workspace.save(program_id)

        with program_transaction(program, "Create function", persist=_persist_fn_create):
            function = api.createFunction(resolved, new_name)
            if function is None:
                get_insn = getattr(api, "getInstructionAt", None)
                disassemble = getattr(api, "disassemble", None)
                if callable(disassemble) and (
                    not callable(get_insn) or get_insn(resolved) is None
                ):
                    disassemble(resolved)
                    function = api.createFunction(resolved, new_name)
            if function is None:
                raise RuntimeError(f"Ghidra 未能在 {address} 创建函数")
            proto_fn = getattr(function, "getPrototypeString", None)
            if callable(proto_fn):
                try:
                    sig = str(proto_fn(False, False) or "")
                except Exception:
                    sig = ""
            else:
                get_sig = getattr(function, "getSignature", None)
                sig = str(get_sig()) if callable(get_sig) else ""
            is_ext = getattr(function, "isExternal", None)
            is_thunk = getattr(function, "isThunk", None)
            created_meta.update(
                {
                    "entry_point": str(function.getEntryPoint()),
                    "name": str(function.getName()),
                    "signature": sig,
                    "external": bool(is_ext()) if callable(is_ext) else False,
                    "thunk": bool(is_thunk()) if callable(is_thunk) else False,
                }
            )
        _bump_program_generation(program_id)
        return {"name": str(function.getName()), "entry_point": str(function.getEntryPoint())}

    def function_delete(program_id: str, address: str) -> dict[str, str]:
        api = workspace.get(program_id)
        resolved = _address(api, address)
        function = api.getFunctionAt(resolved)
        if function is None:
            raise ToolInputError(f"地址不是函数入口：{address}")
        entry_point = str(function.getEntryPoint())
        program = api.getCurrentProgram()

        def _persist_fn_delete() -> None:
            index_synced = True
            path_fn = getattr(workspace, "search_index_path", None)
            lock_fn = getattr(workspace, "search_index_lock", None)
            db_path = path_fn(program_id) if callable(path_fn) else None
            if db_path is not None and db_path.is_file():
                if callable(lock_fn):
                    with lock_fn(program_id):
                        index_synced = search_index.delete_function(db_path, entry_point)
                else:
                    index_synced = search_index.delete_function(db_path, entry_point)
            try:
                workspace.save(
                    program_id,
                    preserve_search_index=index_synced,
                    preserve_memory_mirror=True,
                )
            except TypeError:
                workspace.save(program_id)

        with program_transaction(program, "Delete function", persist=_persist_fn_delete):
            api.removeFunction(function)
        _bump_program_generation(program_id)
        return {"deleted": entry_point}

    def function_body_add(
        program_id: str, entry_point: str, start: str, end: str
    ) -> dict[str, object]:
        api = workspace.get(program_id)
        resolved_entry = _address(api, entry_point)
        resolved_start = _address(api, start)
        resolved_end = _address(api, end)
        if resolved_start.compareTo(resolved_end) > 0:
            raise ToolInputError("start 不得大于 end")
        function = api.getFunctionAt(resolved_entry)
        if function is None:
            raise ToolInputError(f"地址不是函数入口：{entry_point}")
        previous_body = function.getBody()
        previous_ranges = _body_ranges(previous_body)
        new_body = previous_body.union(_address_set(resolved_start, resolved_end))
        program = api.getCurrentProgram()
        def _persist_fn_body_add() -> None:
            try:
                workspace.save(
                    program_id, preserve_search_index=True, preserve_memory_mirror=True
                )
            except TypeError:
                workspace.save(program_id)

        with program_transaction(
            program, "Add function body range", persist=_persist_fn_body_add
        ):
            function.setBody(new_body)
        _bump_program_generation(program_id)
        return {
            "entry_point": str(function.getEntryPoint()),
            "added_range": {"start": str(resolved_start), "end": str(resolved_end)},
            "previous_body_ranges": previous_ranges,
            "body_ranges": _body_ranges(function.getBody()),
        }

    definitions = (
        ToolDefinition(
            "function_rename",
            """重命名包含指定地址的函数。

输入输出与副作用：输入程序会话、函数内地址和新名称；返回入口与新旧名称；在单个 Ghidra 事务中修改并在失败时回滚。

何时使用：已确认函数语义后赋予稳定名称；只需改非函数标签时改用 symbol_rename。
""",
            function_rename,
        ),
        ToolDefinition(
            "symbol_rename",
            """重命名指定地址的主符号。

输入输出与副作用：输入程序会话、符号地址和新名称；返回地址与新旧名称；在单个事务中修改并在失败时回滚。

何时使用：修改标签、数据或外部符号名称；目标是函数语义名称时优先使用 function_rename。
""",
            symbol_rename,
        ),
        ToolDefinition(
            "comment_set",
            """设置或删除指定地址的一类注释。

输入输出与副作用：输入程序会话、地址、注释类型和文本；返回写入内容，text 为 null 时删除；事务失败自动回滚。

何时使用：保存可验证分析结论；重命名实体时改用 function_rename 或 symbol_rename。
""",
            comment_set,
        ),
        ToolDefinition(
            "function_create",
            """在尚无函数的入口地址创建命名函数。

输入输出与副作用：输入程序会话、入口地址和名称；返回新函数名称与入口；事务失败自动回滚。

何时使用：分析遗漏但已确认代码入口时调用；入口已有函数时改用 function_rename。
""",
            function_create,
        ),
        ToolDefinition(
            "function_delete",
            """删除入口地址精确匹配的函数定义。

输入输出与副作用：输入程序会话和函数入口；返回删除的入口；事务失败自动回滚，不删除底层字节。

何时使用：确认函数定义错误或误识别时调用；仅需改名时不要删除，改用 function_rename。
""",
            function_delete,
        ),
        ToolDefinition(
            "function_body_add",
            """向入口地址精确匹配的函数体添加一个已确认的地址范围。

输入输出与副作用：输入程序会话、函数入口和闭区间起止地址；返回新增范围及修改前后的完整函数体范围；在单个事务中修改并保存，范围与其他函数重叠时由 Ghidra 拒绝并回滚。

何时使用：已用控制流证据确认 detached continuation 属于目标函数时调用；归属尚不确定时先用 function_get，不得凭邻近地址猜测。
""",
            function_body_add,
        ),
    )
    for definition in definitions:
        registry.register(definition)
