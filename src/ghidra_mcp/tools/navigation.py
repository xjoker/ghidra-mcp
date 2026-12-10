"""内存与函数的只读导航工具。"""

from itertools import islice
from typing import Any

from .. import memory_cache
from ..analysis_jobs import ProgramBusyError
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from ..search_index import (
    ensure_search_index,
    existing_ready_index,
    query_functions,
)


class ToolInputError(ValueError):
    """工具输入不能解析或超出公开边界。"""


def unsigned_bytes(data: Any) -> bytes:
    """把 Java byte[]（支持 buffer protocol）或整数序列零循环转为无符号 bytes。"""

    if isinstance(data, bytes):
        return data
    if isinstance(data, bytearray):
        return bytes(data)
    try:
        return memoryview(data).cast("B").tobytes()
    except TypeError:
        return bytes((int(value) & 0xFF) for value in data)


def _address(api: Any, value: str) -> Any:
    address = api.toAddr(value)
    if address is None:
        raise ToolInputError(f"无法解析地址：{value}")
    return address


def _assert_not_busy_for_fallback(workspace: Any, program_id: str) -> None:
    """在镜像无法满足读取、准备回退到 Ghidra API 前，确保程序未处于后台分析忙碌状态。"""

    ensure_idle = getattr(workspace, "ensure_idle", None)
    if callable(ensure_idle):
        ensure_idle(program_id)
    for attr in ("is_analyzing", "is_program_busy"):
        checker = getattr(workspace, attr, None)
        if callable(checker) and checker(program_id):
            raise ProgramBusyError(
                "program_busy：程序正在分析中，所请求内存范围不在 mmap 镜像内，禁止无锁回退到 Ghidra"
            )


def _function_json(function: Any) -> dict[str, object]:
    return {
        "name": str(function.getName()),
        "entry_point": str(function.getEntryPoint()),
        "signature": str(function.getSignature()),
        "external": bool(function.isExternal()),
        "thunk": bool(function.isThunk()),
    }


def register_navigation_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def memory_blocks_list(program_id: str) -> list[dict[str, object]]:
        memory = workspace.get(program_id).getCurrentProgram().getMemory()
        return [
            {
                "name": str(block.getName()),
                "start": str(block.getStart()),
                "end": str(block.getEnd()),
                "size": int(block.getSize()),
                "read": bool(block.isRead()),
                "write": bool(block.isWrite()),
                "execute": bool(block.isExecute()),
                "initialized": bool(block.isInitialized()),
            }
            for block in memory.getBlocks()
        ]

    def memory_read(
        program_id: str,
        address: str,
        length: int,
        interpret: bool = False,
        unit_size: int = 8,
        byte_order: str = "little",
    ) -> dict[str, object]:
        if not 1 <= length <= 1_048_576:
            raise ToolInputError("length 必须在 1 到 1048576 之间")
        if unit_size not in {1, 2, 4, 8}:
            raise ToolInputError("unit_size 必须是 1、2、4 或 8")
        if byte_order not in {"little", "big"}:
            raise ToolInputError("byte_order 必须是 little 或 big")
        if interpret and length > 4096:
            raise ToolInputError("解释型 memory_read 的 length 不得超过 4096")
        existing_mirror_fn = getattr(workspace, "get_existing_memory_mirror", None)
        mirror = existing_mirror_fn(program_id) if callable(existing_mirror_fn) else None
        resolved_text: str
        data: bytes
        mirrored = (
            memory_cache.read_bytes_from_mirror(mirror, address, length)
            if mirror is not None
            else None
        )
        if mirrored is not None:
            resolved_text, data = mirrored
        else:
            _assert_not_busy_for_fallback(workspace, program_id)
            api = workspace.get(program_id)
            resolved = _address(api, address)
            resolved_text = str(resolved)
            data = unsigned_bytes(api.getBytes(resolved, length))
        result: dict[str, object] = {
            "address": resolved_text,
            "length": len(data),
            "hex": data.hex(),
        }
        if not interpret:
            return result
        complete_length = len(data) - (len(data) % unit_size)
        result.update(
            {
                "ascii": "".join(chr(value) if 32 <= value < 127 else "." for value in data),
                "unit_size": unit_size,
                "byte_order": byte_order,
                "unsigned_values": [
                    int.from_bytes(data[offset : offset + unit_size], byte_order)
                    for offset in range(0, complete_length, unit_size)
                ],
                "trailing_hex": data[complete_length:].hex(),
            }
        )
        return result

    def _memory_read_can_bypass_busy(bound_args: dict[str, Any]) -> bool:
        pid = bound_args.get("program_id")
        checker = getattr(workspace, "has_existing_memory_mirror", None)
        if not (isinstance(pid, str) and callable(checker) and bool(checker(pid))):
            return False
        existing_mirror_fn = getattr(workspace, "get_existing_memory_mirror", None)
        if not callable(existing_mirror_fn):
            return True
        mirror = existing_mirror_fn(pid)
        if mirror is None:
            return False
        address = bound_args.get("address")
        length = bound_args.get("length")
        if not isinstance(address, str) or not isinstance(length, int):
            return False
        if not 1 <= length <= 1_048_576:
            return False
        return memory_cache.read_bytes_from_mirror(mirror, address, length) is not None

    memory_read._can_bypass_program_busy = _memory_read_can_bypass_busy  # type: ignore[attr-defined]

    def _load_seed_catalog(program_id: str) -> Any | None:
        loader = getattr(workspace, "load_seed_catalog", None)
        if not callable(loader):
            return None
        try:
            return loader(program_id)
        except Exception:
            return None

    def _is_program_busy(program_id: str) -> bool:
        for attr in ("is_analyzing", "is_program_busy"):
            checker = getattr(workspace, attr, None)
            if callable(checker) and checker(program_id):
                return True
        return False

    def functions_list(
        program_id: str,
        offset: int = 0,
        limit: int = 100,
        contains: str | None = None,
    ) -> list[dict[str, object]] | dict[str, object]:
        if offset < 0:
            raise ToolInputError("offset 不得小于 0")
        if not 1 <= limit <= 1000:
            raise ToolInputError("limit 必须在 1 到 1000 之间")

        db_path = existing_ready_index(workspace, program_id, domain="functions")
        if db_path is None:
            from ..server import in_busy_bypass

            if in_busy_bypass() or _is_program_busy(program_id):
                catalog = _load_seed_catalog(program_id)
                if catalog is not None:
                    seed_items, total = catalog.query(
                        pattern=contains, offset=offset, limit=limit
                    )
                    return {
                        "functions": [
                            {
                                "name": fn.name or f"sub_{fn.entry:x}",
                                "address": f"0x{fn.entry:x}",
                                "size": (fn.end - fn.entry) if fn.end is not None else None,
                                "signature": "",
                                "source": fn.source,
                            }
                            for fn in seed_items
                        ],
                        "total": total,
                        "source": "seed_catalog",
                        "approximate": True,
                    }
                return []
            db_path = ensure_search_index(workspace, program_id, domain="functions")
        if db_path is not None:
            rows = query_functions(db_path, offset=offset, limit=limit, contains=contains)
            missing_sig = [row for row in rows if not row.get("signature")]
            if missing_sig:
                from ..server import in_busy_bypass

                if in_busy_bypass():
                    for row in missing_sig:
                        row["signature"] = ""
                else:
                    try:
                        api = workspace.get(program_id)
                        manager = api.getCurrentProgram().getFunctionManager()
                        for row in missing_sig:
                            addr = api.toAddr(str(row["entry_point"]))
                            fn = manager.getFunctionAt(addr) if addr is not None else None
                            row["signature"] = (
                                str(fn.getSignature()) if fn is not None else f"undefined {row['name']}()"
                            )
                    except Exception:
                        for row in missing_sig:
                            row["signature"] = f"undefined {row['name']}()"
            return rows

        def _scan_all() -> tuple[tuple[str, dict[str, object]], ...]:
            program = workspace.get(program_id).getCurrentProgram()
            rows: list[tuple[str, dict[str, object]]] = []
            for function in program.getFunctionManager().getFunctions(True):
                row = _function_json(function)
                rows.append((str(row["name"]), row))
            return tuple(rows)

        cached_loader = getattr(workspace, "cached_artifact", None)
        if callable(cached_loader):
            entries = cached_loader(program_id, "functions_index", _scan_all)
            if contains is None:
                return [row for _, row in entries[offset : offset + limit]]
            matched = (row for name, row in entries if contains in name)
            return list(islice(matched, offset, offset + limit))

        program = workspace.get(program_id).getCurrentProgram()
        functions = program.getFunctionManager().getFunctions(True)
        if contains is not None:
            functions = (fn for fn in functions if contains in str(fn.getName()))
        return [_function_json(function) for function in islice(functions, offset, offset + limit)]

    def _functions_list_can_bypass_busy(bound_args: dict[str, Any]) -> bool:
        pid = bound_args.get("program_id")
        if not isinstance(pid, str):
            return False
        if existing_ready_index(workspace, pid, domain="functions") is not None:
            return True
        return _load_seed_catalog(pid) is not None

    functions_list._can_bypass_program_busy = _functions_list_can_bypass_busy  # type: ignore[attr-defined]

    def function_get(program_id: str, address: str) -> dict[str, object]:
        api = workspace.get(program_id)
        resolved = _address(api, address)
        function = api.getFunctionContaining(resolved)
        if function is None:
            return {
                "requested_address": str(resolved),
                "resolution": "unassigned",
                "function": None,
                "reason": "address_not_in_ghidra_function_body",
            }
        return {
            "requested_address": str(resolved),
            "resolution": "contained",
            "function": _function_json(function),
            "reason": None,
        }

    definitions = (
        ToolDefinition(
            "memory_blocks_list",
            """列出程序的全部内存块及访问属性。

输入输出与副作用：输入程序会话标识；返回块名、地址范围、大小和读写执行属性；只读。

何时使用：判断代码与数据布局或选择读取范围时调用；读取实际字节时改用 memory_read。
""",
            memory_blocks_list,
        ),
        ToolDefinition(
            "memory_read",
            """从程序内存读取有界字节序列。

输入输出与副作用：输入程序会话标识、地址和长度；默认返回十六进制字节；可选解释最多 4096 字节为 ASCII 和指定字节序的 1/2/4/8 字节无符号值；只读，原始读取最多 1 MiB。

何时使用：需要原始字节、字符串线索、整数或指针候选时调用；只需查看内存布局时改用 memory_blocks_list，机器指令用 instructions_list。
""",
            memory_read,
        ),
        ToolDefinition(
            "functions_list",
            """按地址顺序分页列出已定义函数，并可按名称片段过滤。

输入输出与副作用：输入程序会话标识、偏移、数量和可选名称片段；返回名称、入口、签名及外部或 thunk 属性；只读。

何时使用：浏览函数集合或寻找候选目标时调用；已知函数内地址并需单项详情时改用 function_get；若候选函数过多需要按逆向目标快速排序且服务端启用了分诊插件，可配合 triage_rank_functions。
""",
            functions_list,
        ),
        ToolDefinition(
            "function_get",
            """读取包含指定地址的函数详情。

输入输出与副作用：输入程序会话标识和地址；返回 contained 或 unassigned 解析状态，命中时包含函数详情，未命中时明确说明地址不在 Ghidra Function body；只读。

何时使用：已知地址并需要所属函数时调用；需要遍历或分页发现函数时改用 functions_list。
            """,
            function_get,
            contract_version=2,
        ),
    )
    for definition in definitions:
        registry.register(definition)
