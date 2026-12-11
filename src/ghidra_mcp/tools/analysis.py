"""反编译与函数图分析工具。"""

from collections.abc import Iterator
from contextlib import contextmanager
import inspect
from itertools import islice
import json
from pathlib import Path
from typing import Any

from .. import ollvm_radar, search_index
from ..decompile_cache import (
    decompile_cache_path,
    get_cached_decompile,
    put_cached_decompile,
)
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace, _parse_addr_int
from .navigation import ToolInputError


def _load_fast_listing_helper() -> Any | None:
    try:
        import jpype

        if not jpype.isJVMStarted():
            return None
        return jpype.JClass("ghidra.mcp.FastListingHelper")
    except Exception:
        return None


def _new_decompiler() -> Any:
    from ghidra.app.decompiler import DecompInterface

    return DecompInterface()


def _new_decompile_options() -> Any:
    from ghidra.app.decompiler import DecompileOptions

    return DecompileOptions()


def _function(api: Any, address: str) -> Any:
    resolved = api.toAddr(address)
    if resolved is None:
        raise ToolInputError(f"无法解析地址：{address}")
    function = api.getFunctionContaining(resolved)
    if function is None:
        raise ToolInputError(f"地址未包含在函数中：{address}")
    return function


def _configure_and_open_decompiler(
    program: Any,
    *,
    max_instructions: int | None = None,
) -> Any:
    decompiler = _new_decompiler()
    try:
        if max_instructions is not None:
            set_options = getattr(decompiler, "setOptions", None)
            if callable(set_options):
                try:
                    options = _new_decompile_options()
                except Exception:
                    options = None
                if options is not None and callable(getattr(options, "setMaxInstructions", None)):
                    options.setMaxInstructions(max_instructions)
                    set_options(options)
        if not decompiler.openProgram(program):
            raise RuntimeError(f"反编译器无法打开程序：{decompiler.getLastMessage()}")
        return decompiler
    except BaseException:
        decompiler.dispose()
        raise


_DECOMPILER_CHECKOUT_TIMEOUT_CAP_SECONDS = 30.0
_DECOMPILE_FALLBACK_MAX_INSNS = 120
_DECOMPILE_FALLBACK_HINT = (
    "反编译器遇到 OLLVM/异常指令失败，已自动降级返回反汇编清单；"
    "可调用 inspect(kind='deobfuscate', target=...) 提取控制流/跳表，"
    "或用 edit(action='apply_deobfuscation') 写回后重试反编译"
)


class _DecompileFailedError(RuntimeError):
    """Internal RuntimeError subclass marking a decompiler failure eligible for fail-soft fallback."""


def _collect_fallback_disassembly(
    program: Any,
    function: Any,
    *,
    limit: int = _DECOMPILE_FALLBACK_MAX_INSNS,
) -> list[dict[str, str]]:
    """Collect bounded disassembly [{address, text}] for fail-soft decompile fallback."""
    try:
        get_listing = getattr(program, "getListing", None)
        get_body = getattr(function, "getBody", None)
        if not callable(get_listing) or not callable(get_body):
            return []
        listing = get_listing()
        body = get_body()
        if listing is None or body is None:
            return []
        get_insns = getattr(listing, "getInstructions", None)
        if not callable(get_insns):
            return []
        raw_insns = islice(get_insns(body, True), limit)
        insns: list[dict[str, str]] = []
        for insn in raw_insns:
            get_addr = getattr(insn, "getAddress", None)
            addr_text = str(get_addr()) if callable(get_addr) else str(getattr(insn, "address", ""))
            insns.append({"address": addr_text, "text": str(insn)})
        return insns
    except Exception:
        return []


def _checkout_decompiler_bounded(
    workspace: Any,
    checkout: Any,
    program_id: str,
    max_instructions: int | None,
    timeout: float,
) -> Any | None:
    """以有界超时向工作区借出反编译器，避免过多并发反编译持读锁无限等待而饿死写者。"""
    try:
        params = inspect.signature(checkout).parameters
        accepts_timeout = "timeout" in params or any(
            p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
        )
    except (TypeError, ValueError):
        accepts_timeout = False
    if accepts_timeout:
        return checkout(program_id, max_instructions, timeout=timeout)
    if "checkout_decompiler" not in getattr(workspace, "__dict__", {}):
        pool = getattr(workspace, "_decompiler_pool", None)
        pool_checkout = getattr(pool, "checkout", None)
        resolve_id = getattr(workspace, "_resolve_open_id", None)
        if callable(pool_checkout) and callable(resolve_id):
            resolved_id = resolve_id(program_id)
            return pool_checkout(resolved_id, max_instructions, timeout=timeout)
    return checkout(program_id, max_instructions)


@contextmanager
def decompiled(
    program: Any,
    function: Any,
    timeout_seconds: int,
    *,
    max_instructions: int | None = None,
    workspace: Any = None,
    program_id: str | None = None,
) -> Iterator[Any]:
    """借出或创建反编译器并产出完成的结果；健康实例归还复用池，异常或未池化时立即释放。"""
    checkout = getattr(workspace, "checkout_decompiler", None) if workspace is not None else None
    checkin = getattr(workspace, "checkin_decompiler", None) if workspace is not None else None
    release_slot = (
        getattr(workspace, "release_decompiler_slot", None) if workspace is not None else None
    )
    pooled = program_id is not None and callable(checkout) and callable(checkin)

    slot_acquired = False
    decompiler = None
    try:
        if pooled:
            checkout_timeout = max(
                0.0, min(float(timeout_seconds), _DECOMPILER_CHECKOUT_TIMEOUT_CAP_SECONDS)
            )
            decompiler = _checkout_decompiler_bounded(
                workspace, checkout, program_id, max_instructions, checkout_timeout
            )
            slot_acquired = True
        if decompiler is None:
            decompiler = _configure_and_open_decompiler(program, max_instructions=max_instructions)
    except BaseException:
        if slot_acquired and callable(release_slot):
            release_slot(None)
        raise

    healthy = False
    try:
        try:
            results = decompiler.decompileFunction(function, timeout_seconds, None)
        except Exception as exc:
            if isinstance(exc, _DecompileFailedError):
                raise
            raise _DecompileFailedError(f"反编译失败：{exc}") from exc
        if not results.decompileCompleted():
            raise _DecompileFailedError(f"反编译失败：{decompiler.getLastMessage()}")
        yield results
        healthy = True
    finally:
        if pooled and healthy:
            if not checkin(program_id, max_instructions, decompiler):
                decompiler.dispose()
        elif slot_acquired and callable(release_slot):
            release_slot(decompiler)
        else:
            decompiler.dispose()


def _identity(function: Any) -> dict[str, str]:
    return {"name": str(function.getName()), "entry_point": str(function.getEntryPoint())}


def _check_decompile_shield(
    workspace: Any,
    program_id: str,
    function: Any,
    identity: dict[str, str],
) -> ollvm_radar.OllvmDecompileGuard | None:
    """Fast O(1)-memory pre-decompile check for giant high-CFF functions."""
    try:
        get_body = getattr(function, "getBody", None)
        body = get_body() if callable(get_body) else None
        if body is None:
            return None
        get_entry = getattr(function, "getEntryPoint", None)
        entry_obj = get_entry() if callable(get_entry) else None
        get_max = getattr(body, "getMaxAddress", None)
        max_obj = get_max() if callable(get_max) else None
        if entry_obj is None or max_obj is None:
            return None
        entry_int = ollvm_radar._coerce_addr(entry_obj)
        max_int = ollvm_radar._coerce_addr(max_obj)
        if entry_int is None or max_int is None or max_int < entry_int:
            return None
        end_int = max_int + 1
        if end_int - entry_int < 8192:
            return None

        mirror = None
        for method_name in ("get_memory_mirror", "get_existing_memory_mirror"):
            getter = getattr(workspace, method_name, None)
            if callable(getter):
                try:
                    mirror = getter(program_id)
                except Exception:
                    mirror = None
                if mirror is not None:
                    break
        if mirror is None:
            return None

        findings = ollvm_radar.scan_arm64_ollvm_functions(
            mirror,
            [(entry_int, end_int, identity["name"])],
            min_score=0,
        )
        if not findings:
            return None
        guard = ollvm_radar.should_shield_decompile(findings[0])
        return guard if guard.should_shield else None
    except Exception:
        return None


def register_analysis_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def decompile_function(
        program_id: str,
        address: str,
        timeout_seconds: int = 30,
        max_chars: int = 50_000,
        resolve_objc: bool = True,
        max_instructions: int | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        if not 1 <= timeout_seconds <= 300:
            raise ToolInputError("timeout_seconds 必须在 1 到 300 之间")
        if not 1 <= max_chars <= 200_000:
            raise ToolInputError("max_chars 必须在 1 到 200000 之间")
        if max_instructions is not None and not 1_000 <= max_instructions <= 10_000_000:
            raise ToolInputError("max_instructions 必须在 1000 到 10000000 之间")
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        resolved = api.toAddr(address)
        if resolved is None:
            raise ToolInputError(f"无法解析地址：{address}")
        function = api.getFunctionContaining(resolved)
        if function is None:
            addr_int = _parse_addr_int(address)
            if addr_int is None:
                get_offset = getattr(resolved, "getOffset", None)
                if callable(get_offset):
                    try:
                        addr_int = int(get_offset())
                    except Exception:
                        addr_int = None
            materialize_fn = getattr(workspace, "materialize_seed_function", None)
            if addr_int is not None and callable(materialize_fn):
                seed_checker = getattr(workspace, "needs_seed_materialization", None)
                if callable(seed_checker):
                    # 仅当 _decompile_requires_write_lock 已为该请求申请独占写锁时才允许就地物化，
                    # 绝不在共享读锁下修改 ProgramDB。
                    if bool(seed_checker(program_id, address)):
                        function = materialize_fn(program_id, addr_int)
                    else:
                        load_seeds = getattr(workspace, "load_seed_catalog", None)
                        catalog = load_seeds(program_id) if callable(load_seeds) else None
                        seed = (
                            catalog.lookup_enclosing(addr_int)
                            if catalog is not None
                            else None
                        )
                        if seed is not None:
                            raise ToolInputError(
                                f"地址未包含在函数中：{address}"
                                "（检测到种子函数，但当前为只读并发锁，禁止就地物化；请先使用 function_create 或重新分析）"
                            )
                else:
                    function = materialize_fn(program_id, addr_int)
            if function is None:
                raise ToolInputError(f"地址未包含在函数中：{address}")
        identity = _identity(function)
        if not force:
            shield_guard = _check_decompile_shield(workspace, program_id, function, identity)
            if shield_guard is not None:
                return {
                    **identity,
                    "c": "",
                    "truncated": False,
                    "objc_messages_resolved": False,
                    "shielded": True,
                    "decompile_guard": shield_guard.to_dict(),
                    "recommended_action": shield_guard.recommended_action,
                    "next_step_hint": (
                        f"Function {identity['name']} ({shield_guard.function_size} bytes, "
                        f"cff_score={shield_guard.cff_score}) was shielded from direct decompilation. "
                        "Run inspect(kind='deobfuscate', target=...) first, or re-call with force=True to bypass."
                    ),
                }
        # 严禁在 decompile 共享读锁下触发按需 ObjC 写库解析（避免 97.9% 写锁护航）：
        # 若程序处于 objc_messages=="pending" 且该函数尚未解析，跳过按需解析直接反编译；
        # 调用方可用 analyzer_run 或 Arm64ObjcParallelResolver 显式解析。
        messages_resolved = False
        if resolve_objc:
            objc_checker = getattr(workspace, "needs_objc_resolve", None)
            pending_objc = False
            if callable(objc_checker):
                try:
                    pending_objc = bool(objc_checker(program_id, identity["entry_point"]))
                except TypeError:
                    pending_objc = bool(objc_checker(program_id))
            if not pending_objc:
                messages_resolved = workspace.resolve_objc_messages(
                    program_id, function, timeout_seconds=timeout_seconds
                )

        search_path_fn = getattr(workspace, "search_index_path", None)
        index_path = search_path_fn(program_id) if callable(search_path_fn) else None
        decomp_db = decompile_cache_path(index_path) if isinstance(index_path, Path) else None
        gen = search_index.get_program_generation(program_id)

        def _run_decompile() -> str:
            if decomp_db is not None:
                cached_text = get_cached_decompile(
                    decomp_db,
                    entry_point=identity["entry_point"],
                    max_instructions=max_instructions,
                    objc_resolved=messages_resolved,
                    generation=gen,
                )
                if cached_text is not None:
                    return cached_text
            with decompiled(
                program,
                function,
                timeout_seconds,
                max_instructions=max_instructions,
                workspace=workspace,
                program_id=program_id,
            ) as results:
                decompiled_function = results.getDecompiledFunction()
                if decompiled_function is None:
                    raise _DecompileFailedError("反编译完成但没有生成 C 文本")
                c_text = str(decompiled_function.getC())
            if decomp_db is not None:
                put_cached_decompile(
                    decomp_db,
                    entry_point=identity["entry_point"],
                    max_instructions=max_instructions,
                    objc_resolved=messages_resolved,
                    generation=gen,
                    c_text=c_text,
                )
            return c_text

        cached_loader = getattr(workspace, "cached_artifact", None)
        try:
            if callable(cached_loader):
                cache_key = (
                    f"decompile:{identity['entry_point']}:{max_instructions}:"
                    f"{1 if messages_resolved else 0}:gen{gen}"
                )
                text = str(cached_loader(program_id, cache_key, _run_decompile))
            else:
                text = _run_decompile()
        except _DecompileFailedError as exc:
            insns = _collect_fallback_disassembly(program, function)
            if not insns:
                raise
            return {
                **identity,
                "function_name": identity["name"],
                "address": identity["entry_point"],
                "c": "",
                "code": "",
                "truncated": False,
                "objc_messages_resolved": messages_resolved,
                "decompile_status": "degraded_fallback",
                "degraded": True,
                "decompile_error": str(exc),
                "disassembly": insns,
                "instruction_count": len(insns),
                "next_step_hint": _DECOMPILE_FALLBACK_HINT,
            }
        return {
            **identity,
            "c": text[:max_chars],
            "truncated": len(text) > max_chars,
            "objc_messages_resolved": messages_resolved,
        }

    def _decompile_requires_write_lock(bound_args: dict[str, Any]) -> bool:
        program_id = bound_args.get("program_id")
        if not isinstance(program_id, str):
            return False
        address = bound_args.get("address")
        seed_checker = getattr(workspace, "needs_seed_materialization", None)
        if callable(seed_checker):
            try:
                if bool(seed_checker(program_id, address if isinstance(address, str) else None)):
                    return True
            except Exception:
                pass
        return False

    decompile_function._requires_write_lock = _decompile_requires_write_lock  # type: ignore[attr-defined]

    def call_graph(program_id: str, address: str, limit: int = 100) -> dict[str, object]:
        if not 1 <= limit <= 1000:
            raise ToolInputError("limit 必须在 1 到 1000 之间")
        api = workspace.get(program_id)
        function = _function(api, address)
        callers = list(islice(function.getCallingFunctions(None), limit + 1))
        callees = list(islice(function.getCalledFunctions(None), limit + 1))
        callers_truncated = len(callers) > limit
        callees_truncated = len(callees) > limit
        callers = sorted(callers[:limit], key=lambda item: str(item.getEntryPoint()))
        callees = sorted(callees[:limit], key=lambda item: str(item.getEntryPoint()))
        return {
            "function": _identity(function),
            "callers": [_identity(item) for item in callers],
            "callees": [_identity(item) for item in callees],
            "callers_truncated": callers_truncated,
            "callees_truncated": callees_truncated,
        }

    def control_flow_graph(program_id: str, address: str) -> dict[str, object]:
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        function = _function(api, address)
        helper = _load_fast_listing_helper()
        if helper is not None:
            payload: dict[str, Any] | None = None
            try:
                cfg_fn = getattr(helper, "exportInstructionCfgJson", None)
                if callable(cfg_fn):
                    raw = cfg_fn(program, function, 10_000)
                    if raw is not None:
                        parsed = json.loads(str(raw))
                        if isinstance(parsed, dict):
                            payload = parsed
            except Exception:
                payload = None
            if payload is not None:
                if payload.get("exceeded"):
                    raise RuntimeError("函数指令超过 10000 条，拒绝生成过大的控制流图")
                has_inferred_flow = bool(payload.get("has_inferred_flow"))
                has_computed_flow = bool(payload.get("has_computed_flow"))
                nodes = list(payload.get("nodes") or ())
                edges = list(payload.get("edges") or ())
                return {
                    "function": _identity(function),
                    "nodes": nodes,
                    "edges": edges,
                    "coverage": {
                        "scope": "ghidra_function_body",
                        "defined_instructions": int(
                            payload.get("defined_instructions", len(nodes))
                        ),
                    },
                    "incomplete": True,
                    "incomplete_reasons": [
                        "ghidra_function_body_only",
                        *(
                            ["non_default_flow_targets_are_inferred"]
                            if has_inferred_flow
                            else []
                        ),
                        *(
                            ["computed_flow_targets_are_inferred"]
                            if has_computed_flow
                            else []
                        ),
                    ],
                }
        instructions = list(
            islice(
                program.getListing().getInstructions(function.getBody(), True),
                10_001,
            )
        )
        if len(instructions) > 10_000:
            raise RuntimeError("函数指令超过 10000 条，拒绝生成过大的控制流图")
        nodes = [str(instruction.getAddress()) for instruction in instructions]
        node_addresses = set(nodes)
        edges: list[dict[str, str]] = []
        has_computed_flow = False
        has_inferred_flow = False
        for instruction in instructions:
            source = str(instruction.getAddress())
            fallthrough = instruction.getFallThrough()
            if fallthrough is not None and str(fallthrough) in node_addresses:
                edges.append(
                    {
                        "from": source,
                        "to": str(fallthrough),
                        "kind": "fallthrough",
                        "provenance": "instruction_fallthrough",
                        "confidence": "high",
                    }
                )
            default_flows = {str(target) for target in instruction.getDefaultFlows() or ()}
            flow_type = instruction.getFlowType()
            if flow_type.isCall():
                continue
            computed = bool(flow_type.isComputed())
            has_computed_flow = has_computed_flow or computed
            for target in instruction.getFlows() or ():
                target_text = str(target)
                if target_text not in node_addresses:
                    continue
                inferred = target_text not in default_flows
                has_inferred_flow = has_inferred_flow or inferred
                edges.append(
                    {
                        "from": source,
                        "to": target_text,
                        "kind": (
                            "computed_flow"
                            if inferred and computed
                            else "inferred_flow"
                            if inferred
                            else "direct_flow"
                        ),
                        "provenance": (
                            "ghidra_non_default_flow" if inferred else "instruction_default_flow"
                        ),
                        "confidence": "inferred" if inferred else "high",
                    }
                )
        return {
            "function": _identity(function),
            "nodes": nodes,
            "edges": edges,
            "coverage": {
                "scope": "ghidra_function_body",
                "defined_instructions": len(instructions),
            },
            "incomplete": True,
            "incomplete_reasons": [
                "ghidra_function_body_only",
                *(["non_default_flow_targets_are_inferred"] if has_inferred_flow else []),
                *(["computed_flow_targets_are_inferred"] if has_computed_flow else []),
            ],
        }

    definitions = (
        ToolDefinition(
            "decompile_function",
            """将包含指定地址的函数反编译为 C 风格文本。

输入输出与副作用：输入程序会话、函数内地址、1 到 300 秒超时、文本字符上限、可选 resolve_objc（默认 true）与可选 max_instructions（1000 到 10000000，提高超大函数的反编译器指令上限）；返回函数身份、受限 C 文本、截断标记，以及 objc_messages_resolved（该函数的 Objective-C 消息是否已解析为 类::选择子 形式）；以 fast 档位分析且含 Objective-C 的程序，首次反编译某函数前默认会对其函数体运行 Objective-C Message Analyzer（每个函数仅一次，在事务内完成并持久化；超大二进制传 resolve_objc=false 可直接跳过，若首次按需解析超时则该会话后续自动熔断跳过以免反复等待）；除此之外只读并在调用后释放反编译器。

何时使用：理解函数高层语义时调用；核对具体机器指令时改用 instructions_list。
""",
            decompile_function,
            contract_version=2,
        ),
        ToolDefinition(
            "call_graph",
            """读取函数的一跳调用者与被调用者。

输入输出与副作用：输入程序会话、函数内地址和每个方向的结果上限；返回目标函数、受限调用者/被调用者及截断标记；只读。

何时使用：定位调用关系和影响范围时调用；分析函数内部跳转结构时改用 control_flow_graph。
""",
            call_graph,
        ),
        ToolDefinition(
            "control_flow_graph",
            """构建函数的指令级控制流边集合。

输入输出与副作用：输入程序会话和函数内地址；返回函数体内已定义指令、带来源/置信度的边、覆盖范围与不完整状态；只读，拒绝超过 10000 条指令的图。

何时使用：分析分支、循环或混淆控制流时调用；跨函数调用关系应改用 call_graph。
""",
            control_flow_graph,
            contract_version=2,
        ),
    )
    for definition in definitions:
        registry.register(definition)
