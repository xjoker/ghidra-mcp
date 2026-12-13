"""全生命周期 MCP Prompts：引导 AI 客户端高效使用 8 工具门面、ghidra_exec 与按需插件引擎。"""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP


def register_prompts(
    app: FastMCP,
    *,
    triage_enabled: bool = False,
    unidbg_enabled: bool = False,
    jadx_enabled: bool = False,
    symexec_enabled: bool = False,
) -> None:
    """在 FastMCP 上注册全生命周期逆向工程 Prompt（按需拉取，不占 tools/list 上下文）。"""

    triage_note = (
        "（当前已启用 `triage` 零输出 Token 研判引擎，可直接用于候选排序、多头分类与补丁分诊）"
        if triage_enabled
        else "（当前未启用 `triage` 插件；批量筛选与并发反编译请改用 `ghidra_exec` 脚本）"
    )

    @app.prompt(
        name="quick_triage",
        description="快速完成未知二进制画像、安全扫描、候选排序与核心入口精读定位。",
    )
    def quick_triage(
        program_id: str,
        goal: str = "安全审计与核心业务逻辑定位",
    ) -> str:
        triage_step = (
            f"1. 调用 `workspace(action='info', program_id='{program_id}')` 与 `inspect(program_id='{program_id}', kind='security_scan')` 获取概览与安全线索；\n"
            f"2. 调用 `search(program_id='{program_id}', kind='objc_classes' 或 'strings'/'functions')` 定位候选；\n"
            f"3. 候选 > 10 时在 `ghidra_exec` 内调 `triage.filter('{goal}', program_id='{program_id}', addresses=addrs[:50])` 锁定 Top 5；\n"
            if triage_enabled
            else (
                f"1. 调用 `workspace(action='info', program_id='{program_id}')` 与 `inspect(program_id='{program_id}', kind='security_scan')` 获取概览与安全线索；\n"
                f"2. 调用 `search(program_id='{program_id}', kind='objc_classes' 或 'strings'/'functions')` 定位候选（候选 > 10 时用 `ghidra_exec` 一次脚本筛选）；\n"
            )
        )
        jadx_step = (
            f"3b. 若目标是 Android APK/ELF（`.so`），可直接传入 `program_id='{program_id}'` 调用 "
            "`analyze(engine='jadx', action='jni_bridge', program_id=...)` 或 `analyze(engine='jadx', action='info', program_id=..., args={'kind': 'apk'})` "
            "自动回溯父 APK 并联动 Java 层与 Native 层（切勿调用本地 jadx CLI）；\n"
            if jadx_enabled
            else ""
        )
        return (
            f"请对 `program_id={program_id}` 按以下高效流程完成逆向分诊（目标：{goal}）{triage_note}：\n"
            f"{triage_step}"
            f"{jadx_step}"
            f"4. 严守 10 候选法则：切勿串行反编译超过 10 个函数；仅对 Top 5 高分入口调用 "
            f"`decompile(program_id='{program_id}', address=..., focus='{goal}')` 精读并结合 "
            f"`inspect(program_id='{program_id}', kind='call_graph', target=...)` 追踪上下游；\n"
            "5. 输出结论时给出精确地址、函数名、关键证据与后续建议。"
        )

    @app.prompt(
        name="architecture_radar",
        description="快速绘制大型二进制的模块边界、一方核心 vs 三方 SDK 分布与关键入口雷达图。",
    )
    def architecture_radar(program_id: str) -> str:
        cluster_step = (
            f"2. 用 `search(program_id='{program_id}', kind='objc_classes' / 'swift_types' / 'jni_natives', focus='区分一方核心业务与三方 SDK 模块')` "
            f"或 `inspect(kind='triage', args={{'action': 'evaluate', 'preset': 'module_clustering', ...}})` 对符号做一方/三方与业务域全景聚类；\n"
            if triage_enabled
            else (
                "2. 用 `ghidra_exec` 一次拉取 `objc_classes` / `swift_types` / `jni_natives` / `imports_exports_list`，"
                "按前缀与库名聚类区分一方核心模块与三方 SDK；\n"
            )
        )
        return (
            f"请为 `program_id={program_id}` 构建架构雷达图{triage_note}：\n"
            f"1. 调用 `workspace(action='info', program_id='{program_id}')` 与 `inspect(program_id='{program_id}', kind='macho' 或 'elf')` 确认平台、架构、依赖库与保护特性；\n"
            f"{cluster_step}"
            f"3. 用 `search(program_id='{program_id}', kind='imports_exports', args={{'kind': 'libraries'}})` 与 `inspect(program_id='{program_id}', kind='imports_resolve')` 梳理跨库边界；\n"
            "4. 汇总：核心业务域清单、三方 SDK 清单、跨组件/JNI/框架调用边界，以及最值得深入审计的 5 个核心入口地址。"
        )

    @app.prompt(
        name="protocol_crypto_hunt",
        description="围绕指定线索（URL/Header/算法常量/错误码）端到端定位协议封包、请求签名与加解密实现。",
    )
    def protocol_crypto_hunt(program_id: str, clue: str) -> str:
        triage_step = (
            f"3. 若命中候选 > 10，用 `inspect(program_id='{program_id}', kind='triage', args={{'action': 'evaluate', 'preset': 'algo_protocol_id', 'decompile_addresses': [...]}})` "
            "或 `ghidra_exec` 并发筛选真正的算法/签名核心；\n"
            if triage_enabled
            else (
                "3. 若命中候选 > 10，用 `ghidra_exec` 结合 `parallel(ghidra.decompile_function, ...)` "
                "在服务端一次过滤出真正处理协议/加解密的核心函数；\n"
            )
        )
        return (
            f"请在 `program_id={program_id}` 中围绕线索 `{clue}` 追踪协议与加解密实现{triage_note}：\n"
            f"1. 并行执行 `search(program_id='{program_id}', kind='strings', query='{clue}', focus='协议封包与加解密')` "
            f"与 `inspect(program_id='{program_id}', kind='security_scan', categories=['crypto_constants', 'weak_crypto', 'network_endpoints', 'secrets'])`；\n"
            f"2. 对命中的字符串/常量地址调用 `inspect(program_id='{program_id}', kind='references', target=...)` "
            f"和 `inspect(program_id='{program_id}', kind='call_graph', target=...)` 沿调用链上溯；\n"
            f"{triage_step}"
            f"4. 对最终锁定的核心函数调用 `decompile(program_id='{program_id}', address=..., focus='{clue}')`，"
            "必要时用 `inspect(kind='memory')` 读取 S-box/IV/Key 字节，并给出完整算法、密钥来源、输入输出格式与可复现伪代码。"
        )

    @app.prompt(
        name="patch_diff_audit",
        description="对比新旧两个已打开程序会话，快速分诊 1-Day 漏洞修复、协议变更与反调试加固。",
    )
    def patch_diff_audit(
        old_program_id: str,
        new_program_id: str,
        focus: str = "安全修复、协议变更与反调试加固",
    ) -> str:
        diff_step = (
            f"1. 调用 `workspace(action='diff', program_ids=['{old_program_id}', '{new_program_id}'])` "
            f"或 `inspect(kind='triage', program_id='{old_program_id}', args={{'action': 'evaluate', 'focus': '{focus}'}})` "
            "完成确定性预筛与变更性质分诊，筛掉编译器重排与 SDK 升级噪声；\n"
            if triage_enabled
            else (
                f"1. 调用 `workspace(action='diff', program_ids=['{old_program_id}', '{new_program_id}'])` 或使用 `ghidra_exec` 并发拉取新旧两版 `functions_list` / `strings_list`，按名称与体积变化预筛出高信号差异函数；\n"
            )
        )
        return (
            f"请对比旧版 `old_program_id={old_program_id}` 与新版 `new_program_id={new_program_id}`（关注点：{focus}）{triage_note}：\n"
            f"{diff_step}"
            "2. 对 Top 5 高优先级差异函数，分别在旧版与新版调用 `decompile(..., focus=...)` 对照边界检查、状态机分支与加密参数变化；\n"
            "3. 若涉及跨库或调用方变更，用 `inspect(kind='call_graph')` 检查受影响的入口路径；\n"
            "4. 输出结构化差异审计报告：每处变更的地址对照、变更类型（漏洞修复/风控加固/协议调整）、触发条件与影响面。"
        )

    @app.prompt(
        name="hypothesis_court",
        description="针对具体机制问题提出可证伪假设，收集静态证据、交叉验证并给出确定性裁决。",
    )
    def hypothesis_court(program_id: str, mechanism_question: str) -> str:
        eval_step = (
            "2. 用 `inspect(kind='triage', args={'action': 'evaluate', 'shared_context': ..., 'questions': ...})` 对多个竞争假设并发打分，快速排除低概率分支；\n"
            if triage_enabled
            else "2. 用 `ghidra_exec` 批量检索关键符号、字符串、引用与候选函数，聚合正反证据；\n"
        )
        return (
            f"请对 `program_id={program_id}` 中的机制问题进行假设法庭式验证：\n"
            f"问题：{mechanism_question}\n"
            f"{triage_note}\n"
            "1. 先拆解出 2-4 个互斥且可证伪的假设（明确每个假设成立/推翻所需的二进制证据）；\n"
            f"{eval_step}"
            f"3. 针对关键证据链调用 `decompile(program_id='{program_id}', address=..., focus='{mechanism_question}')`、"
            f"`inspect(program_id='{program_id}', kind='references' / 'cfg', ...)` 与 `inspect(kind='instructions' / 'pcode' / 'memory')` 做确定性核验；\n"
            "4. 输出裁决：最终结论、支持证据（含精确地址与伪代码/字节依据）、反驳其余假设的理由，以及剩余不确定项。"
        )

    @app.prompt(
        name="deobfuscate_and_analyze",
        description="面对 OLLVM/加密跳表/MBA/加壳混淆二进制的标准动静协同分析闭环。",
    )
    def deobfuscate_and_analyze(
        program_id: str,
        target_address: str = "",
    ) -> str:
        dyn_steps = (
            f"3. 动态脱壳与直取 JNI 入口：调用 `emulate(action='unpack', program_id='{program_id}')`"
            "（`arch`/`platform` 默认 `auto`，自动识别 32/64 位与归档成员），获取 `registered_natives`、`module_base`、"
            "`segments` 与带 `data_b64` 的 `dirty_regions`；\n"
            f"4. 若静态去混淆仍有未解 `br` 站点，调用 `emulate(action='resolve_indirect', program_id='{program_id}', "
            "entry=..., args={'br_offsets': [...]})` 定向单指令采集真实跳转边（自动换算 Ghidra VA 与模块偏移）；\n"
            if unidbg_enabled
            else (
                "3. 当前未启用 `emulate` 侧车；若存在运行期物化常量或指针魔数表，结合 "
                f"`search(program_id='{program_id}', kind='magic_tables')` 与 `inspect(kind='falsify')` 静态验证；\n"
            )
        )
        sym_steps = (
            f"2b. 有界符号执行去混淆：遇到复杂 MBA 表达式、不透明谓词、算术间接跳转或指令追踪切片时，"
            f"直接调用 `analyze(engine='symexec', action='simplify_mba'|'prove_opaque'|'solve_indirect'|'slice_trace'|'solve_path', program_id='{program_id}', ...)` "
            "或在 `ghidra_exec` 中用 `sym.*` 批量求解并用 Z3 证明等价性；\n"
            if symexec_enabled
            else ""
        )
        addr_hint = f"（优先聚焦 `{target_address}`）" if target_address else ""
        return (
            f"请对混淆二进制 `program_id={program_id}`{addr_hint} 按动静协同闭环高效剖析，避免在混淆汇编中迷失：\n"
            f"1. 静态雷达：调用 `search(program_id='{program_id}', kind='ollvm')` 定位 CFF/MBA/间接跳转热点函数；"
            "超大 CFF 函数直接 `decompile` 会被自动门禁拦截（确需强制反编译时再传 `force=True`）；\n"
            f"2. 静态去混淆：对热点函数调用 `inspect(program_id='{program_id}', kind='deobfuscate', target='<addr>')`"
            "（默认紧凑输出；简化 MBA 传 `args={'mode': 'mba'}`）；\n"
            f"{sym_steps}"
            f"{dyn_steps}"
            f"5. 安全写回与可逆回滚：将还原的跳表边通过 `edit(program_id='{program_id}', action='apply_deobfuscation', ...)` "
            "写回 `COMPUTED_JUMP`（或用 `apply_unpack` 贴回脏页与 `RegisterNatives` 命名），随后再 `decompile` 读干净伪代码；"
            "每次写回均返回 `op_id`，随时可用 `edit(action='revert_patch', args={'op_id': ...})` 精确回滚。"
        )

    if jadx_enabled:

        @app.prompt(
            name="android_jni_audit",
            description="面向 Android APK + 原生 .so 的 Java/JNI/Native 跨引擎协同逆向与攻击面审计。",
        )
        def android_jni_audit(
            program_id: str,
            goal: str = "JNI 桥接定位、核心协议与敏感逻辑审计",
        ) -> str:
            emu_step = (
                f"4. 若 `jni_bridge` 报告 `unresolved_java_natives`（动态 `RegisterNatives`），"
                f"调用 `emulate(action='unpack', program_id='{program_id}')` 提取动态映射表并用 "
                f"`edit(program_id='{program_id}', action='apply_unpack', ...)` 写回 Ghidra 后再次运行 `jni_bridge`；\n"
                if unidbg_enabled
                else "4. 若存在未解析的动态 `RegisterNatives`，聚焦 `JNI_OnLoad` 与 `.init_array` 静态追踪注册表；\n"
            )
            return (
                f"请对 Android 原生库 `program_id={program_id}` 执行 Java + Native 跨引擎协同逆向（目标：{goal}）：\n"
                f"1. 直接传 `program_id='{program_id}'` 调用 `analyze(engine='jadx', action='jni_bridge', program_id='{program_id}')` "
                "（服务端自动沿父文件回溯 APK 并惰性加载，切勿在终端调用本地 jadx CLI），一次性获得 `resolved_bridges`、`load_libraries` 与 Java 调用链；\n"
                f"2. 调用 `analyze(engine='jadx', action='info', program_id='{program_id}', args={{'kind': 'package_tree'}})` 与 "
                f"`analyze(engine='jadx', action='attack_surface', program_id='{program_id}')` 梳理一方核心包、导出组件与权限；\n"
                f"3. 需批量阅读多类/多方法或跨引擎关联时，在 `ghidra_exec` 中同时使用 `jadx.batch_source` / `jadx.call_graph` / "
                "`jadx.resources` 与 `ghidra.*`（单轮完成 Java→JNI→Native 全链路追踪）；\n"
                f"{emu_step}"
                "5. 对锁定核心 Native 入口执行 `decompile` 与 `inspect(kind='call_graph')`，输出完整的 Java 入口 → JNI 桥接 → Native 实现证据链。"
            )

    @app.prompt(
        name="code_mode_cookbook",
        description="ghidra_exec Code Mode 精简速查手册（并发批处理、内存解码、门面同构别名与可用命名空间）。",
    )
    def code_mode_cookbook(program_id: str = "<pid>") -> str:
        lines = [
            f"# ghidra_exec Code Mode Cookbook (program_id={program_id!r})",
            "- 严禁 `import threading/concurrent.futures/asyncio`；统一用内置 `parallel(fn, items, max_workers=8, ignore_errors=True)`。",
            "- 不注入 `currentProgram` / `toAddr`；统一调用 `ghidra.*`，所有接口第一参数均为 `program_id`。",
            "- 门面同构别名：`ghidra.search(pid, kind, query=...)`、`ghidra.xrefs(pid, kind, target=...)`、`ghidra.inspect(pid, kind, target=...)`、`ghidra.edit(pid, action, ...)`、`ghidra.decompile(pid, addr)`、`ghidra.disassemble(pid, addr, length=512)`、`ghidra.memory_read_bytes(pid, addr, 64)`。",
            "- 常用并发范式：",
            "  ```python",
            f"  pid = {program_id!r}",
            "  addrs = [f['entry_point'] for f in ghidra.search(pid, 'functions', query='aes', limit=20)['items']]",
            "  res = parallel(lambda a: ghidra.decompile(pid, a, max_chars=8000), addrs[:16], max_workers=8, ignore_errors=True)",
            "  raw = ghidra.memory_read_bytes(pid, addrs[0], 64)  # 直接返回 bytes",
            "  result = {'count': len(res), 'head_hex': raw[:16].hex()}",
            "  ```",
        ]
        if triage_enabled:
            lines.append(
                "- `triage` 已启用：大批量候选优先 `triage.filter(query, program_id=pid, addresses=addrs[:50])` / `triage.classify(...)`。"
            )
        if unidbg_enabled:
            lines.append(
                "- `emu` 已启用：动态仿真调用 `emu.unpack(program_id=pid)` / `emu.call(...)` / `emu.resolve_indirect(...)`。"
            )
        if jadx_enabled:
            lines.append(
                "- `jadx` 已启用：Java/APK 协同调用 `jadx.jni_bridge(program_id=pid)` / `jadx.batch_source(...)` / `jadx.call_graph(...)`。"
            )
        if symexec_enabled:
            lines.append(
                "- `sym` 已启用：符号执行调用 `sym.simplify_mba(...)` / `sym.prove_opaque(...)` / `sym.solve_indirect(...)`。"
            )
        lines.append("- 运行 `ghidra_exec(code='help()')` 或 `dir(ghidra)` 查看全部签名与别名。")
        return "\n".join(lines)
