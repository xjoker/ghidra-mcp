# ghidra-triage-mcp (Unified BYOK Sidecar MCP)

独立轻量 Sidecar MCP：绑定 `ghidra-mcp` 当前 `6+3` 门面契约（`workspace` / `decompile` / `inspect` / `search`，并自动兼容旧版工具集回退），结合云端 **Gemini Decisions API (`gemini-decision-1`)**，为本机所有 AI 工具（Claude Code / Cursor / Antigravity / Codex 等）提供毫秒级、低成本、高通量的逆向初筛与去误报能力。

## 30 秒接入本机所有 AI 工具（默认 `stdio`，零常驻进程）

1. **在主仓全局安装一次命令行**：
   ```bash
   uv tool install --editable packages/ghidra-triage-mcp
   ```
2. **生成统一配置并填入密钥（原子 `0600` 权限创建）**：
   ```bash
   ghidra-triage-mcp --init
   # 编辑 ~/.config/ghidra-triage-mcp/config.env
   ```
3. **在任意 AI 工具的 MCP 配置中加入**：
   ```json
   {
     "mcpServers": {
       "ghidra-triage": {
         "command": "ghidra-triage-mcp"
       }
     }
   }
   ```

> **远程共享或容器化部署（`--http`）安全说明**：当绑定非回环地址（如 `TRIAGE_MCP_HOST=0.0.0.0`，含 `Dockerfile` 默认配置）时，服务启动期**强制要求**配置长度 `>= 32` UTF-8 字节的 `TRIAGE_MCP_AUTH_TOKEN`，否则以 `ConfigError` 失败关闭（fail-closed），仅 `/health` 免鉴权供容器探针检查。

## 暴露的 3 个高杠杆工具
1. `triage_rank_functions`：调用上游 `search(kind="functions")` 提取最多 1,000 个候选函数，做 1–5 级单次前向相关性打分，返回 Top K 高价值入口地址。
2. `triage_filter_findings`：调用上游 `inspect(kind="security_scan")` 与单次批量 `decompile(address=[...])`，并发判别真阳性概率与置信度，自动拆分 `kept` / `needs_review` / `filtered_out`。
3. `triage_behavior_matrix`：通过 `workspace` / `inspect` / `search` 聚合精简静态证据包（自动剥离分页元数据与冗余空字段，节省 60%+ Input Tokens 并优先保留高危发现），单次前向并行评估整套 YAML 安全/逆向规则（内置 `mobile_security` 20 条，支持自定义规则扩展）。
