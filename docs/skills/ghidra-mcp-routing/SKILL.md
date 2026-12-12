---
name: ghidra-mcp-routing
description: Thin routing rules for ghidra-mcp: plugin detection, batching, fallback, memory reads, and ghidra_exec.
---

# ghidra-mcp Routing

## 1. Dynamic Plugin Detection
- Inspect `tools/list` first; only call optional plugins (`triage`, `emulate`, `jadx_analyze`, `sym_analyze`) and their sandbox namespaces if exposed.

## 2. Routing Rules
1. **Single-shot vs batch vs `ghidra_exec + parallel()`**:
   - 1 target -> single-shot facade tool.
   - Multiple homogeneous targets -> native batch lists (`decompile(addresses=[...])`, `inspect(target=[...])`).
   - Multi-step fan-out -> `ghidra_exec` + `parallel(fn, items, max_workers=8, ignore_errors=True)` (never `import concurrent.futures`).
2. **Decompile empty/timeout -> disassemble + emulate**:
   - On empty, shielded, or timed-out `decompile`, pivot to `inspect(kind="disassemble")` / `ghidra.disassemble_range` and (if exposed) `emulate`.
3. **Merge contiguous memory reads**:
   - Read one spanning range and slice locally instead of repeated small reads.
4. **Sandbox contract**:
   - Pass `program_id` first to `ghidra.*`; use `ghidra.memory_read_bytes(pid, addr, n)` for raw `bytes` (`memory_read` returns a `dict`).
   - Host JS/Python Code Mode agents must ALWAYS invoke `ghidra_exec({code: ...})` via the MCP tool wrapper and never call `ghidra.*` directly in the host REPL.

## 3. Minimal `ghidra_exec` Example
```python
rows = parallel(lambda a: ghidra.memory_read_bytes(pid, a, 64).hex(), addrs, max_workers=8, ignore_errors=True)
return {"reads": rows}
```

## 4. Reference
- Call `help()` / `help("name")` in `ghidra_exec` or `action="help"` / `kind="help"` on facade tools.
