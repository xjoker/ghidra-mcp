---
name: program-lifecycle-tla
description: "Run TLA+ TLC model checks for ghidra-mcp's ProgramLocks + GhidraToolExecutor + Cancel/Shutdown concurrency protocol and PatchJournal + DecompileCache crash/restart durability protocol. Use whenever editing concurrency.py, server.py executor/locks, runtime.py close/save/delete, decompile_cache.py, patch_journal.py, tools/writes.py, tools/diff.py, binary_diff.py, tools/symexec_plugin_tools.py, or tools/unidbg_plugin_tools.py."
---

# Program lifecycle and durability TLA+ verification

This skill verifies two state-machine protocols in `ghidra-mcp` where interleaving and crash-window bugs are costly and unit tests rarely cover every ordering:

1. **JVM Locks, Executor, Cancellation, and Shutdown** (`formal/tla/ProgramLocksExecutor.tla`):
   - **Promise**: No program ever experiences concurrent read and write access, no JVM worker touches `ProgramDB` without holding the matching lock or after `workspace.close_all()`, no cancelled coroutine leaks or prematurely drops a lock while its JVM Future is still running, and a single-worker executor never deadlocks across `program_diff`, `program_close`, and shutdown.
   - **Harm if broken**: `ProgramDB` corruption, `ClosedException`, permanent lock/executor deadlock, or post-close timer writes.
2. **PatchJournal and DecompileCache Crash/Restart Durability** (`formal/tla/PatchJournalDecompileCache.tla`):
   - **Promise**: Neither a mutating save nor a process crash/restart (even when SQLite invalidation and file unlink both fail) can serve stale cached pseudocode, `revert_patch` never overwrites manually modified or newer-instance bytes, and a crash between `pending` journal write and `ProgramDB` save never loses original bytes.
   - **Harm if broken**: Silent stale C pseudocode served to reverse engineers, or irreversible byte corruption on rollback.

## Sync commit and covered code

- **Last synced commit**: `6571094` (`feat/ghidra-12.2-http-transfer`)
- **Covered files and functions**:
  - `ProgramLocksExecutor.tla`:
    - `src/ghidra_mcp/concurrency.py`: `ProgramLocks` (`hold_read`, `hold`, `delegated_turn`)
    - `src/ghidra_mcp/server.py`: `GhidraToolExecutor` (`submit`, `close`, `is_closing`, `future.add_done_callback` lock handoff)
    - `src/ghidra_mcp/tools/diff.py`, `src/ghidra_mcp/binary_diff.py`: `program_diff._orchestrates_own_locks = True` (sorted lock acquisition outside executor)
    - `src/ghidra_mcp/tools/symexec_plugin_tools.py`, `src/ghidra_mcp/tools/unidbg_plugin_tools.py`: Future-callback read-lock release on coroutine cancellation
    - `src/ghidra_mcp/tools/writes.py`, `src/ghidra_mcp/runtime.py`: `_PendingDeferredSave` Timer closing guard and `workspace.close_all()`
  - `PatchJournalDecompileCache.tla`:
    - `src/ghidra_mcp/patch_journal.py`, `src/ghidra_mcp/tools/writes.py`: two-phase `pending` -> `applied` journaling, strict reverse-order overlap check, `program_instance_id` binding, strict live-bytes == `patched_b64` check
    - `src/ghidra_mcp/decompile_cache.py`, `src/ghidra_mcp/runtime.py`: schema v2 `epoch`, legacy DB purge on first open, persistent `<db>.untrusted` marker, fail-closed invalidation on `save`/`close`/`close_all`

Check whether covered files changed since the sync commit before trusting a green run:

```sh
git diff --name-only 6571094..HEAD -- \
  src/ghidra_mcp/concurrency.py \
  src/ghidra_mcp/server.py \
  src/ghidra_mcp/runtime.py \
  src/ghidra_mcp/decompile_cache.py \
  src/ghidra_mcp/patch_journal.py \
  src/ghidra_mcp/binary_diff.py \
  src/ghidra_mcp/tools/diff.py \
  src/ghidra_mcp/tools/writes.py \
  src/ghidra_mcp/tools/symexec_plugin_tools.py \
  src/ghidra_mcp/tools/unidbg_plugin_tools.py
```

If any of those files changed, update the corresponding TLA+ transitions so the model matches the new code, rerun TLC, and advance the sync commit above only after confirming the model describes the new commit accurately.

## How to run

Run both models with the pinned `tla2tools.jar` (`v1.8.0`):

```sh
sh formal/run_tlc.sh
```

Or check a single model:

```sh
sh formal/run_tlc.sh ProgramLocksExecutor
sh formal/run_tlc.sh PatchJournalDecompileCache
```

If `~/.cache/tla2tools/tla2tools-1.8.0.jar` is missing, `formal/run_tlc.sh` prints the exact one-line `curl` command to download the pinned `v1.8.0` release.

## Reading results

Read every TLC result with the `/statechart` skill:
- When TLC reports an invariant violation or deadlock, `/statechart` renders the shortest counterexample path in plain words.
- When TLC passes, `/statechart` draws the state transition diagram.

## Distinguishing a real bug from model drift

1. Trace each step in the counterexample back to its named Python function in the coverage list above.
2. If every step in the counterexample is reachable in the current Python code, you found a real bug: report it in the code's terms and fix the code, never weaken the invariant.
3. If a step is impossible in the real code because a guard was added or moved, update the TLA+ transition to match the actual guard, rerun `sh formal/run_tlc.sh`, and update the sync commit.

## Bounds and scope limits

- `ProgramLocksExecutor.cfg` checks 2 programs (`p1`, `p2`), 1 executor worker (`MaxWorkers = 1`, the strictest deadlock bound), and 5 representative actors (`diff`, `cancel`, `writer`, `timer`, `shutdown`). It does not model JVM internals, JPype JNI memory, or OS thread scheduling fairness.
- `PatchJournalDecompileCache.cfg` checks 3 abstract byte values (`B0`, `B1`, `B2`), 2 sequential operations (`Op A`, `Op B`), up to 2 ProgramDB instances (`MaxInst = 2`), and up to 3 cache epochs (`MaxEpoch = 3`). It does not model SQLite B-tree corruption, filesystem bitrot, or multi-region byte offsets.
