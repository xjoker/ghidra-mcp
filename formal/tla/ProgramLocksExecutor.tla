------------------------ MODULE ProgramLocksExecutor ------------------------
(*
 * Formal model of ghidra-mcp's ProgramLocks + GhidraToolExecutor + Cancel +
 * Deferred Save + Shutdown protocol at commit 6571094.
 *
 * Code mapping:
 * - ProgramLocks (phase-fair RWLock, canonical sorted lock order):
 *     src/ghidra_mcp/concurrency.py
 * - GhidraToolExecutor (bounded worker pool, in_flight drain, is_closing,
 *   future.add_done_callback lock release):
 *     src/ghidra_mcp/server.py
 * - program_diff (_orchestrates_own_locks=True, sorted [p1, p2] outside executor):
 *     src/ghidra_mcp/tools/diff.py, src/ghidra_mcp/binary_diff.py
 * - symexec/unidbg async readers (read lock released in future.add_done_callback):
 *     src/ghidra_mcp/tools/symexec_plugin_tools.py,
 *     src/ghidra_mcp/tools/unidbg_plugin_tools.py
 * - Deferred save timer (aborts on executor.is_closing, defers to shutdown flush):
 *     src/ghidra_mcp/tools/writes.py, src/ghidra_mcp/runtime.py
 *)

EXTENDS Naturals, FiniteSets

CONSTANTS
    Programs,       \* e.g. {"p1", "p2"}
    MaxWorkers      \* e.g. 1 (strictest deadlock bound)

VARIABLES
    \* ProgramLocks state per program: readers set and exclusive writer ("none" or actor)
    readers,        \* [Programs -> SUBSET Actors]
    writer,         \* [Programs -> Actors \cup {"none"}]

    \* GhidraToolExecutor state
    inFlight,       \* SUBSET Actors currently executing on a JVM worker thread
    jvmTarget,      \* [Actors -> Programs \cup {"none"}] program touched on JVM worker
    executorClosing,\* BOOLEAN: executor.close() started
    dbClosed,       \* BOOLEAN: workspace.close_all() finished

    \* Actor PCs
    diffPc,         \* program_diff(p1, p2): idle -> hold1 -> exec1 -> hold2 -> exec2 -> done
    cancelPc,       \* symexec/unidbg reader on p1: idle -> hold -> exec -> cancelled_exec -> done
    closePc,        \* program_close(p1) writer: idle -> hold -> exec -> done
    timerPc,        \* deferred save Timer on p1: idle -> hold -> exec -> done
    shutdownPc      \* executor.close(workspace.close_all): idle -> draining -> closed

Actors == {"diff", "cancel", "writer", "timer"}

vars == <<readers, writer, inFlight, jvmTarget, executorClosing, dbClosed,
          diffPc, cancelPc, closePc, timerPc, shutdownPc>>

CanAcquireRead(p) == writer[p] = "none"
CanAcquireWrite(p) == writer[p] = "none" /\ readers[p] = {}
HasWorkerSlot == Cardinality(inFlight) < MaxWorkers

Init ==
    /\ readers = [p \in Programs |-> {}]
    /\ writer = [p \in Programs |-> "none"]
    /\ inFlight = {}
    /\ jvmTarget = [a \in Actors |-> "none"]
    /\ executorClosing = FALSE
    /\ dbClosed = FALSE
    /\ diffPc = "idle"
    /\ cancelPc = "idle"
    /\ closePc = "idle"
    /\ timerPc = "idle"
    /\ shutdownPc = "idle"

\* ---------------------------------------------------------------------------
\* Actor 1: program_diff(p1, p2) (H1: acquires read locks OUTSIDE executor)
\* ---------------------------------------------------------------------------
DiffAcquireP1 ==
    /\ diffPc = "idle"
    /\ ~executorClosing
    /\ CanAcquireRead("p1")
    /\ readers' = [readers EXCEPT !["p1"] = @ \cup {"diff"}]
    /\ diffPc' = "hold1"
    /\ UNCHANGED <<writer, inFlight, jvmTarget, executorClosing, dbClosed,
                   cancelPc, closePc, timerPc, shutdownPc>>

DiffSubmitP1 ==
    /\ diffPc = "hold1"
    /\ IF executorClosing THEN
           \* Executor closed before submit -> release read lock cleanly
           /\ readers' = [readers EXCEPT !["p1"] = @ \ {"diff"}]
           /\ diffPc' = "done"
           /\ UNCHANGED <<inFlight, jvmTarget>>
       ELSE
           /\ HasWorkerSlot
           /\ inFlight' = inFlight \cup {"diff"}
           /\ jvmTarget' = [jvmTarget EXCEPT !["diff"] = "p1"]
           /\ diffPc' = "exec1"
           /\ UNCHANGED readers
    /\ UNCHANGED <<writer, executorClosing, dbClosed, cancelPc, closePc, timerPc, shutdownPc>>

DiffFinishP1 ==
    /\ diffPc = "exec1"
    /\ inFlight' = inFlight \ {"diff"}
    /\ jvmTarget' = [jvmTarget EXCEPT !["diff"] = "none"]
    /\ readers' = [readers EXCEPT !["p1"] = @ \ {"diff"}]
    /\ diffPc' = "after1"
    /\ UNCHANGED <<writer, executorClosing, dbClosed, cancelPc, closePc, timerPc, shutdownPc>>

DiffAcquireP2 ==
    /\ diffPc = "after1"
    /\ IF executorClosing THEN
           /\ diffPc' = "done"
           /\ UNCHANGED readers
       ELSE
           /\ CanAcquireRead("p2")
           /\ readers' = [readers EXCEPT !["p2"] = @ \cup {"diff"}]
           /\ diffPc' = "hold2"
    /\ UNCHANGED <<writer, inFlight, jvmTarget, executorClosing, dbClosed,
                   cancelPc, closePc, timerPc, shutdownPc>>

DiffSubmitP2 ==
    /\ diffPc = "hold2"
    /\ IF executorClosing THEN
           /\ readers' = [readers EXCEPT !["p2"] = @ \ {"diff"}]
           /\ diffPc' = "done"
           /\ UNCHANGED <<inFlight, jvmTarget>>
       ELSE
           /\ HasWorkerSlot
           /\ inFlight' = inFlight \cup {"diff"}
           /\ jvmTarget' = [jvmTarget EXCEPT !["diff"] = "p2"]
           /\ diffPc' = "exec2"
           /\ UNCHANGED readers
    /\ UNCHANGED <<writer, executorClosing, dbClosed, cancelPc, closePc, timerPc, shutdownPc>>

DiffFinishP2 ==
    /\ diffPc = "exec2"
    /\ inFlight' = inFlight \ {"diff"}
    /\ jvmTarget' = [jvmTarget EXCEPT !["diff"] = "none"]
    /\ readers' = [readers EXCEPT !["p2"] = @ \ {"diff"}]
    /\ diffPc' = "done"
    /\ UNCHANGED <<writer, executorClosing, dbClosed, cancelPc, closePc, timerPc, shutdownPc>>

\* ---------------------------------------------------------------------------
\* Actor 2: symexec/unidbg async reader on p1 (H2: done_callback lock release)
\* ---------------------------------------------------------------------------
CancelReaderAcquire ==
    /\ cancelPc = "idle"
    /\ ~executorClosing
    /\ CanAcquireRead("p1")
    /\ readers' = [readers EXCEPT !["p1"] = @ \cup {"cancel"}]
    /\ cancelPc' = "hold"
    /\ UNCHANGED <<writer, inFlight, jvmTarget, executorClosing, dbClosed,
                   diffPc, closePc, timerPc, shutdownPc>>

CancelReaderSubmit ==
    /\ cancelPc = "hold"
    /\ IF executorClosing THEN
           /\ readers' = [readers EXCEPT !["p1"] = @ \ {"cancel"}]
           /\ cancelPc' = "done"
           /\ UNCHANGED <<inFlight, jvmTarget>>
       ELSE
           /\ HasWorkerSlot
           /\ inFlight' = inFlight \cup {"cancel"}
           /\ jvmTarget' = [jvmTarget EXCEPT !["cancel"] = "p1"]
           /\ cancelPc' = "exec"
           /\ UNCHANGED readers
    /\ UNCHANGED <<writer, executorClosing, dbClosed, diffPc, closePc, timerPc, shutdownPc>>

\* Outer coroutine is cancelled while JVM Future is still running:
\* Lock is NOT released here; it stays held until Future done_callback!
CancelReaderOuterCancel ==
    /\ cancelPc = "exec"
    /\ cancelPc' = "cancelled_exec"
    /\ UNCHANGED <<readers, writer, inFlight, jvmTarget, executorClosing, dbClosed,
                   diffPc, closePc, timerPc, shutdownPc>>

\* Future completes (either normal or after outer cancel): done_callback releases read lock
CancelReaderFinish ==
    /\ cancelPc \in {"exec", "cancelled_exec"}
    /\ inFlight' = inFlight \ {"cancel"}
    /\ jvmTarget' = [jvmTarget EXCEPT !["cancel"] = "none"]
    /\ readers' = [readers EXCEPT !["p1"] = @ \ {"cancel"}]
    /\ cancelPc' = "done"
    /\ UNCHANGED <<writer, executorClosing, dbClosed, diffPc, closePc, timerPc, shutdownPc>>

\* ---------------------------------------------------------------------------
\* Actor 3: program_close(p1) / write tool on p1
\* ---------------------------------------------------------------------------
WriterAcquire ==
    /\ closePc = "idle"
    /\ ~executorClosing
    /\ CanAcquireWrite("p1")
    /\ writer' = [writer EXCEPT !["p1"] = "writer"]
    /\ closePc' = "hold"
    /\ UNCHANGED <<readers, inFlight, jvmTarget, executorClosing, dbClosed,
                   diffPc, cancelPc, timerPc, shutdownPc>>

WriterSubmit ==
    /\ closePc = "hold"
    /\ IF executorClosing THEN
           /\ writer' = [writer EXCEPT !["p1"] = "none"]
           /\ closePc' = "done"
           /\ UNCHANGED <<inFlight, jvmTarget>>
       ELSE
           /\ HasWorkerSlot
           /\ inFlight' = inFlight \cup {"writer"}
           /\ jvmTarget' = [jvmTarget EXCEPT !["writer"] = "p1"]
           /\ closePc' = "exec"
           /\ UNCHANGED writer
    /\ UNCHANGED <<readers, executorClosing, dbClosed, diffPc, cancelPc, timerPc, shutdownPc>>

WriterFinish ==
    /\ closePc = "exec"
    /\ inFlight' = inFlight \ {"writer"}
    /\ jvmTarget' = [jvmTarget EXCEPT !["writer"] = "none"]
    /\ writer' = [writer EXCEPT !["p1"] = "none"]
    /\ closePc' = "done"
    /\ UNCHANGED <<readers, executorClosing, dbClosed, diffPc, cancelPc, timerPc, shutdownPc>>

\* ---------------------------------------------------------------------------
\* Actor 4: writes.py _PendingDeferredSave Timer (H2: never bypasses closing)
\* ---------------------------------------------------------------------------
TimerAcquire ==
    /\ timerPc = "idle"
    /\ ~executorClosing
    /\ CanAcquireWrite("p1")
    /\ writer' = [writer EXCEPT !["p1"] = "timer"]
    /\ timerPc' = "hold"
    /\ UNCHANGED <<readers, inFlight, jvmTarget, executorClosing, dbClosed,
                   diffPc, cancelPc, closePc, shutdownPc>>

TimerSubmit ==
    /\ timerPc = "hold"
    /\ IF executorClosing THEN
           \* H2 invariant: if executor is closing, NEVER call workspace.save directly on Timer thread!
           /\ writer' = [writer EXCEPT !["p1"] = "none"]
           /\ timerPc' = "done"
           /\ UNCHANGED <<inFlight, jvmTarget>>
       ELSE
           /\ HasWorkerSlot
           /\ inFlight' = inFlight \cup {"timer"}
           /\ jvmTarget' = [jvmTarget EXCEPT !["timer"] = "p1"]
           /\ timerPc' = "exec"
           /\ UNCHANGED writer
    /\ UNCHANGED <<readers, executorClosing, dbClosed, diffPc, cancelPc, closePc, shutdownPc>>

TimerFinish ==
    /\ timerPc = "exec"
    /\ inFlight' = inFlight \ {"timer"}
    /\ jvmTarget' = [jvmTarget EXCEPT !["timer"] = "none"]
    /\ writer' = [writer EXCEPT !["p1"] = "none"]
    /\ timerPc' = "done"
    /\ UNCHANGED <<readers, executorClosing, dbClosed, diffPc, cancelPc, closePc, shutdownPc>>

\* ---------------------------------------------------------------------------
\* Actor 5: SIGTERM Shutdown (executor.close -> drain inFlight==0 -> close_all)
\* ---------------------------------------------------------------------------
ShutdownBegin ==
    /\ shutdownPc = "idle"
    /\ executorClosing' = TRUE
    /\ shutdownPc' = "draining"
    /\ UNCHANGED <<readers, writer, inFlight, jvmTarget, dbClosed,
                   diffPc, cancelPc, closePc, timerPc>>

ShutdownFinish ==
    /\ shutdownPc = "draining"
    /\ inFlight = {}
    /\ dbClosed' = TRUE
    /\ shutdownPc' = "closed"
    /\ UNCHANGED <<readers, writer, inFlight, jvmTarget, executorClosing,
                   diffPc, cancelPc, closePc, timerPc>>

\* Clean termination stuttering step (only allowed once every started actor has finished)
AllDone ==
    /\ diffPc \in {"idle", "done"}
    /\ cancelPc \in {"idle", "done"}
    /\ closePc \in {"idle", "done"}
    /\ timerPc \in {"idle", "done"}
    /\ shutdownPc = "closed"
    /\ inFlight = {}
    /\ UNCHANGED vars

Next ==
    \/ DiffAcquireP1 \/ DiffSubmitP1 \/ DiffFinishP1
    \/ DiffAcquireP2 \/ DiffSubmitP2 \/ DiffFinishP2
    \/ CancelReaderAcquire \/ CancelReaderSubmit \/ CancelReaderOuterCancel \/ CancelReaderFinish
    \/ WriterAcquire \/ WriterSubmit \/ WriterFinish
    \/ TimerAcquire \/ TimerSubmit \/ TimerFinish
    \/ ShutdownBegin \/ ShutdownFinish
    \/ AllDone

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------
TypeOK ==
    /\ \A p \in Programs : readers[p] \subseteq Actors
    /\ \A p \in Programs : writer[p] \in Actors \cup {"none"}
    /\ inFlight \subseteq Actors
    /\ \A a \in Actors : jvmTarget[a] \in Programs \cup {"none"}
    /\ executorClosing \in BOOLEAN
    /\ dbClosed \in BOOLEAN

\* 1. Never concurrent reader + writer on same program
NoReadWriteRace ==
    \A p \in Programs : ~(readers[p] # {} /\ writer[p] # "none")

\* 2. Every active JVM worker MUST hold the corresponding read or write lock
NoUnlockedJvmAccess ==
    \A a \in inFlight :
        /\ jvmTarget[a] \in Programs
        /\ (a \in readers[jvmTarget[a]] \/ writer[jvmTarget[a]] = a)

\* 3. Zero JVM access once workspace.close_all() has closed ProgramDB
NoAccessAfterDbClose ==
    dbClosed => (inFlight = {})

\* 4. Bounded worker pool
ExecutorBounded ==
    Cardinality(inFlight) <= MaxWorkers

\* 5. Completed actors never leak locks
NoLockLeakOnDone ==
    /\ (diffPc = "done") => (\A p \in Programs : "diff" \notin readers[p])
    /\ (cancelPc = "done") => (\A p \in Programs : "cancel" \notin readers[p])
    /\ (closePc = "done") => (\A p \in Programs : writer[p] # "writer")
    /\ (timerPc = "done") => (\A p \in Programs : writer[p] # "timer")

=============================================================================
