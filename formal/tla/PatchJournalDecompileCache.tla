-------------------- MODULE PatchJournalDecompileCache --------------------
(*
 * Formal model of ghidra-mcp's PatchJournal + ProgramDB + DecompileCache
 * crash/restart & rollback durability protocol at commit 6571094.
 *
 * Code mapping:
 * - PatchJournal pending-before-save, strict reverse-order overlap check,
 *   strict live-byte == patched_b64 check, program_instance_id binding:
 *     src/ghidra_mcp/patch_journal.py, src/ghidra_mcp/tools/writes.py
 * - DecompileCache schema v2 epoch, persistent <db>.untrusted marker,
 *   fail-closed save/close invalidation:
 *     src/ghidra_mcp/decompile_cache.py, src/ghidra_mcp/runtime.py
 *)

EXTENDS Naturals

CONSTANTS
    MaxInst,    \* e.g. 2 (re-opened / replaced ProgramDB instance)
    MaxEpoch    \* e.g. 3

VARIABLES
    \* Persistent ProgramDB state
    dbBytes,            \* "B0" (orig), "B1" (patch A), "B2" (manual edit or patch B)
    dbInst,             \* 1..MaxInst (ProgramDB instance fingerprint)
    dbDirty,            \* BOOLEAN (unflushed mutation)

    \* Persistent PatchJournal state for Op A (B0 -> B1) and Op B (on top of A)
    opAStatus,          \* "none" | "pending" | "applied" | "reverted"
    opAOrig,            \* "B0"
    opAPatched,         \* "B1"
    opAInst,            \* 0..MaxInst
    opBStatus,          \* "none" | "applied" | "reverted"
    opBOrig,            \* "B0" | "B1" | "B2"
    opBPatched,         \* "B2"
    opBInst,            \* 0..MaxInst

    \* Persistent DecompileCache (.mcp_decomp.sqlite3 + .untrusted marker)
    cacheSchemaV2,      \* BOOLEAN (FALSE models legacy 3ecd8bd DB without meta)
    cacheEpoch,         \* 0..MaxEpoch
    cacheHasRow,        \* BOOLEAN
    cacheRowEpoch,      \* 0..MaxEpoch
    cacheRowBytes,      \* "B0" | "B1" | "B2" (bytes the cached C was compiled from!)
    diskUntrusted,      \* BOOLEAN (<db>.untrusted persistent marker on disk)

    \* Volatile in-memory state (wiped on CrashRestart!)
    memUntrusted,       \* BOOLEAN
    lastReadStale       \* BOOLEAN: becomes TRUE if a read ever serves cached C for wrong dbBytes!

vars == <<dbBytes, dbInst, dbDirty,
          opAStatus, opAOrig, opAPatched, opAInst,
          opBStatus, opBOrig, opBPatched, opBInst,
          cacheSchemaV2, cacheEpoch, cacheHasRow, cacheRowEpoch, cacheRowBytes, diskUntrusted,
          memUntrusted, lastReadStale>>

ByteVals == {"B0", "B1", "B2"}

Init ==
    /\ dbBytes = "B0"
    /\ dbInst = 1
    /\ dbDirty = FALSE
    /\ opAStatus = "none"
    /\ opAOrig = "B0"
    /\ opAPatched = "B1"
    /\ opAInst = 0
    /\ opBStatus = "none"
    /\ opBOrig = "B0"
    /\ opBPatched = "B2"
    /\ opBInst = 0
    \* Nondeterministically start with either clean v2 cache OR legacy 3ecd8bd cache!
    /\ cacheSchemaV2 \in BOOLEAN
    /\ cacheEpoch = 0
    /\ cacheHasRow \in BOOLEAN
    /\ cacheRowEpoch = 0
    /\ cacheRowBytes = "B0"
    /\ diskUntrusted = FALSE
    /\ memUntrusted = FALSE
    /\ lastReadStale = FALSE

\* ---------------------------------------------------------------------------
\* Decompile Cache Read & Populate (H3: schema v2 + epoch + persistent untrusted)
\* ---------------------------------------------------------------------------
DecompileRead ==
    /\ IF ~cacheSchemaV2 THEN
           \* H3: legacy 3ecd8bd DB without meta is purged on first read -> miss!
           /\ cacheSchemaV2' = TRUE
           /\ cacheHasRow' = FALSE
           /\ lastReadStale' = FALSE
           /\ UNCHANGED <<cacheEpoch, cacheRowEpoch, cacheRowBytes, diskUntrusted, memUntrusted>>
       ELSE IF memUntrusted \/ diskUntrusted \/ ~cacheHasRow \/ cacheRowEpoch # cacheEpoch THEN
           \* Cache miss or untrusted -> recompile fresh C (not stale)
           /\ lastReadStale' = FALSE
           /\ UNCHANGED <<cacheSchemaV2, cacheEpoch, cacheHasRow, cacheRowEpoch, cacheRowBytes, diskUntrusted, memUntrusted>>
       ELSE
           \* Cache hit: check if cached C matches actual dbBytes!
           /\ lastReadStale' = (cacheRowBytes # dbBytes)
           /\ UNCHANGED <<cacheSchemaV2, cacheEpoch, cacheHasRow, cacheRowEpoch, cacheRowBytes, diskUntrusted, memUntrusted>>
    /\ UNCHANGED <<dbBytes, dbInst, dbDirty,
                   opAStatus, opAOrig, opAPatched, opAInst,
                   opBStatus, opBOrig, opBPatched, opBInst>>

DecompilePut ==
    /\ ~memUntrusted
    /\ ~diskUntrusted
    /\ cacheSchemaV2' = TRUE
    /\ cacheHasRow' = TRUE
    /\ cacheRowEpoch' = cacheEpoch
    /\ cacheRowBytes' = dbBytes
    /\ UNCHANGED <<dbBytes, dbInst, dbDirty,
                   opAStatus, opAOrig, opAPatched, opAInst,
                   opBStatus, opBOrig, opBPatched, opBInst,
                   cacheEpoch, diskUntrusted, memUntrusted, lastReadStale>>

\* Helper: Fail-closed decompile cache invalidation before saving dirty ProgramDB.
\* Either (a) SQLite invalidation succeeds (bump epoch & purge row), OR
\*        (b) SQLite fails, unlink/quarantine succeeds (row gone), OR
\*        (c) Both fail, persistent .untrusted marker succeeds (blocks future reads!).
\* If ALL THREE fail, save is BLOCKED (not enabled in next state!).
InvalidateCacheOk ==
    \/ \* Case (a): SQLite meta epoch bump + DELETE FROM entries
       /\ cacheEpoch < MaxEpoch
       /\ cacheSchemaV2' = TRUE
       /\ cacheEpoch' = cacheEpoch + 1
       /\ cacheHasRow' = FALSE
       /\ UNCHANGED <<cacheRowEpoch, cacheRowBytes, diskUntrusted, memUntrusted>>
    \/ \* Case (b): SQLite read-only, unlink/rename quarantine succeeds
       /\ cacheHasRow' = FALSE
       /\ memUntrusted' = TRUE
       /\ UNCHANGED <<cacheSchemaV2, cacheEpoch, cacheRowEpoch, cacheRowBytes, diskUntrusted>>
    \/ \* Case (c): SQLite + unlink fail, persistent <db>.untrusted marker succeeds
       /\ diskUntrusted' = TRUE
       /\ memUntrusted' = TRUE
       /\ UNCHANGED <<cacheSchemaV2, cacheEpoch, cacheHasRow, cacheRowEpoch, cacheRowBytes>>

\* ---------------------------------------------------------------------------
\* Patch A: two-phase pending journal before save (w7p-H2 + H3 + H4)
\* ---------------------------------------------------------------------------
ApplyOpAPending ==
    /\ opAStatus = "none"
    /\ opBStatus = "none"
    /\ dbBytes = "B0"
    /\ opAStatus' = "pending"
    /\ opAOrig' = dbBytes
    /\ opAPatched' = "B1"
    /\ opAInst' = dbInst
    /\ UNCHANGED <<dbBytes, dbInst, dbDirty,
                   opBStatus, opBOrig, opBPatched, opBInst,
                   cacheSchemaV2, cacheEpoch, cacheHasRow, cacheRowEpoch, cacheRowBytes, diskUntrusted,
                   memUntrusted, lastReadStale>>

ApplyOpACommit ==
    /\ opAStatus = "pending"
    /\ opAInst = dbInst
    /\ InvalidateCacheOk
    /\ dbBytes' = "B1"
    /\ dbDirty' = FALSE
    /\ opAStatus' = "applied"
    /\ UNCHANGED <<dbInst, opAOrig, opAPatched, opAInst,
                   opBStatus, opBOrig, opBPatched, opBInst, lastReadStale>>

\* ---------------------------------------------------------------------------
\* Manual edit (e.g. deef -> 1122) or Patch B on top of Op A (H4 + N2)
\* ---------------------------------------------------------------------------
ManualEditToB2 ==
    /\ dbBytes = "B1"
    /\ InvalidateCacheOk
    /\ dbBytes' = "B2"
    /\ dbDirty' = FALSE
    /\ UNCHANGED <<dbInst,
                   opAStatus, opAOrig, opAPatched, opAInst,
                   opBStatus, opBOrig, opBPatched, opBInst, lastReadStale>>

ApplyOpB ==
    /\ opAStatus = "applied"
    /\ opBStatus = "none"
    /\ dbBytes \in {"B1", "B2"}
    /\ InvalidateCacheOk
    /\ opBOrig' = dbBytes
    /\ opBPatched' = "B2"
    /\ opBInst' = dbInst
    /\ opBStatus' = "applied"
    /\ dbBytes' = "B2"
    /\ dbDirty' = FALSE
    /\ UNCHANGED <<dbInst, opAStatus, opAOrig, opAPatched, opAInst, lastReadStale>>

RevertOpB ==
    /\ opBStatus = "applied"
    /\ opBInst = dbInst
    /\ dbBytes = opBPatched
    /\ InvalidateCacheOk
    /\ dbBytes' = opBOrig
    /\ opBStatus' = "reverted"
    /\ dbDirty' = FALSE
    /\ UNCHANGED <<dbInst, opAStatus, opAOrig, opAPatched, opAInst,
                   opBOrig, opBPatched, opBInst, lastReadStale>>

\* H4: RevertOpA enforces:
\* 1. No active (applied) newer overlapping Op B
\* 2. program_instance_id matches dbInst
\* 3. live dbBytes STRICTLY equals opAPatched (or opAOrig if pending), NEVER widened by reverted Op B!
RevertOpA ==
    /\ opAStatus \in {"applied", "pending"}
    /\ opBStatus # "applied"
    /\ opAInst = dbInst
    /\ (dbBytes = opAPatched \/ (opAStatus = "pending" /\ dbBytes = opAOrig))
    /\ InvalidateCacheOk
    /\ dbBytes' = opAOrig
    /\ opAStatus' = "reverted"
    /\ dbDirty' = FALSE
    /\ UNCHANGED <<dbInst, opAOrig, opAPatched, opAInst,
                   opBStatus, opBOrig, opBPatched, opBInst, lastReadStale>>

\* ---------------------------------------------------------------------------
\* ProgramDB instance replacement (H4) & Process Crash / Restart (H3)
\* ---------------------------------------------------------------------------
ReplaceProgramInstance ==
    /\ dbInst < MaxInst
    /\ InvalidateCacheOk
    /\ dbInst' = dbInst + 1
    /\ dbBytes' = "B2"
    /\ dbDirty' = FALSE
    /\ UNCHANGED <<opAStatus, opAOrig, opAPatched, opAInst,
                   opBStatus, opBOrig, opBPatched, opBInst, lastReadStale>>

CrashRestart ==
    \* Volatile memory cleared; disk state preserved!
    /\ memUntrusted' = FALSE
    /\ lastReadStale' = FALSE
    /\ UNCHANGED <<dbBytes, dbInst, dbDirty,
                   opAStatus, opAOrig, opAPatched, opAInst,
                   opBStatus, opBOrig, opBPatched, opBInst,
                   cacheSchemaV2, cacheEpoch, cacheHasRow, cacheRowEpoch, cacheRowBytes, diskUntrusted>>

Next ==
    \/ DecompileRead \/ DecompilePut
    \/ ApplyOpAPending \/ ApplyOpACommit
    \/ ManualEditToB2 \/ ApplyOpB \/ RevertOpB \/ RevertOpA
    \/ ReplaceProgramInstance \/ CrashRestart

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------
TypeOK ==
    /\ dbBytes \in ByteVals
    /\ dbInst \in 1..MaxInst
    /\ dbDirty \in BOOLEAN
    /\ opAStatus \in {"none", "pending", "applied", "reverted"}
    /\ opBStatus \in {"none", "applied", "reverted"}
    /\ cacheSchemaV2 \in BOOLEAN
    /\ cacheEpoch \in 0..MaxEpoch
    /\ cacheHasRow \in BOOLEAN
    /\ diskUntrusted \in BOOLEAN
    /\ memUntrusted \in BOOLEAN
    /\ lastReadStale \in BOOLEAN

\* 1. Never serve stale cached pseudocode across saves, failures, or restarts
NoStaleDecompileCacheRead ==
    ~lastReadStale

\* 2. Pending or applied Op A always remembers true pre-patch original bytes ("B0")
OriginalBytesPreserved ==
    (opAStatus \in {"pending", "applied", "reverted"}) => (opAOrig = "B0")

\* 3. Op A is never reverted while overlapping Op B is still active (strict reverse order)
NoOutOfOrderRevert ==
    (opAStatus = "reverted") => (opBStatus # "applied")

\* 4. Replacing ProgramDB instance never lets Op A revert overwrite the new instance's bytes
NoCrossInstanceRevert ==
    (dbInst > 1 /\ opAInst = 1) => (dbBytes = "B2")

=============================================================================
