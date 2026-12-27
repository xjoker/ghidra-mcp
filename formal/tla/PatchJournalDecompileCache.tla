-------------------- MODULE PatchJournalDecompileCache --------------------
(*
 * Formal model of ghidra-mcp's PatchJournal + ProgramDB + DecompileCache
 * crash/restart, clean-shutdown seal, generation-0 unsaved-edit safety,
 * and rollback durability protocol.
 *
 * Code mapping:
 * - PatchJournal pending-before-save, reverting-before-save, strict reverse-order
 *   overlap check, strict live-byte == patched_b64 check, program_instance_id binding:
 *     src/ghidra_mcp/patch_journal.py, src/ghidra_mcp/tools/writes.py
 * - DecompileCache schema v2 epoch, single-use clean_generation seal,
 *   persistent <db>.untrusted marker, fail-closed invalidation on save/close
 *   and on unsealed open/restore (closing the generation-0 crash gap):
 *     src/ghidra_mcp/decompile_cache.py, src/ghidra_mcp/search_index.py,
 *     src/ghidra_mcp/runtime.py
 *)

EXTENDS Naturals, Integers

CONSTANTS
    MaxInst,    \* e.g. 2 (re-opened / replaced ProgramDB instance)
    MaxEpoch,   \* e.g. 3
    MaxGen      \* e.g. 2 (program generation counter across edits/seals)

VARIABLES
    \* Persistent + in-memory ProgramDB state
    dbBytes,            \* "B0" (orig), "B1" (patch A), "B2" (manual/deferred edit or patch B)
    durableDbBytes,     \* "B0" | "B1" | "B2" (persisted .rep bytes on disk!)
    dbInst,             \* 1..MaxInst (ProgramDB instance fingerprint)
    dbDirty,            \* BOOLEAN (TRUE when dbBytes has unsaved in-memory mutations)

    \* Persistent PatchJournal state for Op A (B0 -> B1) and Op B (on top of A)
    opAStatus,          \* "none" | "pending" | "applied" | "reverting" | "reverted"
    opAOrig,            \* "B0"
    opAPatched,         \* "B1"
    opAInst,            \* 0..MaxInst
    opBStatus,          \* "none" | "applied" | "reverted"
    opBOrig,            \* "B0" | "B1" | "B2"
    opBPatched,         \* "B2"
    opBInst,            \* 0..MaxInst

    \* Persistent DecompileCache (.mcp_decomp.sqlite3 + .untrusted marker)
    cacheSchemaV2,      \* BOOLEAN (FALSE models legacy 3ecd8bd DB or unlinked DB)
    cacheEpoch,         \* 0..MaxEpoch
    cacheInvalidated,   \* BOOLEAN (meta['invalidated'] == 1)
    cacheLastGen,       \* 0..MaxGen (meta['last_generation'])
    cacheSealedGen,     \* -1..MaxGen (-1 = unsealed; >=0 = meta['clean_generation'])
    cacheHasRow,        \* BOOLEAN
    cacheRowEpoch,      \* 0..MaxEpoch
    cacheRowGen,        \* 0..MaxGen (entries.generation)
    cacheRowBytes,      \* "B0" | "B1" | "B2" (bytes the cached C was compiled from!)
    diskUntrusted,      \* BOOLEAN (<db>.untrusted persistent marker on disk)

    \* Volatile in-memory state (wiped on CrashRestart!)
    sessionOpen,        \* BOOLEAN (ProgramWorkspace has program open)
    memGen,             \* 0..MaxGen (search_index._PROGRAM_GENERATIONS[pid], resets to 0 on crash)
    memUntrusted,       \* BOOLEAN (_UNTRUSTED_PATHS in memory)
    lastReadStale,      \* BOOLEAN: TRUE if a read ever serves cached C for wrong dbBytes!
    pc                  \* "idle" | "applyJ" | "applyS" | "revertJ" | "revertS"

vars == <<dbBytes, durableDbBytes, dbInst, dbDirty,
          opAStatus, opAOrig, opAPatched, opAInst,
          opBStatus, opBOrig, opBPatched, opBInst,
          cacheSchemaV2, cacheEpoch, cacheInvalidated, cacheLastGen, cacheSealedGen,
          cacheHasRow, cacheRowEpoch, cacheRowGen, cacheRowBytes, diskUntrusted,
          sessionOpen, memGen, memUntrusted, lastReadStale, pc>>

OpAMeta == <<opAOrig, opAPatched, opAInst>>
OpB == <<opBStatus, opBOrig, opBPatched, opBInst>>
JournalVars == <<opAStatus, opAOrig, opAPatched, opAInst,
                 opBStatus, opBOrig, opBPatched, opBInst>>
CacheVars == <<cacheSchemaV2, cacheEpoch, cacheInvalidated, cacheLastGen, cacheSealedGen,
               cacheHasRow, cacheRowEpoch, cacheRowGen, cacheRowBytes, diskUntrusted, memUntrusted>>

ByteVals == {"B0", "B1", "B2"}

IsTrustedMeta ==
    /\ cacheSchemaV2
    /\ cacheEpoch >= 1

CanHonourSeal ==
    /\ ~memUntrusted
    /\ ~diskUntrusted
    /\ IsTrustedMeta
    /\ ~cacheInvalidated
    /\ cacheSealedGen >= 0
    /\ cacheSealedGen = cacheLastGen

Init ==
    /\ dbBytes = "B0"
    /\ durableDbBytes = "B0"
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
    \* Nondeterministically start with either clean v2 cache (epoch 1) OR legacy 3ecd8bd cache (epoch 0)!
    /\ cacheSchemaV2 \in BOOLEAN
    /\ cacheEpoch = IF cacheSchemaV2 THEN 1 ELSE 0
    /\ cacheInvalidated = FALSE
    /\ cacheLastGen = 0
    /\ cacheSealedGen = -1
    /\ cacheHasRow \in BOOLEAN
    /\ cacheRowEpoch = cacheEpoch
    /\ cacheRowGen = 0
    /\ cacheRowBytes = "B0"
    /\ diskUntrusted = FALSE
    /\ sessionOpen = TRUE
    /\ memGen = 0
    /\ memUntrusted = FALSE
    /\ lastReadStale = FALSE
    /\ pc = "idle"

\* ---------------------------------------------------------------------------
\* Decompile Cache Read & Populate (schema v2 + epoch + generation + seal)
\* ---------------------------------------------------------------------------
DecompileRead ==
    /\ sessionOpen
    /\ IF memUntrusted \/ diskUntrusted THEN
           /\ memUntrusted' = TRUE
           /\ lastReadStale' = FALSE
           /\ UNCHANGED <<cacheSchemaV2, cacheEpoch, cacheInvalidated, cacheLastGen, cacheSealedGen,
                          cacheHasRow, cacheRowEpoch, cacheRowGen, cacheRowBytes, diskUntrusted>>
       ELSE IF ~IsTrustedMeta \/ cacheInvalidated \/ memGen < cacheLastGen THEN
           \* Legacy DB, invalidated DB, or generation regression -> purged & miss!
           /\ cacheSchemaV2' = TRUE
           /\ cacheEpoch' = IF cacheEpoch < MaxEpoch THEN cacheEpoch + 1 ELSE cacheEpoch
           /\ cacheInvalidated' = ~IsTrustedMeta
           /\ cacheLastGen' = IF IsTrustedMeta THEN memGen ELSE 0
           /\ cacheSealedGen' = -1
           /\ cacheHasRow' = FALSE
           /\ lastReadStale' = FALSE
           /\ UNCHANGED <<cacheRowEpoch, cacheRowGen, cacheRowBytes, diskUntrusted, memUntrusted>>
       ELSE IF ~cacheHasRow \/ cacheRowEpoch # cacheEpoch \/ cacheRowGen # memGen THEN
           /\ lastReadStale' = FALSE
           /\ UNCHANGED CacheVars
       ELSE
           \* Cache hit: check if cached C matches actual live dbBytes!
           /\ lastReadStale' = (cacheRowBytes # dbBytes)
           /\ UNCHANGED CacheVars
    /\ UNCHANGED <<dbBytes, durableDbBytes, dbInst, dbDirty, JournalVars, sessionOpen, memGen, pc>>

DecompilePut ==
    /\ sessionOpen
    /\ IF memUntrusted \/ diskUntrusted \/ ~IsTrustedMeta \/ cacheInvalidated \/ memGen < cacheLastGen THEN
           /\ cacheEpoch < MaxEpoch
           /\ cacheSchemaV2' = TRUE
           /\ cacheEpoch' = cacheEpoch + 1
           /\ cacheInvalidated' = FALSE
           /\ cacheLastGen' = memGen
           /\ cacheSealedGen' = -1
           /\ cacheHasRow' = TRUE
           /\ cacheRowEpoch' = cacheEpoch + 1
           /\ cacheRowGen' = memGen
           /\ cacheRowBytes' = dbBytes
           /\ diskUntrusted' = FALSE
           /\ memUntrusted' = FALSE
       ELSE
           /\ cacheSchemaV2' = TRUE
           /\ cacheEpoch' = cacheEpoch
           /\ cacheInvalidated' = FALSE
           /\ cacheLastGen' = memGen
           /\ cacheSealedGen' = -1     \* Any write voids any prior seal!
           /\ cacheHasRow' = TRUE
           /\ cacheRowEpoch' = cacheEpoch
           /\ cacheRowGen' = memGen
           /\ cacheRowBytes' = dbBytes
           /\ UNCHANGED <<diskUntrusted, memUntrusted>>
    /\ UNCHANGED <<dbBytes, durableDbBytes, dbInst, dbDirty, JournalVars,
                   sessionOpen, memGen, lastReadStale, pc>>

\* Helper: 3-tier fail-closed decompile cache invalidation (used before saving dirty
\* ProgramDB AND when opening/restoring an unsealed cache after a crash).
InvalidateCacheOk ==
    \/ \* Case (a): SQLite meta epoch bump + DELETE FROM entries + clear clean_generation
       /\ cacheEpoch < MaxEpoch
       /\ cacheSchemaV2' = TRUE
       /\ cacheEpoch' = cacheEpoch + 1
       /\ cacheInvalidated' = TRUE
       /\ cacheSealedGen' = -1
       /\ cacheHasRow' = FALSE
       /\ diskUntrusted' = FALSE
       /\ memUntrusted' = FALSE
       /\ UNCHANGED <<cacheLastGen, cacheRowEpoch, cacheRowGen, cacheRowBytes>>
    \/ \* Case (b): SQLite fails, unlink/rename quarantine removes DB & seal from disk
       /\ cacheSchemaV2' = FALSE
       /\ cacheEpoch' = 0
       /\ cacheInvalidated' = FALSE
       /\ cacheLastGen' = 0
       /\ cacheSealedGen' = -1
       /\ cacheHasRow' = FALSE
       /\ diskUntrusted' = FALSE
       /\ memUntrusted' = TRUE
       /\ UNCHANGED <<cacheRowEpoch, cacheRowGen, cacheRowBytes>>
    \/ \* Case (c): SQLite + unlink both fail, persistent <db>.untrusted marker succeeds
       /\ diskUntrusted' = TRUE
       /\ memUntrusted' = TRUE
       /\ UNCHANGED <<cacheSchemaV2, cacheEpoch, cacheInvalidated, cacheLastGen, cacheSealedGen,
                      cacheHasRow, cacheRowEpoch, cacheRowGen, cacheRowBytes>>

BumpMemGen ==
    memGen' = IF memGen < MaxGen THEN memGen + 1 ELSE memGen

\* ---------------------------------------------------------------------------
\* Unsaved in-memory edits (models BOTH generation-0 unsaved mutations AND
\* deferred saves where DecompilePut can persist C(unsaved) before CrashRestart!)
\* ---------------------------------------------------------------------------
UnsavedEditAtCurrentGen ==
    \* Models the generation-0 / unbumped crash gap: in-memory ProgramDB mutates (dbDirty=TRUE)
    \* and invalidates cache WITHOUT bumping memGen (memGen can still be 0!), allowing
    \* DecompilePut to cache C("B2") at generation=0 while durableDbBytes is still "B0"/"B1".
    /\ sessionOpen
    /\ pc = "idle"
    /\ opAStatus \in {"none", "applied"}
    /\ ~dbDirty
    /\ dbBytes \in {"B0", "B1"}
    /\ InvalidateCacheOk
    /\ dbBytes' = "B2"
    /\ dbDirty' = TRUE
    /\ UNCHANGED <<durableDbBytes, dbInst, JournalVars, sessionOpen, memGen, lastReadStale, pc>>

DeferredSaveEditBumped ==
    \* Models function_create(..., defer_save=True): invalidates cache, bumps memGen,
    \* mutates live dbBytes while durableDbBytes stays unchanged until timer flushes.
    /\ sessionOpen
    /\ pc = "idle"
    /\ opAStatus \in {"none", "applied"}
    /\ ~dbDirty
    /\ dbBytes \in {"B0", "B1"}
    /\ memGen < MaxGen
    /\ InvalidateCacheOk
    /\ dbBytes' = "B2"
    /\ dbDirty' = TRUE
    /\ memGen' = memGen + 1
    /\ UNCHANGED <<durableDbBytes, dbInst, JournalVars, sessionOpen, lastReadStale, pc>>

FlushDirtySave ==
    /\ sessionOpen
    /\ pc = "idle"
    /\ dbDirty
    /\ InvalidateCacheOk
    /\ durableDbBytes' = dbBytes
    /\ dbDirty' = FALSE
    /\ UNCHANGED <<dbBytes, dbInst, JournalVars, sessionOpen, memGen, lastReadStale, pc>>

\* ---------------------------------------------------------------------------
\* Clean Close (seals ONLY when ~dbDirty and cache meta is clean & matching)
\* and Session Restore / Fresh Open (single-use durable seal consumption)
\* ---------------------------------------------------------------------------
CleanClose ==
    /\ sessionOpen
    /\ pc = "idle"
    /\ IF dbDirty THEN
           \* runtime.py close(): dirty program invalidates cache, saves ProgramDB, does NOT seal
           /\ InvalidateCacheOk
           /\ durableDbBytes' = dbBytes
           /\ dbDirty' = FALSE
           /\ sessionOpen' = FALSE
           /\ UNCHANGED <<dbBytes, dbInst, JournalVars, memGen, lastReadStale, pc>>
       ELSE
           /\ sessionOpen' = FALSE
           /\ IF (~memUntrusted /\ ~diskUntrusted /\ IsTrustedMeta /\ ~cacheInvalidated /\ cacheLastGen = memGen)
              THEN cacheSealedGen' \in {-1, memGen}   \* Seal succeeds (memGen) or best-effort fails (-1)
              ELSE cacheSealedGen' = cacheSealedGen
           /\ UNCHANGED <<dbBytes, durableDbBytes, dbInst, dbDirty, JournalVars,
                          cacheSchemaV2, cacheEpoch, cacheInvalidated, cacheLastGen,
                          cacheHasRow, cacheRowEpoch, cacheRowGen, cacheRowBytes,
                          diskUntrusted, memGen, memUntrusted, lastReadStale, pc>>

RestoreSession ==
    \* Models ProgramWorkspace._restore_from_manifest (honour=True)
    /\ ~sessionOpen
    /\ pc = "idle"
    /\ \/ \* Valid seal present & durably deleted BEFORE returning floor -> seed generation!
          /\ CanHonourSeal
          /\ cacheSealedGen' = -1
          /\ memGen' = IF cacheSealedGen > memGen THEN cacheSealedGen ELSE memGen
          /\ sessionOpen' = TRUE
          /\ UNCHANGED <<dbBytes, durableDbBytes, dbInst, dbDirty, JournalVars,
                         cacheSchemaV2, cacheEpoch, cacheInvalidated, cacheLastGen,
                         cacheHasRow, cacheRowEpoch, cacheRowGen, cacheRowBytes,
                         diskUntrusted, memUntrusted, lastReadStale, pc>>
       \/ \* Unsealed (crashed — including at gen 0!) or seal delete failed -> fail-closed invalidate!
          /\ InvalidateCacheOk
          /\ sessionOpen' = TRUE
          /\ UNCHANGED <<dbBytes, durableDbBytes, dbInst, dbDirty, JournalVars, memGen, lastReadStale, pc>>

OpenFreshSession ==
    \* Models ProgramWorkspace.open_program (honour=False): always consumes & invalidates cache
    /\ ~sessionOpen
    /\ pc = "idle"
    /\ InvalidateCacheOk
    /\ sessionOpen' = TRUE
    /\ UNCHANGED <<dbBytes, durableDbBytes, dbInst, dbDirty, JournalVars, memGen, lastReadStale, pc>>

\* ---------------------------------------------------------------------------
\* Patch A: non-atomic two-phase pending journal -> DB save -> mark_applied
\* ---------------------------------------------------------------------------
ApplyOpAPending ==
    /\ sessionOpen
    /\ pc = "idle"
    /\ opAStatus = "none"
    /\ opBStatus = "none"
    /\ ~dbDirty
    /\ dbBytes = "B0"
    /\ opAStatus' = "pending"
    /\ opAOrig' = dbBytes
    /\ opAPatched' = "B1"
    /\ opAInst' = dbInst
    /\ pc' = "applyJ"
    /\ UNCHANGED <<dbBytes, durableDbBytes, dbInst, dbDirty, OpB, CacheVars, sessionOpen, memGen, lastReadStale>>

ApplySaveA ==
    /\ sessionOpen
    /\ pc = "applyJ"
    /\ InvalidateCacheOk
    /\ dbBytes' = opAPatched
    /\ durableDbBytes' = opAPatched
    /\ dbDirty' = FALSE
    /\ BumpMemGen
    /\ pc' = "applyS"
    /\ UNCHANGED <<dbInst, opAStatus, OpAMeta, OpB, sessionOpen, lastReadStale>>

ApplyMarkA ==
    /\ sessionOpen
    /\ pc = "applyS"
    /\ opAStatus' = "applied"
    /\ pc' = "idle"
    /\ UNCHANGED <<dbBytes, durableDbBytes, dbInst, dbDirty, OpAMeta, OpB, CacheVars, sessionOpen, memGen, lastReadStale>>

\* ---------------------------------------------------------------------------
\* Manual synchronous edit (e.g. memory_patch) or Patch B on top of Op A
\* ---------------------------------------------------------------------------
ManualEditToB2 ==
    /\ sessionOpen
    /\ pc = "idle"
    /\ opAStatus \notin {"pending", "reverting"}
    /\ dbBytes = "B1"
    /\ InvalidateCacheOk
    /\ dbBytes' = "B2"
    /\ durableDbBytes' = "B2"
    /\ dbDirty' = FALSE
    /\ BumpMemGen
    /\ UNCHANGED <<dbInst, JournalVars, sessionOpen, lastReadStale, pc>>

ApplyOpB ==
    /\ sessionOpen
    /\ pc = "idle"
    /\ opAStatus = "applied"
    /\ opBStatus = "none"
    /\ ~dbDirty
    /\ dbBytes \in {"B1", "B2"}
    /\ InvalidateCacheOk
    /\ opBOrig' = dbBytes
    /\ opBPatched' = "B2"
    /\ opBInst' = dbInst
    /\ opBStatus' = "applied"
    /\ dbBytes' = "B2"
    /\ durableDbBytes' = "B2"
    /\ dbDirty' = FALSE
    /\ BumpMemGen
    /\ UNCHANGED <<dbInst, opAStatus, opAOrig, opAPatched, opAInst, sessionOpen, lastReadStale, pc>>

RevertOpB ==
    /\ sessionOpen
    /\ pc = "idle"
    /\ opBStatus = "applied"
    /\ opBInst = dbInst
    /\ ~dbDirty
    /\ dbBytes = opBPatched
    /\ InvalidateCacheOk
    /\ dbBytes' = opBOrig
    /\ durableDbBytes' = opBOrig
    /\ opBStatus' = "reverted"
    /\ dbDirty' = FALSE
    /\ BumpMemGen
    /\ UNCHANGED <<dbInst, opAStatus, opAOrig, opAPatched, opAInst,
                   opBOrig, opBPatched, opBInst, sessionOpen, lastReadStale, pc>>

RevertIntentA ==
    /\ sessionOpen
    /\ pc = "idle"
    /\ opAStatus \in {"applied", "pending", "reverting"}
    /\ opBStatus # "applied"
    /\ opAInst = dbInst
    /\ ~dbDirty
    /\ dbBytes = opAPatched
    /\ opAStatus' = "reverting"
    /\ pc' = "revertJ"
    /\ UNCHANGED <<dbBytes, durableDbBytes, dbInst, dbDirty, OpAMeta, OpB, CacheVars, sessionOpen, memGen, lastReadStale>>

RevertSaveA ==
    /\ sessionOpen
    /\ pc = "revertJ"
    /\ InvalidateCacheOk
    /\ dbBytes' = opAOrig
    /\ durableDbBytes' = opAOrig
    /\ dbDirty' = FALSE
    /\ BumpMemGen
    /\ pc' = "revertS"
    /\ UNCHANGED <<dbInst, opAStatus, OpAMeta, OpB, sessionOpen, lastReadStale>>

RevertMarkA ==
    /\ sessionOpen
    /\ \/ pc = "revertS"
       \/ /\ pc = "idle"
          /\ opAStatus \in {"pending", "reverting"}
          /\ opAInst = dbInst
          /\ ~dbDirty
          /\ dbBytes = opAOrig
    /\ opAStatus' = "reverted"
    /\ pc' = "idle"
    /\ UNCHANGED <<dbBytes, durableDbBytes, dbInst, dbDirty, OpAMeta, OpB, CacheVars, sessionOpen, memGen, lastReadStale>>

\* ---------------------------------------------------------------------------
\* ProgramDB instance replacement & Process Crash / Restart
\* ---------------------------------------------------------------------------
ReplaceProgramInstance ==
    /\ sessionOpen
    /\ pc = "idle"
    /\ dbInst < MaxInst
    /\ InvalidateCacheOk
    /\ dbInst' = dbInst + 1
    /\ dbBytes' = "B2"
    /\ durableDbBytes' = "B2"
    /\ dbDirty' = FALSE
    /\ BumpMemGen
    /\ UNCHANGED <<JournalVars, sessionOpen, lastReadStale, pc>>

CrashRestart ==
    \* Volatile memory cleared; unsaved in-memory ProgramDB mutations lost (reverts to durableDbBytes)!
    /\ dbBytes' = durableDbBytes
    /\ dbDirty' = FALSE
    /\ sessionOpen' = FALSE
    /\ memGen' = 0
    /\ memUntrusted' = FALSE
    /\ lastReadStale' = FALSE
    /\ pc' = "idle"
    /\ UNCHANGED <<durableDbBytes, dbInst, JournalVars,
                   cacheSchemaV2, cacheEpoch, cacheInvalidated, cacheLastGen, cacheSealedGen,
                   cacheHasRow, cacheRowEpoch, cacheRowGen, cacheRowBytes, diskUntrusted>>

Next ==
    \/ DecompileRead \/ DecompilePut
    \/ UnsavedEditAtCurrentGen \/ DeferredSaveEditBumped \/ FlushDirtySave
    \/ CleanClose \/ RestoreSession \/ OpenFreshSession
    \/ ApplyOpAPending \/ ApplySaveA \/ ApplyMarkA
    \/ ManualEditToB2 \/ ApplyOpB \/ RevertOpB
    \/ RevertIntentA \/ RevertSaveA \/ RevertMarkA
    \/ ReplaceProgramInstance \/ CrashRestart

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------
TypeOK ==
    /\ dbBytes \in ByteVals
    /\ durableDbBytes \in ByteVals
    /\ dbInst \in 1..MaxInst
    /\ dbDirty \in BOOLEAN
    /\ (~dbDirty) => (dbBytes = durableDbBytes)
    /\ opAStatus \in {"none", "pending", "applied", "reverting", "reverted"}
    /\ opBStatus \in {"none", "applied", "reverted"}
    /\ cacheSchemaV2 \in BOOLEAN
    /\ cacheEpoch \in 0..MaxEpoch
    /\ cacheInvalidated \in BOOLEAN
    /\ cacheLastGen \in 0..MaxGen
    /\ cacheSealedGen \in -1..MaxGen
    /\ cacheHasRow \in BOOLEAN
    /\ cacheRowEpoch \in 0..MaxEpoch
    /\ cacheRowGen \in 0..MaxGen
    /\ cacheRowBytes \in ByteVals
    /\ diskUntrusted \in BOOLEAN
    /\ sessionOpen \in BOOLEAN
    /\ memGen \in 0..MaxGen
    /\ memUntrusted \in BOOLEAN
    /\ lastReadStale \in BOOLEAN
    /\ pc \in {"idle", "applyJ", "applyS", "revertJ", "revertS"}

\* 1. Never serve stale cached pseudocode across saves, unsaved gen-0/deferred crashes, failures, or restarts
NoStaleDecompileCacheRead ==
    ~lastReadStale

\* 2. Any sealed cache that would be honoured on restore strictly matches durable ProgramDB bytes on disk
SealedCacheMatchesDurableBytes ==
    (CanHonourSeal /\ cacheHasRow /\ cacheRowEpoch = cacheEpoch /\ cacheRowGen = cacheLastGen)
        => (cacheRowBytes = durableDbBytes)

\* 3. Pending or applied Op A always remembers true pre-patch original bytes ("B0")
OriginalBytesPreserved ==
    (opAStatus \in {"pending", "applied", "reverting", "reverted"}) => (opAOrig = "B0")

\* 4. Op A is never reverted while overlapping Op B is still active (strict reverse order)
NoOutOfOrderRevert ==
    (opAStatus = "reverted") => (opBStatus # "applied")

\* 5. Replacing ProgramDB instance never lets Op A revert overwrite the new instance's bytes
NoCrossInstanceRevert ==
    (dbInst > 1 /\ opAInst = 1) => (durableDbBytes = "B2")

\* 6. Any unresolved (pending/reverting) op on the current instance is always at orig or patched on disk
UnresolvedIsRecoverable ==
    (opAStatus \in {"pending", "reverting"} /\ opAInst = dbInst)
        => durableDbBytes \in {opAOrig, opAPatched}

\* 7. A reverted op on the current instance has restored original bytes
RevertedMeansRestored ==
    (opAStatus = "reverted" /\ opAInst = dbInst) => (dbBytes = "B0" /\ durableDbBytes = "B0")

\* 8. An applied op on the current instance is never silently already back at baseline
AppliedIsNotAlreadyRestored ==
    (opAStatus = "applied" /\ opAInst = dbInst) => durableDbBytes # "B0"

=============================================================================
