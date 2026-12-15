package com.ghidramcp.unidbg;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BlockHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.memory.MemRegion;
import com.github.unidbg.memory.MemoryMap;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import unicorn.Arm64Const;
import unicorn.ArmConst;
import unicorn.UnicornConst;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Lightweight basic-block coverage collector, pre-entry snapshot controller, and environment-block
 * attribution runtime for {@code action="coverage_probe"}.
 */
final class CoverageProbeSupport {

    static final int DEFAULT_MAX_ROUNDS = 16;
    static final int MAX_ROUNDS_CAP = 128;
    static final int DEFAULT_STALL_ROUNDS = 4;
    static final int DEFAULT_MAX_BLOCKS = 65_536;
    static final int MAX_BLOCKS_CAP = 262_144;
    static final int DEFAULT_MAX_EDGES = 131_072;
    static final int MAX_EDGES_CAP = 524_288;
    static final int DEFAULT_MAX_ENV_BLOCKS = 256;
    static final int MAX_ENV_BLOCKS_CAP = 1_024;
    static final long DEFAULT_SNAPSHOT_MB = 64L;
    static final long MAX_SNAPSHOT_MB = 256L;
    static final int MAX_NEW_OFFSETS_PER_ROUND = 256;
    static final int MAX_PROP_VALUE_UTF8_BYTES = 91; // unidbg SystemPropertyHook.PROP_VALUE_MAX - 1
    static final int STACK_RESET_BELOW_SP = 48 * 1024;
    static final int STACK_RESET_ABOVE_SP = 16 * 1024;

    private static final int[] ARM64_SAVED_REGS = {
            Arm64Const.UC_ARM64_REG_X0, Arm64Const.UC_ARM64_REG_X1, Arm64Const.UC_ARM64_REG_X2, Arm64Const.UC_ARM64_REG_X3,
            Arm64Const.UC_ARM64_REG_X4, Arm64Const.UC_ARM64_REG_X5, Arm64Const.UC_ARM64_REG_X6, Arm64Const.UC_ARM64_REG_X7,
            Arm64Const.UC_ARM64_REG_X8, Arm64Const.UC_ARM64_REG_X9, Arm64Const.UC_ARM64_REG_X10, Arm64Const.UC_ARM64_REG_X11,
            Arm64Const.UC_ARM64_REG_X12, Arm64Const.UC_ARM64_REG_X13, Arm64Const.UC_ARM64_REG_X14, Arm64Const.UC_ARM64_REG_X15,
            Arm64Const.UC_ARM64_REG_X16, Arm64Const.UC_ARM64_REG_X17, Arm64Const.UC_ARM64_REG_X18, Arm64Const.UC_ARM64_REG_X19,
            Arm64Const.UC_ARM64_REG_X20, Arm64Const.UC_ARM64_REG_X21, Arm64Const.UC_ARM64_REG_X22, Arm64Const.UC_ARM64_REG_X23,
            Arm64Const.UC_ARM64_REG_X24, Arm64Const.UC_ARM64_REG_X25, Arm64Const.UC_ARM64_REG_X26, Arm64Const.UC_ARM64_REG_X27,
            Arm64Const.UC_ARM64_REG_X28, Arm64Const.UC_ARM64_REG_X29, Arm64Const.UC_ARM64_REG_X30,
            Arm64Const.UC_ARM64_REG_SP, Arm64Const.UC_ARM64_REG_PC, Arm64Const.UC_ARM64_REG_NZCV
    };

    private static final int[] ARM32_SAVED_REGS = {
            ArmConst.UC_ARM_REG_R0, ArmConst.UC_ARM_REG_R1, ArmConst.UC_ARM_REG_R2, ArmConst.UC_ARM_REG_R3,
            ArmConst.UC_ARM_REG_R4, ArmConst.UC_ARM_REG_R5, ArmConst.UC_ARM_REG_R6, ArmConst.UC_ARM_REG_R7,
            ArmConst.UC_ARM_REG_R8, ArmConst.UC_ARM_REG_R9, ArmConst.UC_ARM_REG_R10, ArmConst.UC_ARM_REG_R11,
            ArmConst.UC_ARM_REG_R12, ArmConst.UC_ARM_REG_SP, ArmConst.UC_ARM_REG_LR, ArmConst.UC_ARM_REG_PC,
            ArmConst.UC_ARM_REG_CPSR
    };

    private CoverageProbeSupport() {}

    /** Zero-boxing bounded open-addressed primitive {@code long} set for hot-path block/edge tracking. */
    static final class PrimitiveLongSet {
        private long[] table;
        private int mask;
        private int threshold;
        private int nonZeroCount;
        private boolean hasZero;
        private final int maxCapacity;
        private boolean truncated;

        PrimitiveLongSet(int initialCapacity, int maxCapacity) {
            this.maxCapacity = Math.max(1, maxCapacity);
            int cap = 16;
            int target = Math.min(Math.max(16, initialCapacity), 1 << 20);
            while (cap < target) {
                cap <<= 1;
            }
            this.table = new long[cap];
            this.mask = cap - 1;
            this.threshold = (int) (cap * 0.65f);
        }

        boolean add(long key) {
            if (key == 0L) {
                if (hasZero) return false;
                if (size() >= maxCapacity) {
                    truncated = true;
                    return false;
                }
                hasZero = true;
                return true;
            }
            long[] t = table;
            int m = mask;
            int idx = mix(key) & m;
            while (true) {
                long cur = t[idx];
                if (cur == 0L) {
                    if (size() >= maxCapacity) {
                        truncated = true;
                        return false;
                    }
                    t[idx] = key;
                    if (++nonZeroCount >= threshold) {
                        rehash();
                    }
                    return true;
                }
                if (cur == key) {
                    return false;
                }
                idx = (idx + 1) & m;
            }
        }

        boolean contains(long key) {
            if (key == 0L) return hasZero;
            long[] t = table;
            int m = mask;
            int idx = mix(key) & m;
            while (true) {
                long cur = t[idx];
                if (cur == 0L) return false;
                if (cur == key) return true;
                idx = (idx + 1) & m;
            }
        }

        int size() {
            return nonZeroCount + (hasZero ? 1 : 0);
        }

        boolean isTruncated() {
            return truncated;
        }

        long[] toSortedArray() {
            long[] out = new long[size()];
            int pos = 0;
            if (hasZero) {
                out[pos++] = 0L;
            }
            for (long v : table) {
                if (v != 0L) {
                    out[pos++] = v;
                }
            }
            Arrays.sort(out, 0, pos);
            return out;
        }

        private void rehash() {
            int newCap = table.length << 1;
            long[] next = new long[newCap];
            int nextMask = newCap - 1;
            for (long v : table) {
                if (v == 0L) continue;
                int idx = mix(v) & nextMask;
                while (next[idx] != 0L) {
                    idx = (idx + 1) & nextMask;
                }
                next[idx] = v;
            }
            this.table = next;
            this.mask = nextMask;
            this.threshold = (int) (newCap * 0.65f);
        }

        private static int mix(long k) {
            long z = k ^ (k >>> 33);
            z *= 0xff51afd7ed558ccdL;
            z ^= (z >>> 33);
            return (int) z;
        }
    }

    /** Block-level coverage collector sharing a single Unicorn {@link BlockHook} with insn counting. */
    static final class CoverageCollector {
        final long modBase;
        final long modEnd;
        final boolean isArm32;
        final PrimitiveLongSet hitBlocks;
        final PrimitiveLongSet hitEdges;
        final long roundMaxInsns;

        volatile boolean recordingEnabled;
        long prevOffset = -1L;
        volatile long lastBlockOffset = -1L;
        int initBlockCount = 0;

        int roundNewBlocks = 0;
        int roundNewEdges = 0;
        final long[] roundNewBlockSample = new long[MAX_NEW_OFFSETS_PER_ROUND];
        int roundNewBlockSampleCount = 0;
        long roundInsns = 0L;
        volatile boolean roundInsnLimitHit = false;

        CoverageCollector(long modBase, long modEnd, boolean isArm32, int maxBlocks, int maxEdges, long roundMaxInsns) {
            this.modBase = modBase;
            this.modEnd = modEnd;
            this.isArm32 = isArm32;
            this.hitBlocks = new PrimitiveLongSet(Math.min(maxBlocks, 4096), maxBlocks);
            this.hitEdges = new PrimitiveLongSet(Math.min(maxEdges, 8192), maxEdges);
            this.roundMaxInsns = Math.max(0L, roundMaxInsns);
        }

        void beginInit(boolean includeInit) {
            this.prevOffset = -1L;
            this.recordingEnabled = includeInit;
        }

        void finishInit() {
            this.initBlockCount = hitBlocks.size();
            this.recordingEnabled = false;
            this.prevOffset = -1L;
        }

        void beginRound() {
            this.prevOffset = -1L;
            this.roundNewBlocks = 0;
            this.roundNewEdges = 0;
            this.roundNewBlockSampleCount = 0;
            this.roundInsns = 0L;
            this.roundInsnLimitHit = false;
            this.recordingEnabled = true;
        }

        void endRound() {
            this.recordingEnabled = false;
        }

        @FunctionalInterface
        interface InsnCallback {
            boolean onInstructions(long delta);
        }

        void installHook(Backend backend, InsnCallback budgetCallback, AtomicReference<UnHook> hookRefOut) {
            backend.hook_add_new(new BlockHook() {
                @Override
                public void hookBlock(Backend b, long address, int size, Object user) {
                    if (size > 0) {
                        boolean thumb = isArm32 && ((address & 1L) != 0L || isThumb(b));
                        long est = Math.max(1L, size / (thumb ? 2 : 4));
                        if (budgetCallback != null && budgetCallback.onInstructions(est)) {
                            b.emu_stop();
                        }
                        if (recordingEnabled && roundMaxInsns > 0L) {
                            roundInsns += est;
                            if (roundInsns >= roundMaxInsns) {
                                roundInsnLimitHit = true;
                                b.emu_stop();
                            }
                        }
                    }
                    if (!recordingEnabled) {
                        return;
                    }
                    long cleanAddr = isArm32 ? (address & ~1L) : address;
                    if (Long.compareUnsigned(cleanAddr, modBase) < 0 || Long.compareUnsigned(cleanAddr, modEnd) >= 0) {
                        return;
                    }
                    long offset = cleanAddr - modBase;
                    lastBlockOffset = offset;
                    if (hitBlocks.add(offset)) {
                        roundNewBlocks++;
                        if (roundNewBlockSampleCount < roundNewBlockSample.length) {
                            roundNewBlockSample[roundNewBlockSampleCount++] = offset;
                        }
                    }
                    if (prevOffset >= 0L) {
                        long edgeKey = ((prevOffset & 0xFFFFFFFFL) << 32) | (offset & 0xFFFFFFFFL);
                        if (hitEdges.add(edgeKey)) {
                            roundNewEdges++;
                        }
                    }
                    prevOffset = offset;
                }

                @Override
                public void onAttach(UnHook unHook) {
                    if (hookRefOut != null) {
                        hookRefOut.set(unHook);
                    }
                }

                @Override
                public void detach() {}
            }, modBase, modEnd, null);
        }

        JsonArray sortedHitBlockOffsetsJson() {
            long[] sorted = hitBlocks.toSortedArray();
            JsonArray arr = new JsonArray(sorted.length);
            for (long off : sorted) {
                arr.add(hex(off));
            }
            return arr;
        }

        JsonArray roundNewBlockOffsetsJson() {
            JsonArray arr = new JsonArray(roundNewBlockSampleCount);
            for (int i = 0; i < roundNewBlockSampleCount; i++) {
                arr.add(hex(roundNewBlockSample[i]));
            }
            return arr;
        }
    }

    /** Environment-block attribution event and per-round env_overrides resolver. */
    record EnvBlockEvent(String kind, String signatureOrPath, Long callerOffset, int roundIndex) {
        JsonObject toJson() {
            JsonObject obj = new JsonObject();
            obj.addProperty("kind", kind);
            obj.addProperty("signature_or_path", signatureOrPath);
            if (callerOffset != null) {
                obj.addProperty("caller_offset", hex(callerOffset));
            } else {
                obj.add("caller_offset", JsonNull.INSTANCE);
            }
            obj.addProperty("round_index", roundIndex);
            return obj;
        }
    }

    static final class EnvBlockTracker {
        final int maxEnvBlocks;
        final Map<String, String> profileVars;
        final Map<String, String> baseProps;
        final Map<String, byte[]> baseFiles;

        private final List<EnvBlockEvent> events = new ArrayList<>();
        private final Set<String> dedupKeys = new HashSet<>();
        private boolean truncated = false;

        volatile Emulator<?> emulator;
        volatile Module module;
        volatile CoverageCollector collector;
        volatile int currentRound = -1;
        volatile int currentRoundEnvBlockCount = 0;
        volatile boolean currentRoundUnimplementedSyscall = false;
        volatile Map<String, String> roundProps = Collections.emptyMap();
        volatile Map<String, byte[]> roundFiles = Collections.emptyMap();

        EnvBlockTracker(int maxEnvBlocks, Map<String, String> profileVars, JsonObject baseEnvOverrides) {
            this.maxEnvBlocks = Math.max(1, maxEnvBlocks);
            this.profileVars = profileVars != null ? profileVars : Collections.emptyMap();
            this.baseProps = parsePropsOverride(baseEnvOverrides);
            this.baseFiles = parseFilesOverride(baseEnvOverrides);
        }

        void beginRound(int roundIndex, JsonObject roundEnvOverrides) {
            this.currentRound = roundIndex;
            this.currentRoundEnvBlockCount = 0;
            this.currentRoundUnimplementedSyscall = false;
            this.roundProps = parsePropsOverride(roundEnvOverrides);
            this.roundFiles = parseFilesOverride(roundEnvOverrides);
        }

        void clearRoundOverrides() {
            this.roundProps = Collections.emptyMap();
            this.roundFiles = Collections.emptyMap();
        }

        void record(String kind, String signatureOrPath, Emulator<?> emuOverride) {
            if (kind == null || signatureOrPath == null) return;
            Emulator<?> emu = emuOverride != null ? emuOverride : this.emulator;
            Long callerOff = resolveCallerOffset(emu, this.module, this.collector);
            int round = this.currentRound;
            String key = round + "|" + kind + "|" + signatureOrPath + "|" + (callerOff != null ? callerOff : -1L);
            synchronized (this) {
                if (!dedupKeys.add(key)) {
                    return;
                }
                if (events.size() < maxEnvBlocks) {
                    events.add(new EnvBlockEvent(kind, signatureOrPath, callerOff, round));
                    currentRoundEnvBlockCount++;
                } else {
                    truncated = true;
                }
            }
        }

        void markUnimplementedSyscall(int nr, Emulator<?> emuOverride) {
            currentRoundUnimplementedSyscall = true;
            record("unimplemented_syscall", "syscall:" + nr + " (0x" + Integer.toHexString(nr) + ")", emuOverride);
        }

        /**
         * Resolves an Android system property against per-round overrides, job-level overrides, and
         * built-in device profile defaults. Records {@code missing_system_property} when absent.
         */
        String resolveProperty(String key, Emulator<?> emuOverride) {
            if (key == null || key.isEmpty()) return null;
            Map<String, String> rp = this.roundProps;
            if (rp.containsKey(key)) {
                String v = rp.get(key);
                if (v == null) {
                    record("missing_system_property", key, emuOverride);
                    return null;
                }
                return clampPropValue(v);
            }
            if (baseProps.containsKey(key)) {
                String v = baseProps.get(key);
                if (v == null) {
                    record("missing_system_property", key, emuOverride);
                    return null;
                }
                return clampPropValue(v);
            }
            String profileVal = lookupProfileProperty(profileVars, key);
            if (profileVal != null) {
                return clampPropValue(profileVal);
            }
            record("missing_system_property", key, emuOverride);
            return null;
        }

        byte[] resolveFile(String pathname) {
            if (pathname == null) return null;
            Map<String, byte[]> rf = this.roundFiles;
            if (rf.containsKey(pathname)) {
                return rf.get(pathname);
            }
            return baseFiles.get(pathname);
        }

        synchronized boolean isTruncated() {
            return truncated;
        }

        synchronized JsonArray toJsonArray() {
            JsonArray arr = new JsonArray(events.size());
            for (EnvBlockEvent ev : events) {
                arr.add(ev.toJson());
            }
            return arr;
        }

        private static String clampPropValue(String val) {
            byte[] utf8 = val.getBytes(StandardCharsets.UTF_8);
            if (utf8.length <= MAX_PROP_VALUE_UTF8_BYTES) {
                return val;
            }
            int end = MAX_PROP_VALUE_UTF8_BYTES;
            while (end > 0 && (utf8[end] & 0xC0) == 0x80) {
                end--;
            }
            return new String(utf8, 0, end, StandardCharsets.UTF_8);
        }

        private static String lookupProfileProperty(Map<String, String> pv, String key) {
            if (pv == null || pv.isEmpty()) return null;
            return switch (key) {
                case "ro.product.model" -> pv.get("model");
                case "ro.product.brand" -> pv.get("brand");
                case "ro.product.manufacturer" -> pv.get("manufacturer");
                case "ro.product.device" -> pv.get("device");
                case "ro.product.name" -> pv.get("product");
                case "ro.product.board" -> pv.get("board");
                case "ro.hardware" -> pv.get("hardware");
                case "ro.build.version.sdk" -> pv.get("sdk_int");
                case "ro.build.version.release" -> pv.get("release");
                case "ro.product.cpu.abi" -> pv.get("abi");
                case "ro.build.fingerprint" -> pv.get("fingerprint");
                default -> null;
            };
        }
    }

    /** Pre-entry state snapshot supporting verified full writable memory + CPU context or register/stack reset. */
    static final class RoundSnapshot {
        record RegionBytes(long base, byte[] data) {}

        final String mode;
        final long cpuContextHandle;
        final long savedStackPoint;
        final Map<Integer, Long> fallbackRegs;
        final List<RegionBytes> regions;
        final long totalBytes;
        final boolean truncated;
        final boolean contextSaved;
        int restoreFailures = 0;

        private long liveContextHandle;

        private RoundSnapshot(
                String mode, long cpuContextHandle, long savedStackPoint,
                Map<Integer, Long> fallbackRegs, List<RegionBytes> regions,
                long totalBytes, boolean truncated, boolean contextSaved
        ) {
            this.mode = mode;
            this.cpuContextHandle = cpuContextHandle;
            this.liveContextHandle = cpuContextHandle;
            this.savedStackPoint = savedStackPoint;
            this.fallbackRegs = fallbackRegs;
            this.regions = regions;
            this.totalBytes = totalBytes;
            this.truncated = truncated;
            this.contextSaved = contextSaved;
        }

        static RoundSnapshot capture(Emulator<?> emulator, Module module, String requestedMode, long capBytes) {
            String req = requestedMode == null ? "auto" : requestedMode.trim().toLowerCase(Locale.ROOT);
            if ("none".equals(req)) {
                return new RoundSnapshot("none", 0L, safeStackPoint(emulator), Collections.emptyMap(),
                        Collections.emptyList(), 0L, false, false);
            }

            Backend backend = emulator.getBackend();
            long savedSp = safeStackPoint(emulator);
            long ctxHandle = 0L;
            boolean ctxSaved = false;
            Map<Integer, Long> fallbackRegs = Collections.emptyMap();
            try {
                ctxHandle = backend.context_alloc();
                if (ctxHandle != 0L) {
                    backend.context_save(ctxHandle);
                    ctxSaved = true;
                }
            } catch (Throwable ignored) {
                if (ctxHandle != 0L) {
                    try { backend.context_free(ctxHandle); } catch (Throwable ignored2) {}
                    ctxHandle = 0L;
                }
                fallbackRegs = captureManualRegisters(backend, emulator.is64Bit());
            }

            if ("auto".equals(req) || "full_mem_snapshot".equals(req)) {
                boolean[] memTrunc = new boolean[1];
                List<RegionBytes> fullRegions = snapshotAllWritableMemory(emulator, module, capBytes, memTrunc);
                if (ctxSaved && !memTrunc[0] && !fullRegions.isEmpty()) {
                    long bytes = 0L;
                    for (RegionBytes rb : fullRegions) bytes += rb.data.length;
                    return new RoundSnapshot("full_mem_snapshot", ctxHandle, savedSp, fallbackRegs,
                            fullRegions, bytes, false, true);
                }
                // Full snapshot could not be guaranteed cleanly: never fake it; fall back honestly to register_stack_reset
                List<RegionBytes> stackWindow = captureStackWindow(emulator, savedSp);
                long bytes = 0L;
                for (RegionBytes rb : stackWindow) bytes += rb.data.length;
                return new RoundSnapshot("register_stack_reset", ctxHandle, savedSp, fallbackRegs,
                        stackWindow, bytes, memTrunc[0], ctxSaved);
            }

            // Explicit "register_stack_reset"
            List<RegionBytes> stackWindow = captureStackWindow(emulator, savedSp);
            long bytes = 0L;
            for (RegionBytes rb : stackWindow) bytes += rb.data.length;
            return new RoundSnapshot("register_stack_reset", ctxHandle, savedSp, fallbackRegs,
                    stackWindow, bytes, false, ctxSaved);
        }

        void restore(Emulator<?> emulator) {
            if ("none".equals(mode)) {
                return;
            }
            Backend backend = emulator.getBackend();
            for (RegionBytes rb : regions) {
                try {
                    backend.mem_write(rb.base, rb.data);
                } catch (Throwable t) {
                    restoreFailures++;
                }
            }
            if (liveContextHandle != 0L) {
                try {
                    backend.context_restore(liveContextHandle);
                } catch (Throwable t) {
                    restoreFailures++;
                }
            } else if (!fallbackRegs.isEmpty()) {
                for (Map.Entry<Integer, Long> e : fallbackRegs.entrySet()) {
                    try {
                        backend.reg_write(e.getKey(), e.getValue());
                    } catch (Throwable t) {
                        restoreFailures++;
                    }
                }
            }
            if (savedStackPoint != 0L) {
                try {
                    emulator.getMemory().setStackPoint(savedStackPoint);
                } catch (Throwable ignored) {}
            }
        }

        void close(Backend backend) {
            if (liveContextHandle != 0L && backend != null) {
                long h = liveContextHandle;
                liveContextHandle = 0L;
                try {
                    backend.context_free(h);
                } catch (Throwable ignored) {}
            }
        }

        JsonObject toDetailsJson() {
            JsonObject obj = new JsonObject();
            obj.addProperty("mode", mode);
            obj.addProperty("regions", regions.size());
            obj.addProperty("bytes", totalBytes);
            obj.addProperty("truncated", truncated);
            obj.addProperty("context_saved", contextSaved);
            obj.addProperty("restore_failures", restoreFailures);
            return obj;
        }

        private static long safeStackPoint(Emulator<?> emulator) {
            try {
                return emulator.getMemory().getStackPoint();
            } catch (Throwable ignored) {
                return 0L;
            }
        }

        private static Map<Integer, Long> captureManualRegisters(Backend backend, boolean is64) {
            int[] regs = is64 ? ARM64_SAVED_REGS : ARM32_SAVED_REGS;
            long mask = is64 ? -1L : 0xFFFFFFFFL;
            Map<Integer, Long> map = new LinkedHashMap<>(regs.length);
            for (int r : regs) {
                try {
                    Number n = backend.reg_read(r);
                    if (n != null) map.put(r, n.longValue() & mask);
                } catch (Throwable ignored) {}
            }
            return map;
        }

        private static List<RegionBytes> snapshotAllWritableMemory(
                Emulator<?> emulator, Module module, long capBytes, boolean[] truncated
        ) {
            Backend backend = emulator.getBackend();
            List<long[]> ranges = new ArrayList<>();
            try {
                Collection<MemoryMap> maps = emulator.getMemory().getMemoryMap();
                if (maps != null) {
                    for (MemoryMap m : maps) {
                        if (m != null && (m.prot & UnicornConst.UC_PROT_WRITE) != 0 && m.size > 0) {
                            ranges.add(new long[]{m.base, m.size});
                        }
                    }
                }
            } catch (Throwable ignored) {}
            if (module != null && module.getRegions() != null) {
                for (MemRegion reg : module.getRegions()) {
                    if (reg != null && (reg.perms & UnicornConst.UC_PROT_WRITE) != 0 && reg.end > reg.begin) {
                        boolean covered = ranges.stream().anyMatch(r -> reg.begin >= r[0] && reg.end <= r[0] + r[1]);
                        if (!covered) {
                            ranges.add(new long[]{reg.begin, reg.end - reg.begin});
                        }
                    }
                }
            }
            long modBase = module != null ? module.base : 0L;
            long modEnd = module != null ? module.base + module.size : 0L;
            ranges.sort((a, b) -> {
                boolean am = a[0] < modEnd && a[0] + a[1] > modBase;
                boolean bm = b[0] < modEnd && b[0] + b[1] > modBase;
                return am != bm ? (am ? -1 : 1) : Long.compare(a[1], b[1]);
            });
            List<RegionBytes> snaps = new ArrayList<>();
            long total = 0L;
            for (long[] r : ranges) {
                if (total + r[1] > capBytes || r[1] > Integer.MAX_VALUE) {
                    truncated[0] = true;
                    continue;
                }
                try {
                    byte[] data = backend.mem_read(r[0], r[1]);
                    snaps.add(new RegionBytes(r[0], data));
                    total += data.length;
                } catch (Throwable t) {
                    truncated[0] = true;
                }
            }
            return snaps;
        }

        private static List<RegionBytes> captureStackWindow(Emulator<?> emulator, long sp) {
            if (sp == 0L) return Collections.emptyList();
            Backend backend = emulator.getBackend();
            long stackLow = 0L;
            long stackHigh = 0L;
            try {
                long base = emulator.getMemory().getStackBase();
                long size = emulator.getMemory().getStackSize();
                if (base != 0L && size > 0L) {
                    // In unidbg Memory.getStackBase() is the top of the stack (high address)
                    stackHigh = base;
                    stackLow = base - size;
                }
            } catch (Throwable ignored) {}
            if (stackHigh <= stackLow || sp < stackLow || sp > stackHigh) {
                try {
                    Collection<MemoryMap> maps = emulator.getMemory().getMemoryMap();
                    if (maps != null) {
                        for (MemoryMap m : maps) {
                            if (m != null && (m.prot & UnicornConst.UC_PROT_WRITE) != 0
                                    && Long.compareUnsigned(sp, m.base) >= 0
                                    && Long.compareUnsigned(sp, m.base + m.size) <= 0) {
                                stackLow = m.base;
                                stackHigh = m.base + m.size;
                                break;
                            }
                        }
                    }
                } catch (Throwable ignored) {}
            }
            if (stackHigh <= stackLow) return Collections.emptyList();
            long winStart = Math.max(stackLow, sp - STACK_RESET_BELOW_SP);
            long winEnd = Math.min(stackHigh, sp + STACK_RESET_ABOVE_SP);
            if (winEnd <= winStart) return Collections.emptyList();
            try {
                byte[] data = backend.mem_read(winStart, winEnd - winStart);
                return Collections.singletonList(new RegionBytes(winStart, data));
            } catch (Throwable ignored) {
                return Collections.emptyList();
            }
        }
    }

    static Long resolveCallerOffset(Emulator<?> emulator, Module module, CoverageCollector collector) {
        if (module == null) return null;
        long modBase = module.base;
        long modEnd = module.base + module.size;
        boolean isArm32 = emulator != null && !emulator.is64Bit();
        if (emulator != null) {
            try {
                RegisterContext ctx = emulator.getContext();
                if (ctx != null) {
                    if (ctx.getPCPointer() != null) {
                        long pc = isArm32 ? (ctx.getPCPointer().peer & ~1L) : ctx.getPCPointer().peer;
                        if (Long.compareUnsigned(pc, modBase) >= 0 && Long.compareUnsigned(pc, modEnd) < 0) {
                            return pc - modBase;
                        }
                    }
                    if (ctx.getLRPointer() != null) {
                        long lr = isArm32 ? (ctx.getLRPointer().peer & ~1L) : ctx.getLRPointer().peer;
                        if (Long.compareUnsigned(lr, modBase) >= 0 && Long.compareUnsigned(lr, modEnd) < 0) {
                            return lr - modBase;
                        }
                    }
                }
            } catch (Throwable ignored) {}
        }
        if (collector != null && collector.lastBlockOffset >= 0L) {
            return collector.lastBlockOffset;
        }
        return null;
    }

    static Map<String, String> parsePropsOverride(JsonObject envOverrides) {
        if (envOverrides == null) return Collections.emptyMap();
        Map<String, String> out = null;
        for (String key : new String[]{"system_properties", "props"}) {
            if (envOverrides.has(key) && envOverrides.get(key).isJsonObject()) {
                JsonObject obj = envOverrides.getAsJsonObject(key);
                if (out == null) out = new LinkedHashMap<>();
                for (Map.Entry<String, JsonElement> e : obj.entrySet()) {
                    JsonElement v = e.getValue();
                    out.put(e.getKey(), (v == null || v.isJsonNull()) ? null : v.getAsString());
                }
            }
        }
        return out != null ? out : Collections.emptyMap();
    }

    static Map<String, byte[]> parseFilesOverride(JsonObject envOverrides) {
        if (envOverrides == null || !envOverrides.has("files") || !envOverrides.get("files").isJsonObject()) {
            return Collections.emptyMap();
        }
        JsonObject filesObj = envOverrides.getAsJsonObject("files");
        if (filesObj.isEmpty()) return Collections.emptyMap();
        Map<String, byte[]> out = new LinkedHashMap<>();
        for (Map.Entry<String, JsonElement> e : filesObj.entrySet()) {
            String path = e.getKey();
            JsonElement val = e.getValue();
            if (path == null || path.isEmpty() || val == null || val.isJsonNull()) continue;
            if (val.isJsonPrimitive()) {
                out.put(path, val.getAsString().getBytes(StandardCharsets.UTF_8));
            } else if (val.isJsonObject()) {
                out.put(path, parseFileBytes(val.getAsJsonObject()));
            }
        }
        return out;
    }

    private static byte[] parseFileBytes(JsonObject obj) {
        if (obj.has("value_hex") && !obj.get("value_hex").isJsonNull()) {
            return decodeHex(obj.get("value_hex").getAsString());
        }
        if (obj.has("hex") && !obj.get("hex").isJsonNull()) {
            return decodeHex(obj.get("hex").getAsString());
        }
        if (obj.has("value_b64") && !obj.get("value_b64").isJsonNull()) {
            return Base64.getDecoder().decode(obj.get("value_b64").getAsString().trim());
        }
        if (obj.has("base64") && !obj.get("base64").isJsonNull()) {
            return Base64.getDecoder().decode(obj.get("base64").getAsString().trim());
        }
        if (obj.has("value") && !obj.get("value").isJsonNull()) {
            return obj.get("value").getAsString().getBytes(StandardCharsets.UTF_8);
        }
        return new byte[0];
    }

    private static byte[] decodeHex(String hex) {
        String clean = hex.replaceAll("\\s+", "");
        if (clean.startsWith("0x") || clean.startsWith("0X")) clean = clean.substring(2);
        int len = clean.length();
        if ((len & 1) != 0) throw new IllegalArgumentException("Invalid hex string length: " + len);
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            int hi = Character.digit(clean.charAt(i), 16);
            int lo = Character.digit(clean.charAt(i + 1), 16);
            if (hi < 0 || lo < 0) throw new IllegalArgumentException("Invalid hex character in file override");
            out[i / 2] = (byte) ((hi << 4) + lo);
        }
        return out;
    }

    private static boolean isThumb(Backend b) {
        try {
            Number cpsr = b.reg_read(ArmConst.UC_ARM_REG_CPSR);
            return cpsr != null && (cpsr.longValue() & 0x20L) != 0L;
        } catch (Throwable t) {
            return false;
        }
    }

    static String hex(long v) {
        return "0x" + Long.toHexString(v);
    }
}
