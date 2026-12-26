package com.ghidramcp.unidbg;

import com.github.unidbg.*;
import com.github.unidbg.Module;
import com.github.unidbg.arm.*;
import com.github.unidbg.arm.backend.*;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.debugger.*;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.ios.*;
import com.github.unidbg.linux.ARM32SyscallHandler;
import com.github.unidbg.linux.ARM64SyscallHandler;
import com.github.unidbg.linux.LinuxModule;
import com.github.unidbg.linux.android.*;
import com.github.unidbg.linux.android.dvm.*;
import com.github.unidbg.linux.android.dvm.array.*;
import com.github.unidbg.linux.android.dvm.jni.ProxyDvmObject;
import com.github.unidbg.memory.*;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.InitFunction;
import com.github.unidbg.unix.UnixSyscallHandler;
import com.google.gson.*;
import unicorn.Arm64Const;
import unicorn.ArmConst;
import unicorn.UnicornConst;

import java.io.File;
import java.io.IOException;
import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/** Universal data-driven unidbg execution harness for Android (.so) and iOS (Mach-O) targets. */
public class UniversalHarness {

    private static final long DEFAULT_TIMEOUT_MS = 25_000L, MAX_TIMEOUT_MS = 120_000L;
    private static final long DEFAULT_INIT_MAX_INSNS = 15_000_000L, HALT_GRACE_MS = 2_500L;
    private static final int DEFAULT_MAX_DUMP_MB = 32, MAX_DUMP_MB_CAP = 128, HALT_EXIT_CODE = 70;
    private static final int DEFAULT_MAX_TRACE_ENTRIES = 2_048, MAX_TRACE_ENTRIES_CAP = 16_384;
    private static final int MAX_READ_MEMORY_ENTRIES = 16, MAX_READ_MEMORY_BYTES = 64 * 1024;
    private static final int MAX_EXTRACTED_STRINGS = 200, MAX_DIRTY_REGIONS = 128, DIRTY_PAGE_SIZE = 4096;
    private static final int MAX_OUT_BUF_BYTES = 1024 * 1024, MAX_TOTAL_NATIVE_ARG_BYTES = 4 * 1024 * 1024;
    private static final int MAX_BATCH_ARGS = 256, MAX_SETUP_CALLS = 64, MAX_ARRAY_NESTING_DEPTH = 16;
    private static final int MAX_INDIRECT_BRANCH_SITES = 256, DEFAULT_MAX_HITS_PER_SITE = 64, MAX_HITS_PER_SITE_CAP = 256;
    private static final int DEFAULT_MAX_TOTAL_HITS = 4_096, MAX_TOTAL_HITS_CAP = 65_536;
    private static final int MAX_INLINE_DIRTY_BYTES_DEFAULT = 64 * 1024, MAX_INLINE_DIRTY_BYTES_HARD_CAP = 256 * 1024;
    private static final int MAX_DUMP_HEX_BYTES = 4096;
    private static final String DEFAULT_FILES_ROOT = "/files";
    private static final String DEFAULT_OUTBOX_ROOT = "/outbox";

    private static final int[] ARM64_X_REGS = {
            Arm64Const.UC_ARM64_REG_X0, Arm64Const.UC_ARM64_REG_X1, Arm64Const.UC_ARM64_REG_X2, Arm64Const.UC_ARM64_REG_X3,
            Arm64Const.UC_ARM64_REG_X4, Arm64Const.UC_ARM64_REG_X5, Arm64Const.UC_ARM64_REG_X6, Arm64Const.UC_ARM64_REG_X7,
            Arm64Const.UC_ARM64_REG_X8, Arm64Const.UC_ARM64_REG_X9, Arm64Const.UC_ARM64_REG_X10, Arm64Const.UC_ARM64_REG_X11,
            Arm64Const.UC_ARM64_REG_X12, Arm64Const.UC_ARM64_REG_X13, Arm64Const.UC_ARM64_REG_X14, Arm64Const.UC_ARM64_REG_X15,
            Arm64Const.UC_ARM64_REG_X16, Arm64Const.UC_ARM64_REG_X17, Arm64Const.UC_ARM64_REG_X18, Arm64Const.UC_ARM64_REG_X19,
            Arm64Const.UC_ARM64_REG_X20, Arm64Const.UC_ARM64_REG_X21, Arm64Const.UC_ARM64_REG_X22, Arm64Const.UC_ARM64_REG_X23,
            Arm64Const.UC_ARM64_REG_X24, Arm64Const.UC_ARM64_REG_X25, Arm64Const.UC_ARM64_REG_X26, Arm64Const.UC_ARM64_REG_X27,
            Arm64Const.UC_ARM64_REG_X28, Arm64Const.UC_ARM64_REG_X29, Arm64Const.UC_ARM64_REG_X30
    };

    private static final int[] ARM32_R_REGS = {
            ArmConst.UC_ARM_REG_R0, ArmConst.UC_ARM_REG_R1, ArmConst.UC_ARM_REG_R2, ArmConst.UC_ARM_REG_R3,
            ArmConst.UC_ARM_REG_R4, ArmConst.UC_ARM_REG_R5, ArmConst.UC_ARM_REG_R6, ArmConst.UC_ARM_REG_R7,
            ArmConst.UC_ARM_REG_R8, ArmConst.UC_ARM_REG_R9, ArmConst.UC_ARM_REG_R10, ArmConst.UC_ARM_REG_R11,
            ArmConst.UC_ARM_REG_R12, ArmConst.UC_ARM_REG_SP, ArmConst.UC_ARM_REG_LR, ArmConst.UC_ARM_REG_PC
    };

    private static final Map<String, Map<String, String>> DEVICE_PROFILES = Map.of(
            "pixel7_a13", Map.ofEntries(
                    Map.entry("profile", "pixel7_a13"), Map.entry("platform", "android"), Map.entry("model", "Pixel 7"),
                    Map.entry("brand", "google"), Map.entry("manufacturer", "Google"), Map.entry("device", "panther"),
                    Map.entry("product", "panther"), Map.entry("board", "panther"), Map.entry("hardware", "panther"),
                    Map.entry("sdk_int", "33"), Map.entry("release", "13"), Map.entry("abi", "arm64-v8a"),
                    Map.entry("fingerprint", "google/panther/panther:13/TQ3A.230901.001/10750268:user/release-keys"),
                    Map.entry("android_id", "9774d56d682e549c"), Map.entry("process_name", "com.ghidramcp.target")),
            "generic_a10", Map.ofEntries(
                    Map.entry("profile", "generic_a10"), Map.entry("platform", "android"), Map.entry("model", "AOSP on ARM64"),
                    Map.entry("brand", "Android"), Map.entry("manufacturer", "Google"), Map.entry("device", "generic_arm64"),
                    Map.entry("product", "aosp_arm64"), Map.entry("board", "goldfish_arm64"), Map.entry("hardware", "ranchu"),
                    Map.entry("sdk_int", "29"), Map.entry("release", "10"), Map.entry("abi", "arm64-v8a"),
                    Map.entry("fingerprint", "Android/aosp_arm64/generic_arm64:10/QP1A.190711.020/eng:userdebug/test-keys"),
                    Map.entry("android_id", "0123456789abcdef"), Map.entry("process_name", "com.ghidramcp.target")),
            "ios_default", Map.ofEntries(
                    Map.entry("profile", "ios_default"), Map.entry("platform", "ios"), Map.entry("model", "iPhone15,2"),
                    Map.entry("brand", "Apple"), Map.entry("manufacturer", "Apple"), Map.entry("device", "D73AP"),
                    Map.entry("os_version", "17.0"), Map.entry("abi", "arm64"), Map.entry("process_name", "com.ghidramcp.target"))
    );

    private final ScheduledExecutorService watchdogExecutor = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "unidbg-watchdog");
        t.setDaemon(true);
        return t;
    });

    public void shutdown() { watchdogExecutor.shutdownNow(); }

    public JsonObject execute(JsonObject spec) { return reorderResponseHeaderFirst(executeInternal(spec)); }

    private record JobSpec(
            JsonObject spec, File targetFile, String arch, String platform, String profileName,
            Map<String, String> profileVars, File apkFile, String action, String entry,
            Map<String, JsonElement> rules, boolean autoStub, Path outboxRoot, Path outboxDir,
            long timeoutMs, long maxInsns, long initMaxInsns, boolean explicitInitMaxInsns,
            int maxDumpMb, long startNs) {}

    private JsonObject executeInternal(JsonObject spec) {
        long startNs = System.nanoTime();
        String action = getString(spec, "action", "unpack").toLowerCase(Locale.ROOT);
        if ("snippet".equals(action)) return executeSnippet(spec, startNs);

        String target = getString(spec, "target", null);
        if (target == null || target.isBlank()) return errorResponse("invalid_request", "Missing required field: target", startNs);

        Path filesRoot = resolveCanonicalRoot();
        Path outboxRoot = resolveCanonicalOutboxRoot();
        File targetFile, apkFile = null;
        Path outboxDir;
        try {
            targetFile = validatePathWithinRoot(target, filesRoot, "target").toFile();
            String apkPath = getString(spec, "apk_path", null);
            if (apkPath != null && !apkPath.isBlank()) apkFile = validatePathWithinRoot(apkPath, filesRoot, "apk_path").toFile();
            String rawOutboxDir = getString(spec, "outbox_dir", null);
            if (rawOutboxDir == null || rawOutboxDir.isBlank() || DEFAULT_OUTBOX_ROOT.equals(rawOutboxDir.trim())) {
                outboxDir = outboxRoot;
            } else {
                outboxDir = validatePathWithinRoot(rawOutboxDir, outboxRoot, "outbox_dir");
            }
        } catch (SecurityException | IllegalArgumentException e) {
            return errorResponse("invalid_request", e.getMessage(), startNs);
        }
        if (!targetFile.isFile() || !targetFile.canRead()) {
            return errorResponse("invalid_request", "Target binary not found or unreadable: " + target, startNs);
        }

        String arch = getString(spec, "arch", "arm64").toLowerCase(Locale.ROOT);
        if (!"arm64".equals(arch) && !"arm32".equals(arch)) {
            return errorResponse("invalid_request", "Unsupported arch (expected arm64 or arm32): " + arch, startNs);
        }
        String platform = getString(spec, "platform", "android").toLowerCase(Locale.ROOT);
        if (!"android".equals(platform) && !"ios".equals(platform)) {
            return errorResponse("invalid_request", "Unsupported platform (expected android or ios): " + platform, startNs);
        }

        String defaultProfile = "ios".equals(platform) ? "ios_default" : "pixel7_a13";
        String reqProfile = getString(spec, "profile", null);
        String profileName = (reqProfile != null && DEVICE_PROFILES.containsKey(reqProfile))
                ? (("ios".equals(platform) && "android".equals(DEVICE_PROFILES.get(reqProfile).get("platform")) && "pixel7_a13".equals(reqProfile))
                        ? "ios_default" : reqProfile)
                : defaultProfile;
        Map<String, String> profileVars = DEVICE_PROFILES.get(profileName);
        String pkgName = getString(spec, "package_name", null);
        if (pkgName != null && !pkgName.isBlank()) {
            Map<String, String> mergedProfile = new LinkedHashMap<>(profileVars);
            mergedProfile.put("process_name", pkgName.trim());
            profileVars = mergedProfile;
        }

        String entry = getString(spec, "entry", null);
        boolean autoStub = !spec.has("auto_stub") || spec.get("auto_stub").getAsBoolean();
        JsonObject limits = spec.has("limits") && spec.get("limits").isJsonObject() ? spec.getAsJsonObject("limits") : new JsonObject();
        long timeoutMs = clamp(getLong(limits, "timeout_ms", DEFAULT_TIMEOUT_MS), 500L, MAX_TIMEOUT_MS);
        boolean hasMaxInsns = hasNonNull(limits, "max_insns");
        boolean hasMaxInstructions = hasNonNull(limits, "max_instructions");
        long maxInsns;
        if (hasMaxInsns && hasMaxInstructions) {
            long v1 = Math.max(0L, getLong(limits, "max_insns", 0L));
            long v2 = Math.max(0L, getLong(limits, "max_instructions", 0L));
            if (v1 != v2) {
                return errorResponse("invalid_request", "Conflicting limits.max_insns (" + v1 + ") and limits.max_instructions (" + v2 + ")", startNs);
            }
            maxInsns = v1;
        } else {
            maxInsns = Math.max(0L, hasMaxInsns
                    ? getLong(limits, "max_insns", 0L)
                    : getLong(limits, "max_instructions", 0L));
        }
        boolean hasInitMaxInsns = hasNonNull(limits, "init_max_insns");
        boolean hasInitMaxInstructions = hasNonNull(limits, "init_max_instructions");
        boolean explicitInitMaxInsns = hasInitMaxInsns || hasInitMaxInstructions;
        long initMaxInsns;
        if (hasInitMaxInsns && hasInitMaxInstructions) {
            long v1 = Math.max(0L, getLong(limits, "init_max_insns", DEFAULT_INIT_MAX_INSNS));
            long v2 = Math.max(0L, getLong(limits, "init_max_instructions", DEFAULT_INIT_MAX_INSNS));
            if (v1 != v2) {
                return errorResponse("invalid_request", "Conflicting limits.init_max_insns (" + v1 + ") and limits.init_max_instructions (" + v2 + ")", startNs);
            }
            initMaxInsns = v1;
        } else {
            initMaxInsns = explicitInitMaxInsns
                    ? Math.max(0L, hasInitMaxInsns
                            ? getLong(limits, "init_max_insns", DEFAULT_INIT_MAX_INSNS)
                            : getLong(limits, "init_max_instructions", DEFAULT_INIT_MAX_INSNS))
                    : DEFAULT_INIT_MAX_INSNS;
        }
        int maxDumpMb = (int) clamp(getLong(limits, "max_dump_mb", DEFAULT_MAX_DUMP_MB), 1L, MAX_DUMP_MB_CAP);

        boolean isCoverageProbe = "coverage_probe".equals(action);
        if (isCoverageProbe) {
            if (hasNonNull(spec, "inputs") && !spec.get("inputs").isJsonArray()) {
                return errorResponse("invalid_request", "inputs must be a JSON array", startNs);
            }
            if (hasNonNull(spec, "env_overrides") && !spec.get("env_overrides").isJsonObject()) {
                return errorResponse("invalid_request", "env_overrides must be a JSON object", startNs);
            }
            String reqSnap = getString(spec, "snapshot_mode", "auto").trim().toLowerCase(Locale.ROOT);
            if (!"auto".equals(reqSnap) && !"full_mem_snapshot".equals(reqSnap)
                    && !"register_stack_reset".equals(reqSnap) && !"none".equals(reqSnap)) {
                return errorResponse("invalid_request", "Unsupported snapshot_mode (expected auto, full_mem_snapshot, register_stack_reset, or none): " + reqSnap, startNs);
            }
        }

        String reqBackend = getString(spec, "backend", "auto").toLowerCase(Locale.ROOT);
        if (!"auto".equals(reqBackend) && !"dynarmic".equals(reqBackend) && !"unicorn2".equals(reqBackend)) {
            return errorResponse("invalid_request", "Unsupported backend (expected auto, dynarmic, or unicorn2): " + reqBackend, startNs);
        }
        if (isCoverageProbe && "dynarmic".equals(reqBackend)) {
            return errorResponse("invalid_request", "action 'coverage_probe' requires block hooks; use backend=auto or unicorn2", startNs);
        }
        boolean needsCodeHooks = hasNativeHooks(spec);
        try { needsCodeHooks = needsCodeHooks || getPreStateRegisters(spec) != null; }
        catch (IllegalArgumentException iae) { return errorResponse("invalid_request", iae.getMessage(), startNs); }
        if (needsCodeHooks && "dynarmic".equals(reqBackend)) {
            return errorResponse("invalid_request", "native_hooks / pre_state.registers require code hooks; use backend=auto or unicorn2", startNs);
        }
        boolean needsUnicorn = "unicorn2".equals(reqBackend) || "trace".equals(action) || "resolve_indirect".equals(action)
                || isCoverageProbe || maxInsns > 0 || (explicitInitMaxInsns && initMaxInsns > 0) || needsCodeHooks;
        String backendChoice = needsUnicorn ? "unicorn2" : "dynarmic";
        boolean allowAutoFallback = "auto".equals(reqBackend) && !needsUnicorn;

        JobSpec job = new JobSpec(spec, targetFile, arch, platform, profileName, profileVars, apkFile, action,
                entry, extractRules(spec), autoStub, outboxRoot, outboxDir, timeoutMs, maxInsns, initMaxInsns, explicitInitMaxInsns, maxDumpMb, startNs);
        try {
            return runWithBackend(job, backendChoice);
        } catch (UnsatisfiedLinkError | NoClassDefFoundError | BackendException e) {
            if (allowAutoFallback && "dynarmic".equals(backendChoice)) {
                JsonObject fallbackResp = runWithBackend(job, "unicorn2");
                fallbackResp.addProperty("degraded", true);
                fallbackResp.addProperty("degraded_reason", "backend_fallback_dynarmic_to_unicorn2");
                JsonObject fb = new JsonObject();
                fb.addProperty("from", "dynarmic"); fb.addProperty("to", "unicorn2"); fb.addProperty("reason", e.getClass().getSimpleName());
                fallbackResp.add("backend_fallback", fb);
                return fallbackResp;
            }
            return errorResponse("sample_fault", "Backend execution failed: " + safeMsg(e), startNs);
        } catch (IllegalStateException ise) {
            JsonObject err = errorResponse("infra_fault", "Internal platform error: " + safeMsg(ise), startNs);
            err.addProperty("infra_fault", true);
            return err;
        } catch (Throwable t) {
            return errorResponse("sample_fault", "Unhandled emulation error: " + safeMsg(t), startNs);
        }
    }

    private static void attachInvokeResult(JsonObject response, InvokeOutcome outcome) {
        response.add("result", outcome.result);
        if (outcome.outBuffers != null && !outcome.outBuffers.isEmpty()) response.add("out_buffers", outcome.outBuffers);
        if (outcome.materializedArgs() != null) response.add("materialized_args", outcome.materializedArgs());
    }

    private static JsonObject finalizeFailure(
            JsonObject response, Emulator<?> emulator, VM vm, Module module, IndirectBranchCollector indirectCollector,
            RuleJni ruleJni, HookRuntime hookRuntime, FaultCapture faultCapture, InsnBudgetTracker budgetTracker,
            boolean hasInsnCounting, String executionPhase, String status, String error,
            boolean attachFullTelemetry, boolean attachFault, Throwable faultErr, long startNs) {
        response.addProperty("execution_phase", executionPhase);
        if (attachFullTelemetry) {
            if (vm != null && module != null) response.add("registered_natives", extractRegisteredNatives(vm, module));
            if (indirectCollector != null) attachIndirectBranchTelemetry(response, indirectCollector);
            if (attachFault) attachFaultTelemetry(response, emulator, module, faultCapture, faultErr);
        }
        attachJniTelemetry(response, ruleJni);
        attachHookTelemetry(response, hookRuntime);
        response.addProperty("ok", false);
        response.addProperty("status", status);
        response.addProperty("error", error);
        if (attachFullTelemetry) attachInsnsExecuted(response, budgetTracker, hasInsnCounting);
        response.addProperty("duration_ms", elapsedMs(startNs));
        return response;
    }

    private JsonObject runWithBackend(JobSpec j, String backendChoice) {
        JsonObject spec = j.spec(), response = new JsonObject();
        String action = j.action(), arch = j.arch(), platform = j.platform(), entry = j.entry();
        response.addProperty("action", action); response.addProperty("arch", arch);
        response.addProperty("platform", platform); response.addProperty("profile", j.profileName());
        response.addProperty("backend", backendChoice);

        AtomicBoolean finished = new AtomicBoolean(false), timedOut = new AtomicBoolean(false);
        AtomicBoolean insnLimitHit = new AtomicBoolean(false), standardTraceTruncated = new AtomicBoolean(false);
        boolean hasInsnCounting = false;
        List<JsonObject> traceEntries = new ArrayList<>();
        String traceMode = getString(spec, "trace_mode", "instructions").toLowerCase(Locale.ROOT);
        boolean isIndirectBranchMode = "resolve_indirect".equals(action) || ("trace".equals(action) && "indirect_branches".equals(traceMode));
        boolean isStandardTrace = "trace".equals(action) && !isIndirectBranchMode;
        boolean isCoverageProbe = "coverage_probe".equals(action);
        JsonObject limitsObj = spec.has("limits") && spec.get("limits").isJsonObject() ? spec.getAsJsonObject("limits") : null;
        int maxTraceEntries = (int) clamp(getLongWithFallback(limitsObj, spec, "max_trace_entries", DEFAULT_MAX_TRACE_ENTRIES), 1L, MAX_TRACE_ENTRIES_CAP);
        boolean traceIncludeInit = hasNonNull(spec, "trace_include_init") && spec.get("trace_include_init").getAsBoolean();
        boolean hasTargetEntry = "call".equals(action) || "batch_oracle".equals(action) || isStandardTrace
                || (isCoverageProbe && ((entry != null && !entry.isBlank()) || (hasNonNull(spec, "inputs") && !spec.getAsJsonArray("inputs").isEmpty())))
                || (entry != null && !entry.isBlank());
        boolean resetCounterAtEntry = hasTargetEntry && !(isStandardTrace && traceIncludeInit);
        InsnBudgetTracker budgetTracker = new InsnBudgetTracker(
                j.initMaxInsns(), j.maxInsns(), j.explicitInitMaxInsns(), hasTargetEntry, isStandardTrace && traceIncludeInit, insnLimitHit);
        boolean captureDirtyForAction = hasNonNull(spec, "capture_dirty") && spec.get("capture_dirty").getAsBoolean()
                && ("call".equals(action) || "batch_oracle".equals(action) || "trace".equals(action));

        int covMaxRounds = (int) clamp(getLongWithFallback(spec, limitsObj, "max_rounds", CoverageProbeSupport.DEFAULT_MAX_ROUNDS), 1L, CoverageProbeSupport.MAX_ROUNDS_CAP);
        int covStallRounds = (int) clamp(getLongWithFallback(spec, limitsObj, "stall_rounds", CoverageProbeSupport.DEFAULT_STALL_ROUNDS), 0L, CoverageProbeSupport.MAX_ROUNDS_CAP);
        int covMaxBlocks = (int) clamp(getLongWithFallback(spec, limitsObj, "max_blocks", CoverageProbeSupport.DEFAULT_MAX_BLOCKS), 1L, CoverageProbeSupport.MAX_BLOCKS_CAP);
        int covMaxEdges = (int) clamp(getLongWithFallback(spec, limitsObj, "max_edges", CoverageProbeSupport.DEFAULT_MAX_EDGES), 1L, CoverageProbeSupport.MAX_EDGES_CAP);
        int covMaxEnvBlocks = (int) clamp(getLongWithFallback(spec, limitsObj, "max_env_blocks", CoverageProbeSupport.DEFAULT_MAX_ENV_BLOCKS), 1L, CoverageProbeSupport.MAX_ENV_BLOCKS_CAP);
        long covSnapshotCapBytes = clamp(getLongWithFallback(spec, limitsObj, "snapshot_mb", CoverageProbeSupport.DEFAULT_SNAPSHOT_MB), 1L, CoverageProbeSupport.MAX_SNAPSHOT_MB) * 1024L * 1024L;
        long covRoundMaxInsns = Math.max(0L, getLongWithFallback(limitsObj, spec, "round_max_insns", 0L));
        boolean covIncludeInit = !hasNonNull(spec, "coverage_include_init") || spec.get("coverage_include_init").getAsBoolean();
        String covRequestedSnapshotMode = getString(spec, "snapshot_mode", "auto").trim().toLowerCase(Locale.ROOT);
        JsonObject covBaseEnvOverrides = (isCoverageProbe && hasNonNull(spec, "env_overrides") && spec.get("env_overrides").isJsonObject())
                ? spec.getAsJsonObject("env_overrides") : null;
        CoverageProbeSupport.EnvBlockTracker envTracker = isCoverageProbe
                ? new CoverageProbeSupport.EnvBlockTracker(covMaxEnvBlocks, j.profileVars(), covBaseEnvOverrides) : null;
        CoverageProbeSupport.CoverageCollector coverageCollector = null;
        CoverageProbeSupport.RoundSnapshot covSnapshot = null;
        long covInitMs = 0L, covExecMs = 0L;
        int covRoundsExecuted = 0;
        double covExecsPerSec = 0.0;
        String covStopReason = "init_aborted";
        JsonArray covNewCoverageInputs = new JsonArray();
        JsonArray covRoundResults = new JsonArray();

        IndirectBranchCollector indirectCollector = null;
        RuleJni ruleJni = null;
        FaultCapture faultCapture = new FaultCapture();
        Emulator<?> emulator = null;
        Module module = null;
        VM vm = null;
        ScheduledFuture<?> watchdogFuture = null;
        AtomicReference<ScheduledFuture<?>> haltFutureRef = new AtomicReference<>(null);
        String executionPhase = "init";
        HookRuntime hookRuntime = null;
        List<MemoryBlock> deferredBlocks = new ArrayList<>();
        boolean thumbEntry = hasNonNull(spec, "thumb") && spec.get("thumb").getAsBoolean();
        DeterministicEnv detEnv = null;

        try {
            BackendFactory factory = "unicorn2".equals(backendChoice) ? new Unicorn2Factory(true) : new DynarmicFactory(true);
            emulator = buildEmulator(platform, arch, j.profileVars(), factory, faultCapture, envTracker);
            final Emulator<?> emuRef = emulator;
            if (envTracker != null) envTracker.emulator = emulator;
            String actualBackend = detectActualBackend(emulator.getBackend());
            response.addProperty("actual_backend", actualBackend);
            installFaultHook(emulator, faultCapture);

            watchdogFuture = watchdogExecutor.schedule(() -> {
                if (finished.get()) return;
                timedOut.set(true);
                try { emuRef.getBackend().emu_stop(); } catch (Throwable ignored) {}
                ScheduledFuture<?> hf = watchdogExecutor.schedule(() -> {
                    if (!finished.get()) Runtime.getRuntime().halt(HALT_EXIT_CODE);
                }, HALT_GRACE_MS, TimeUnit.MILLISECONDS);
                haltFutureRef.set(hf);
                if (finished.get()) hf.cancel(false);
            }, j.timeoutMs(), TimeUnit.MILLISECONDS);

            Memory memory = emulator.getMemory();
            DalvikModule dm = null;
            memory.setCallInitFunction(false);

            detEnv = parseDeterministicEnv(spec);
            if (detEnv != null) detEnv.installImportListener(emulator, memory);
            if (isCoverageProbe && "android".equals(platform) && envTracker != null) {
                installAndroidSystemPropertyHook(emulator, memory, envTracker);
            }

            List<Module> siblingModules = new ArrayList<>();
            JsonArray siblingStatus;
            if ("android".equals(platform)) {
                AndroidEmulator androidEmu = (AndroidEmulator) emulator;
                memory.setLibraryResolver(new AndroidResolver(parseIntOrDefault(j.profileVars().get("sdk_int"), 33) >= 23 ? 23 : 19));
                vm = (j.apkFile() != null && j.apkFile().isFile()) ? androidEmu.createDalvikVM(j.apkFile()) : androidEmu.createDalvikVM();
                vm.setVerbose(false);
                ruleJni = new RuleJni(j.rules(), j.profileVars(), extractApkFields(vm, j.apkFile()), j.autoStub());
                if (envTracker != null) {
                    ruleJni.setMissingJniListener(sig -> envTracker.record("missing_jni", sig, emuRef));
                }
                faultCapture.ruleJni = ruleJni;
                vm.setJni(ruleJni);
                siblingStatus = loadSiblingLibs(spec, emulator, siblingModules);
                dm = vm.loadLibrary(j.targetFile(), false);
                module = dm.getModule();
            } else {
                memory.setLibraryResolver(new DarwinResolver());
                siblingStatus = loadSiblingLibs(spec, emulator, siblingModules);
                module = emulator.loadLibrary(j.targetFile(), false);
            }
            faultCapture.module = module;
            if (envTracker != null) envTracker.module = module;
            if (siblingStatus != null) response.add("sibling_libs", siblingStatus);

            boolean isUnicorn = "unicorn2".equals(actualBackend) || "unicorn".equals(actualBackend);
            if (isCoverageProbe && "android".equals(platform) && envTracker != null && isUnicorn) {
                installDirectSystemPropertyGetHook(emulator, memory.getLoadedModules(), envTracker);
            }
            if (detEnv != null) {
                detEnv.patchExports(emulator, memory.getLoadedModules(), isUnicorn);
                response.add("deterministic_env_applied", detEnv.toJson());
            }

            executionPhase = "pre_init";
            response.addProperty("module_base", hex(module.base));
            response.addProperty("image_base", hex(effectiveImageBase(module)));
            if (isCoverageProbe) response.addProperty("module_size", module.size);
            response.add("segments", extractSegments(module));

            boolean needsModuleSnapshot = "unpack".equals(action) || "dump".equals(action);
            int maxDumpBytes = j.maxDumpMb() * 1024 * 1024;
            int snapshotLen = needsModuleSnapshot ? (int) Math.min(Math.max(0L, module.size), maxDumpBytes) : 0;
            byte[] beforeSnapshot = needsModuleSnapshot ? safeReadMemoryPages(emulator.getBackend(), module, module.base, snapshotLen) : new byte[0];

            String jobAddressSpace = getAddressSpace(spec);
            long jobGhidraImageBase = getGhidraImageBase(spec);
            AtomicReference<UnHook> preInitInsnHookRef = new AtomicReference<>(null);
            if (isCoverageProbe) {
                coverageCollector = new CoverageProbeSupport.CoverageCollector(
                        module.base, module.base + module.size, "arm32".equals(arch), covMaxBlocks, covMaxEdges, covRoundMaxInsns);
                if (envTracker != null) envTracker.collector = coverageCollector;
                coverageCollector.beginInit(covIncludeInit);
                coverageCollector.installHook(emulator.getBackend(), budgetTracker::onInstructions, null);
                hasInsnCounting = true;
            } else if (isIndirectBranchMode) {
                indirectCollector = installIndirectBranchHooks(spec, limitsObj, emulator.getBackend(), module, arch, platform);
                if ("resolve_indirect".equals(action) && indirectCollector.sitesHooked == 0) {
                    response.addProperty("execution_phase", "pre_init_aborted");
                    attachIndirectBranchTelemetry(response, indirectCollector);
                    response.addProperty("insns_executed", 0L); response.addProperty("duration_ms", elapsedMs(j.startNs()));
                    response.addProperty("ok", false); response.addProperty("status", "no_sites_hooked");
                    response.addProperty("error", "No indirect branch sites could be hooked; aborted before init/entry. Inspect site_resolutions.");
                    return response;
                }
                if (isUnicorn) { installBlockInsnCounterHook(emulator.getBackend(), module, arch, budgetTracker, null); hasInsnCounting = true; }
            } else if (isUnicorn) {
                if (isStandardTrace && traceIncludeInit) {
                    installStandardTraceHook(emulator, module, budgetTracker, traceEntries, maxTraceEntries, standardTraceTruncated, true, null);
                } else {
                    installBlockInsnCounterHook(emulator.getBackend(), module, arch, budgetTracker, isStandardTrace ? preInitInsnHookRef : null);
                }
                hasInsnCounting = true;
            }

            // Run initializers & JNI_OnLoad (Android) or __mod_init_func (iOS)
            if ("android".equals(platform) && dm != null) {
                executionPhase = "init_array"; faultCapture.currentPhase = executionPhase;
                runAndroidInitFunctions(emulator, module, siblingModules, timedOut, insnLimitHit, faultCapture);
                if (faultCapture.missingJniException != null) throw faultCapture.missingJniException;
                if (faultCapture.hasJniFault()) {
                    if (isCoverageProbe) attachCoverageTelemetry(response, module, coverageCollector, envTracker, covSnapshot, covInitMs, covExecMs, covRoundsExecuted, covExecsPerSec, "init_jni_fault", covNewCoverageInputs, covRoundResults, j.startNs());
                    return buildJniFaultResponse(response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime,
                            faultCapture, budgetTracker, hasInsnCounting, executionPhase, "JNI fault during .init_array: " + faultCapture.jniFaultReason, j.startNs());
                }
                executionPhase = "post_init"; faultCapture.currentPhase = executionPhase;

                if (!timedOut.get() && !insnLimitHit.get() && (indirectCollector == null || !indirectCollector.isStopped())) {
                    if (module.findSymbolByName("JNI_OnLoad", false) == null) {
                        response.addProperty("jni_onload_status", "not_exported");
                    } else {
                        executionPhase = "jni_onload"; faultCapture.currentPhase = executionPhase;
                        Throwable onLoadErr = null;
                        try {
                            dm.callJNI_OnLoad(emulator);
                            if (faultCapture.missingJniException != null) throw faultCapture.missingJniException;
                        } catch (UnsupportedOperationException e) { throw e; }
                        catch (Throwable t) { onLoadErr = t; }

                        if (timedOut.get() || insnLimitHit.get()) {
                            response.addProperty("jni_onload_status", timedOut.get() ? "timeout" : "init_insn_limit");
                        } else if (faultCapture.hasJniFault() || (onLoadErr != null && isJniThrowable(onLoadErr))) {
                            if (!faultCapture.hasJniFault()) faultCapture.recordJniFault(emulator, onLoadErr, 2, 0);
                            response.addProperty("jni_onload_status", "jni_fault");
                            response.addProperty("jni_onload_error", faultCapture.jniFaultReason);
                            if (isCoverageProbe) attachCoverageTelemetry(response, module, coverageCollector, envTracker, covSnapshot, covInitMs, covExecMs, covRoundsExecuted, covExecsPerSec, "init_jni_fault", covNewCoverageInputs, covRoundResults, j.startNs());
                            return buildJniFaultResponse(response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime,
                                    faultCapture, budgetTracker, hasInsnCounting, executionPhase, "JNI fault during JNI_OnLoad: " + faultCapture.jniFaultReason, j.startNs());
                        } else if (onLoadErr != null) {
                            response.addProperty("jni_onload_status", "error");
                            response.addProperty("jni_onload_error", safeMsg(onLoadErr));
                            if (onLoadErr instanceof BackendException be && isUnicorn) throw be;
                        } else {
                            response.addProperty("jni_onload_status", "ok");
                            executionPhase = "post_jni_onload"; faultCapture.currentPhase = executionPhase;
                        }
                    }
                }
            } else if ("ios".equals(platform)) {
                executionPhase = "mod_init"; faultCapture.currentPhase = executionPhase;
                for (Module sib : siblingModules) {
                    try { runIosInitializers(emulator, sib, timedOut, insnLimitHit); }
                    catch (Throwable sibErr) { response.addProperty("sibling_init_error", safeMsg(sibErr)); }
                }
                runIosInitializers(emulator, module, timedOut, insnLimitHit);
                executionPhase = "post_mod_init"; faultCapture.currentPhase = executionPhase;
            }

            List<RegisteredNative> registeredNatives = vm != null ? collectRegisteredNatives(vm, module) : Collections.emptyList();

            // Optional stateful init-chain (setup_calls)
            JsonArray setupCalls = null;
            if (hasNonNull(spec, "setup_calls")) {
                if (!spec.get("setup_calls").isJsonArray()) throw new IllegalArgumentException("setup_calls must be a JSON array");
                setupCalls = spec.getAsJsonArray("setup_calls");
                if (setupCalls.size() > MAX_SETUP_CALLS) throw new IllegalArgumentException("setup_calls exceeds maximum allowed calls (" + MAX_SETUP_CALLS + "): " + setupCalls.size());
            }
            boolean stopOnSetupError = !hasNonNull(spec, "stop_on_setup_error") || spec.get("stop_on_setup_error").getAsBoolean();
            if (setupCalls != null) {
                JsonArray setupResults = new JsonArray();
                boolean setupFailed = false; int failedSetupIndex = -1;
                String failedSetupError = null; Throwable failedSetupThrowable = null;
                for (int i = 0; i < setupCalls.size(); i++) {
                    if (timedOut.get() || insnLimitHit.get() || (indirectCollector != null && indirectCollector.isStopped())) break;
                    JsonElement itemEl = setupCalls.get(i);
                    JsonObject stepOut = new JsonObject(); stepOut.addProperty("index", i);
                    String errMsg = null;
                    if (itemEl == null || !itemEl.isJsonObject()) {
                        stepOut.addProperty("entry", ""); errMsg = "setup_calls[" + i + "] must be a JSON object";
                    } else {
                        JsonObject callObj = itemEl.getAsJsonObject();
                        String setupEntry = getString(callObj, "entry", null);
                        stepOut.addProperty("entry", setupEntry != null ? setupEntry : "");
                        if (setupEntry == null || setupEntry.isBlank()) {
                            errMsg = "setup_calls[" + i + "] missing required field: entry";
                        } else {
                            JsonArray setupArgs = callObj.has("call_args") && callObj.get("call_args").isJsonArray() ? callObj.getAsJsonArray("call_args")
                                    : (callObj.has("args") && callObj.get("args").isJsonArray() ? callObj.getAsJsonArray("args") : new JsonArray());
                            boolean setupIsStatic = !hasNonNull(callObj, "is_static") || callObj.get("is_static").getAsBoolean();
                            boolean setupThumb = hasNonNull(callObj, "thumb") ? callObj.get("thumb").getAsBoolean() : thumbEntry;
                            try {
                                faultCapture.currentPhase = "setup_calls[" + i + "]";
                                InvokeOutcome so = invokeEntry(emulator, vm, module, platform, setupEntry, setupArgs, setupIsStatic,
                                        registeredNatives, jobAddressSpace, jobGhidraImageBase, new CallOptions(faultCapture, setupThumb, null, null));
                                stepOut.addProperty("ok", true);
                                stepOut.add("return_value", so.result != null ? so.result : JsonNull.INSTANCE);
                                if (so.outBuffers != null && !so.outBuffers.isEmpty()) stepOut.add("out_buffers", so.outBuffers);
                                stepOut.add("error", JsonNull.INSTANCE);
                                setupResults.add(stepOut);
                                if (vm != null) registeredNatives = collectRegisteredNatives(vm, module);
                                continue;
                            } catch (Throwable setupErr) {
                                if (setupErr instanceof UnsupportedOperationException uoe && faultCapture.missingJniException != null) {
                                    response.add("setup_results", setupResults); throw uoe;
                                }
                                errMsg = safeMsg(setupErr);
                                failedSetupThrowable = setupErr;
                                if (setupErr instanceof JniFaultException || faultCapture.hasJniFault()) {
                                    stepOut.addProperty("ok", false); stepOut.add("return_value", JsonNull.INSTANCE);
                                    stepOut.addProperty("error", errMsg); stepOut.addProperty("status", "jni_fault");
                                    stepOut.add("fault_detail", buildJniFaultDetail(emulator, module, faultCapture, "setup_calls[" + i + "]"));
                                    setupResults.add(stepOut);
                                    if (stopOnSetupError) {
                                        response.add("setup_results", setupResults); response.addProperty("failed_setup_index", i);
                                        if (isCoverageProbe) attachCoverageTelemetry(response, module, coverageCollector, envTracker, covSnapshot, covInitMs, covExecMs, covRoundsExecuted, covExecsPerSec, "setup_jni_fault", covNewCoverageInputs, covRoundResults, j.startNs());
                                        return buildJniFaultResponse(response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime,
                                                faultCapture, budgetTracker, hasInsnCounting, "setup_calls[" + i + "]", errMsg, j.startNs());
                                    }
                                    faultCapture.clearJniFault();
                                    continue;
                                }
                            }
                        }
                    }
                    stepOut.addProperty("ok", false); stepOut.add("return_value", JsonNull.INSTANCE); stepOut.addProperty("error", errMsg);
                    setupResults.add(stepOut);
                    if (stopOnSetupError) { setupFailed = true; failedSetupIndex = i; failedSetupError = errMsg; break; }
                }
                response.add("setup_results", setupResults);
                if (setupFailed) {
                    response.add("dirty_regions", new JsonArray()); response.addProperty("dirty_regions_truncated", false);
                    response.add("extracted_strings", new JsonArray()); response.addProperty("failed_setup_index", failedSetupIndex);
                    if (isCoverageProbe) attachCoverageTelemetry(response, module, coverageCollector, envTracker, covSnapshot, covInitMs, covExecMs, covRoundsExecuted, covExecsPerSec, "setup_fault", covNewCoverageInputs, covRoundResults, j.startNs());
                    return finalizeFailure(response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime, faultCapture,
                            budgetTracker, hasInsnCounting, "setup_fault", "setup_fault", failedSetupError,
                            true, faultCapture.captured || "unicorn2".equals(backendChoice), failedSetupThrowable, j.startNs());
                }
                if (!setupCalls.isEmpty()) { executionPhase = "post_setup"; faultCapture.currentPhase = executionPhase; }
            }

            boolean canContinue = !timedOut.get() && !insnLimitHit.get() && !faultCapture.hasJniFault()
                    && (indirectCollector == null || !indirectCollector.isStopped());
            if (resetCounterAtEntry && canContinue) budgetTracker.enterEntryPhase();

            if (isUnicorn && isStandardTrace && !traceIncludeInit && canContinue) {
                UnHook prev = preInitInsnHookRef.getAndSet(null);
                if (prev != null) { try { prev.unhook(); } catch (Throwable ignored) {} }
                installStandardTraceHook(emulator, module, budgetTracker, traceEntries, maxTraceEntries, standardTraceTruncated, true, null);
                hasInsnCounting = true;
            }

            JsonObject preRegisters = getPreStateRegisters(spec);
            JsonArray memoryWrites = collectMemoryWrites(spec);
            boolean defaultAutoMap = resolveDefaultAutoMap(spec);
            if (!memoryWrites.isEmpty() && !timedOut.get() && !insnLimitHit.get()) {
                response.add("memory_writes_applied", applyMemoryWrites(memoryWrites, emulator, module, platform, jobAddressSpace, jobGhidraImageBase, defaultAutoMap));
            }
            hookRuntime = installNativeHooks(spec, emulator, module, platform, jobAddressSpace, jobGhidraImageBase);
            CallOptions mainCallOpts = new CallOptions(faultCapture, thumbEntry, deferredBlocks, preRegisters);
            List<RegionSnapshot> preEntryWritableSnapshots = (captureDirtyForAction && canContinue)
                    ? snapshotWritableModuleRegions(emulator.getBackend(), module, maxDumpBytes) : null;
            int batchTotalRows = 0, batchOkRows = 0, batchFailedRows = 0, batchUnexecutedRows = 0;
            String firstBatchRowError = null;

            if (canContinue) {
                faultCapture.currentPhase = "entry";
                boolean isStatic = !hasNonNull(spec, "is_static") || spec.get("is_static").getAsBoolean();
                switch (action) {
                    case "unpack", "dump", "resolve_indirect", "call", "trace" -> {
                        boolean entryRequired = ("call".equals(action) || "trace".equals(action)) && !isIndirectBranchMode;
                        if (entry == null || entry.isBlank()) {
                            if (entryRequired) throw new IllegalArgumentException("Action '" + action + "' requires 'entry'");
                            break;
                        }
                        JsonArray callArgs = spec.has("args") && spec.get("args").isJsonArray() ? spec.getAsJsonArray("args") : new JsonArray();
                        attachInvokeResult(response, invokeEntry(emulator, vm, module, platform, entry, callArgs, isStatic,
                                registeredNatives, jobAddressSpace, jobGhidraImageBase, mainCallOpts));
                        executionPhase = "post_call";
                    }
                    case "batch_oracle" -> {
                        if (entry == null || entry.isBlank()) throw new IllegalArgumentException("Action 'batch_oracle' requires 'entry'");
                        JsonArray batchArgs = spec.has("batch_args") && spec.get("batch_args").isJsonArray() ? spec.getAsJsonArray("batch_args") : new JsonArray();
                        if (batchArgs.size() > MAX_BATCH_ARGS) throw new IllegalArgumentException("batch_args exceeds maximum allowed rows (" + MAX_BATCH_ARGS + "): " + batchArgs.size());
                        String isolation = getString(spec, "batch_isolation", "snapshot").trim().toLowerCase(Locale.ROOT);
                        if (!"snapshot".equals(isolation) && !"none".equals(isolation)) {
                            throw new IllegalArgumentException("Unsupported batch_isolation '" + isolation + "' (expected snapshot or none)");
                        }
                        boolean[] snapTruncated = new boolean[1];
                        List<MemSnapshot> batchSnapshot = ("snapshot".equals(isolation) && batchArgs.size() > 1)
                                ? snapshotWritableMemory(emulator, module,
                                        clamp(getLongWithFallback(limitsObj, spec, "batch_snapshot_mb", DEFAULT_BATCH_SNAPSHOT_MB), 1L, MAX_BATCH_SNAPSHOT_MB) * 1024L * 1024L,
                                        snapTruncated) : null;
                        JsonArray batchResults = new JsonArray();
                        batchTotalRows = batchArgs.size();
                        int restoreFailures = 0, rowIndex = 0;
                        JsonElement row0Result = null;
                        Map<Integer, byte[]> row0Bufs = new LinkedHashMap<>();
                        boolean row0Ok = false;
                        for (JsonElement item : batchArgs) {
                            if (timedOut.get() || insnLimitHit.get()) break;
                            if (batchSnapshot != null && rowIndex > 0) restoreFailures += restoreWritableMemory(emulator.getBackend(), batchSnapshot);
                            if (hookRuntime != null) hookRuntime.currentRow = rowIndex;
                            JsonArray rowArgs = item.isJsonArray() ? item.getAsJsonArray() : singleElementArray(item);
                            JsonObject rowOut = new JsonObject(); rowOut.addProperty("row", rowIndex);
                            try {
                                InvokeOutcome outcome = invokeEntry(emulator, vm, module, platform, entry, rowArgs, isStatic,
                                        registeredNatives, jobAddressSpace, jobGhidraImageBase, new CallOptions(faultCapture, thumbEntry, null, preRegisters));
                                rowOut.addProperty("ok", true);
                                batchOkRows++;
                                attachInvokeResult(rowOut, outcome);
                                Map<Integer, byte[]> rowBufs = outBufferBytes(outcome.outBuffers);
                                if (rowIndex == 0) {
                                    row0Result = outcome.result; row0Bufs = rowBufs; row0Ok = true;
                                    JsonObject baseline = new JsonObject(); baseline.addProperty("baseline", true);
                                    rowOut.add("diff_from_row0", baseline);
                                } else {
                                    JsonObject d = diffFromRow0(row0Result, row0Bufs, outcome.result, rowBufs);
                                    if (!row0Ok) d.addProperty("baseline_ok", false);
                                    rowOut.add("diff_from_row0", d);
                                }
                            } catch (Throwable rowErr) {
                                if (rowErr instanceof UnsupportedOperationException uoe && faultCapture.missingJniException != null) throw uoe;
                                String rowErrMsg = safeMsg(rowErr);
                                rowOut.addProperty("ok", false); rowOut.addProperty("error", rowErrMsg);
                                batchFailedRows++;
                                if (firstBatchRowError == null) firstBatchRowError = rowErrMsg;
                                if (rowErr instanceof JniFaultException || faultCapture.hasJniFault()) {
                                    rowOut.addProperty("status", "jni_fault");
                                    batchResults.add(rowOut); response.add("batch_results", batchResults);
                                    throw (rowErr instanceof JniFaultException jfe) ? jfe
                                            : new JniFaultException("JNI fault in batch_oracle row " + rowIndex + ": " + faultCapture.jniFaultReason);
                                }
                                if (rowErr instanceof NativeFaultException) rowOut.addProperty("status", "sample_fault");
                            }
                            batchResults.add(rowOut); rowIndex++;
                        }
                        if (hookRuntime != null) hookRuntime.currentRow = -1;
                        batchUnexecutedRows = Math.max(0, batchTotalRows - batchResults.size());
                        response.add("batch_results", batchResults);
                        response.addProperty("total_rows", batchTotalRows);
                        response.addProperty("ok_rows", batchOkRows);
                        response.addProperty("failed_rows", batchFailedRows);
                        response.addProperty("ok_count", batchOkRows);
                        response.addProperty("error_count", batchFailedRows);
                        if (batchUnexecutedRows > 0) response.addProperty("unexecuted_rows", batchUnexecutedRows);
                        JsonObject iso = new JsonObject(); iso.addProperty("mode", isolation);
                        if (batchSnapshot != null) {
                            iso.addProperty("regions", batchSnapshot.size());
                            iso.addProperty("bytes", batchSnapshot.stream().mapToLong(s -> s.data().length).sum());
                            iso.addProperty("truncated", snapTruncated[0]);
                            iso.addProperty("restore_failures", restoreFailures);
                            iso.addProperty("note", "writable guest memory restored before each row; Java-side DVM objects and mappings created by earlier rows persist");
                        }
                        response.add("batch_isolation", iso);
                        executionPhase = "post_call";
                    }
                    case "coverage_probe" -> {
                        if (coverageCollector != null) coverageCollector.finishInit();
                        covSnapshot = CoverageProbeSupport.RoundSnapshot.capture(emulator, module, covRequestedSnapshotMode, covSnapshotCapBytes);
                        covInitMs = elapsedMs(j.startNs());
                        long execStartNs = System.nanoTime();

                        JsonArray rawInputs = hasNonNull(spec, "inputs") ? spec.getAsJsonArray("inputs") : null;
                        List<JsonElement> planned = new ArrayList<>();
                        if (rawInputs != null && !rawInputs.isEmpty()) {
                            int limit = Math.min(rawInputs.size(), covMaxRounds);
                            for (int idx = 0; idx < limit; idx++) planned.add(rawInputs.get(idx));
                        } else if (entry != null && !entry.isBlank()) {
                            JsonObject implicit = new JsonObject();
                            implicit.add("args", spec.has("args") && spec.get("args").isJsonArray() ? spec.getAsJsonArray("args") : new JsonArray());
                            planned.add(implicit);
                        }

                        if (planned.isEmpty()) {
                            covStopReason = "no_entry";
                        } else {
                            covStopReason = "running";
                            int consecutiveStall = 0;
                            for (int roundIdx = 0; roundIdx < planned.size(); roundIdx++) {
                                if (timedOut.get()) { covStopReason = "timeout"; break; }
                                if (budgetTracker.entryLimitHit.get()) { covStopReason = "insn_limit"; break; }
                                if (roundIdx > 0 && elapsedMs(j.startNs()) >= Math.max(250L, j.timeoutMs() - 150L)) {
                                    covStopReason = "timeout_budget";
                                    break;
                                }
                                if (covStallRounds > 0 && consecutiveStall >= covStallRounds) {
                                    covStopReason = "stalled";
                                    break;
                                }
                                if (roundIdx > 0) {
                                    covSnapshot.restore(emulator);
                                }
                                faultCapture.resetForNextRound();
                                if (hookRuntime != null) hookRuntime.currentRow = roundIdx;

                                JsonElement inputEl = planned.get(roundIdx);
                                String roundId = null;
                                String roundTag = null;
                                String roundEntry = entry;
                                JsonArray roundArgs = new JsonArray();
                                boolean roundIsStatic = isStatic;
                                boolean roundThumb = thumbEntry;
                                JsonObject roundEnvOverrides = null;
                                Map<String, JsonElement> roundRules = null;
                                JsonObject roundPreRegs = preRegisters;
                                JsonArray roundMemWrites = null;
                                String inputParseErr = null;

                                if (inputEl == null || inputEl.isJsonNull()) {
                                    // empty args round
                                } else if (inputEl.isJsonArray()) {
                                    roundArgs = inputEl.getAsJsonArray();
                                } else if (inputEl.isJsonObject()) {
                                    JsonObject inObj = inputEl.getAsJsonObject();
                                    roundTag = getString(inObj, "tag", null);
                                    roundId = getString(inObj, "id", roundTag);
                                    if (roundTag == null) roundTag = roundId;
                                    String eOverride = getString(inObj, "entry", null);
                                    if (eOverride != null && !eOverride.isBlank()) roundEntry = eOverride;
                                    if (hasNonNull(inObj, "args")) {
                                        if (inObj.get("args").isJsonArray()) roundArgs = inObj.getAsJsonArray("args");
                                        else inputParseErr = "inputs[" + roundIdx + "].args must be a JSON array";
                                    }
                                    if (hasNonNull(inObj, "is_static")) roundIsStatic = inObj.get("is_static").getAsBoolean();
                                    if (hasNonNull(inObj, "thumb")) roundThumb = inObj.get("thumb").getAsBoolean();
                                    if (hasNonNull(inObj, "env_overrides")) {
                                        if (inObj.get("env_overrides").isJsonObject()) roundEnvOverrides = inObj.getAsJsonObject("env_overrides");
                                        else inputParseErr = "inputs[" + roundIdx + "].env_overrides must be a JSON object";
                                    }
                                    if (hasNonNull(inObj, "rules")) {
                                        if (inObj.get("rules").isJsonObject()) roundRules = extractRules(inObj);
                                        else inputParseErr = "inputs[" + roundIdx + "].rules must be a JSON object";
                                    }
                                    if (hasNonNull(inObj, "pre_state")) {
                                        if (inObj.get("pre_state").isJsonObject()) {
                                            JsonObject rPre = inObj.getAsJsonObject("pre_state");
                                            if (hasNonNull(rPre, "registers") && rPre.get("registers").isJsonObject()) {
                                                JsonObject merged = new JsonObject();
                                                if (preRegisters != null) preRegisters.entrySet().forEach(e -> merged.add(e.getKey(), e.getValue()));
                                                rPre.getAsJsonObject("registers").entrySet().forEach(e -> merged.add(e.getKey(), e.getValue()));
                                                roundPreRegs = merged;
                                            }
                                            if (hasNonNull(rPre, "memory_writes") && rPre.get("memory_writes").isJsonArray()) {
                                                roundMemWrites = rPre.getAsJsonArray("memory_writes");
                                            }
                                        } else {
                                            inputParseErr = "inputs[" + roundIdx + "].pre_state must be a JSON object";
                                        }
                                    }
                                } else {
                                    inputParseErr = "inputs[" + roundIdx + "] must be a JSON object or args array";
                                }

                                if (envTracker != null) envTracker.beginRound(roundIdx, roundEnvOverrides);
                                if (ruleJni != null) ruleJni.setRoundRuleOverrides(roundRules);
                                if (coverageCollector != null) coverageCollector.beginRound();

                                long rStartNs = System.nanoTime();
                                boolean rOk = false;
                                String rStop = "ok";
                                String rErr = null;
                                JsonElement rResult = JsonNull.INSTANCE;

                                try {
                                    if (inputParseErr != null) {
                                        throw new IllegalArgumentException(inputParseErr);
                                    }
                                    if (roundEntry == null || roundEntry.isBlank()) {
                                        throw new IllegalArgumentException("Missing entry for coverage_probe round " + roundIdx);
                                    }
                                    if (roundMemWrites != null && !roundMemWrites.isEmpty()) {
                                        applyMemoryWrites(roundMemWrites, emulator, module, platform, jobAddressSpace, jobGhidraImageBase, defaultAutoMap);
                                    }
                                    InvokeOutcome outcome = invokeEntry(emulator, vm, module, platform, roundEntry, roundArgs, roundIsStatic,
                                            registeredNatives, jobAddressSpace, jobGhidraImageBase, new CallOptions(faultCapture, roundThumb, null, roundPreRegs));
                                    if (timedOut.get()) {
                                        rStop = "timeout";
                                        rErr = "Emulation timed out";
                                    } else if ((coverageCollector != null && coverageCollector.roundInsnLimitHit) || budgetTracker.entryLimitHit.get()) {
                                        rStop = "insn_limit";
                                        rErr = "Round instruction limit reached";
                                    } else if (envTracker != null && envTracker.currentRoundUnimplementedSyscall) {
                                        rStop = "unimplemented_syscall";
                                        rErr = "Unimplemented syscall encountered";
                                    } else {
                                        rOk = true;
                                        rStop = "ok";
                                        rResult = outcome != null && outcome.result != null ? outcome.result : JsonNull.INSTANCE;
                                    }
                                } catch (Throwable roundErr) {
                                    rErr = safeMsg(roundErr);
                                    if (timedOut.get()) {
                                        rStop = "timeout";
                                    } else if ((coverageCollector != null && coverageCollector.roundInsnLimitHit) || budgetTracker.entryLimitHit.get()) {
                                        rStop = "insn_limit";
                                    } else if (envTracker != null && envTracker.currentRoundUnimplementedSyscall) {
                                        rStop = "unimplemented_syscall";
                                    } else if (roundErr instanceof UnsupportedOperationException && (faultCapture.missingJniException != null || isJniThrowable(roundErr))) {
                                        rStop = "missing_jni";
                                    } else if (roundErr instanceof JniFaultException || faultCapture.hasJniFault()) {
                                        rStop = "jni_fault";
                                    } else if (roundErr instanceof NativeFaultException) {
                                        rStop = "fault";
                                    } else if (roundErr instanceof IllegalArgumentException) {
                                        rStop = "invalid_input";
                                    } else if (roundErr instanceof IllegalStateException) {
                                        rStop = "infra_fault";
                                    } else {
                                        rStop = "error";
                                    }
                                } finally {
                                    if (coverageCollector != null) coverageCollector.endRound();
                                    if (envTracker != null) envTracker.clearRoundOverrides();
                                    if (ruleJni != null) ruleJni.clearRoundRuleOverrides();
                                }

                                long rDurationMs = elapsedMs(rStartNs);
                                int newBlocks = coverageCollector != null ? coverageCollector.roundNewBlocks : 0;
                                int newEdges = coverageCollector != null ? coverageCollector.roundNewEdges : 0;
                                int totalBlocks = coverageCollector != null ? coverageCollector.hitBlocks.size() : 0;
                                int roundEnvCount = envTracker != null ? envTracker.currentRoundEnvBlockCount : 0;

                                JsonObject rSummary = new JsonObject();
                                rSummary.addProperty("round_index", roundIdx);
                                if (roundId != null) rSummary.addProperty("input_id", roundId); else rSummary.add("input_id", JsonNull.INSTANCE);
                                if (roundTag != null) rSummary.addProperty("tag", roundTag); else rSummary.add("tag", JsonNull.INSTANCE);
                                rSummary.addProperty("ok", rOk);
                                rSummary.addProperty("stop_reason", rStop);
                                if (rErr != null) rSummary.addProperty("error", rErr); else rSummary.add("error", JsonNull.INSTANCE);
                                rSummary.addProperty("new_blocks", newBlocks);
                                rSummary.addProperty("new_edges", newEdges);
                                rSummary.addProperty("total_blocks", totalBlocks);
                                rSummary.addProperty("env_block_count", roundEnvCount);
                                rSummary.addProperty("duration_ms", rDurationMs);
                                rSummary.add("result", rResult);
                                covRoundResults.add(rSummary);

                                if (newBlocks > 0) {
                                    consecutiveStall = 0;
                                    JsonObject nc = new JsonObject();
                                    nc.addProperty("round_index", roundIdx);
                                    if (roundId != null) nc.addProperty("input_id", roundId); else nc.add("input_id", JsonNull.INSTANCE);
                                    if (roundTag != null) nc.addProperty("tag", roundTag); else nc.add("tag", JsonNull.INSTANCE);
                                    nc.addProperty("new_blocks", newBlocks);
                                    nc.addProperty("new_edges", newEdges);
                                    nc.addProperty("total_blocks", totalBlocks);
                                    nc.add("new_block_offsets", coverageCollector != null ? coverageCollector.roundNewBlockOffsetsJson() : new JsonArray());
                                    covNewCoverageInputs.add(nc);
                                } else {
                                    consecutiveStall++;
                                }

                                covRoundsExecuted++;
                                if (timedOut.get()) { covStopReason = "timeout"; break; }
                                if (budgetTracker.entryLimitHit.get()) { covStopReason = "insn_limit"; break; }
                                if (covStallRounds > 0 && consecutiveStall >= covStallRounds && roundIdx + 1 < planned.size()) {
                                    covStopReason = "stalled";
                                    break;
                                }
                            }
                            if ("running".equals(covStopReason)) {
                                covStopReason = (rawInputs != null && rawInputs.size() > covMaxRounds && covRoundsExecuted >= covMaxRounds)
                                        ? "max_rounds" : "completed";
                            }
                        }
                        if (hookRuntime != null) hookRuntime.currentRow = -1;
                        long covExecNs = Math.max(0L, System.nanoTime() - execStartNs);
                        covExecMs = TimeUnit.NANOSECONDS.toMillis(covExecNs);
                        covExecsPerSec = covRoundsExecuted > 0
                                ? Math.round((covRoundsExecuted / (Math.max(1L, covExecNs) / 1_000_000_000.0)) * 100.0) / 100.0
                                : 0.0;
                        // Per-round faults/missing_jni were captured into round_results & env_blocks
                        faultCapture.resetForNextRound();
                        executionPhase = "post_call";
                    }
                    default -> throw new IllegalArgumentException("Unknown action: " + action);
                }
            }

            response.addProperty("execution_phase", executionPhase);
            if (vm != null) response.add("registered_natives", extractRegisteredNatives(vm, module));

            boolean dumpFailed = false;
            if (needsModuleSnapshot) {
                byte[] afterSnapshot = safeReadMemoryPages(emulator.getBackend(), module, module.base, snapshotLen);
                boolean[] dirtyTruncated = new boolean[1];
                List<JsonObject> dirtyRegions = computeDirtyRegions(beforeSnapshot, afterSnapshot, module.base, dirtyTruncated);
                if ("unpack".equals(action) && !dirtyRegions.isEmpty()) attachInlineDirtyBytesIfEligible(spec, dirtyRegions, afterSnapshot);
                response.add("dirty_regions", toJsonArray(dirtyRegions));
                response.addProperty("dirty_regions_truncated", dirtyTruncated[0]);
                response.add("extracted_strings", toStringArray(extractPrintableStrings(beforeSnapshot, afterSnapshot, dirtyRegions)));
                if ("dump".equals(action) && hasDumpAddressOrSize(spec)) {
                    long dumpAddr = resolveDumpAddress(spec, module, platform);
                    byte[] dumpBytes = safeReadMemoryPages(emulator.getBackend(), module, dumpAddr, resolveDumpSize(spec, module, dumpAddr, maxDumpBytes));
                    response.addProperty("dump_address", hex(dumpAddr));
                    if (dumpBytes.length == 0) dumpFailed = true;
                    else writeOutboxDump(response, j.outboxRoot(), j.outboxDir(), j.targetFile().getName(), dumpBytes);
                } else {
                    response.addProperty("dump_address", hex(module.base));
                    if ("dump".equals(action) && afterSnapshot.length == 0) dumpFailed = true;
                    else writeOutboxDump(response, j.outboxRoot(), j.outboxDir(), j.targetFile().getName(), afterSnapshot);
                }
            } else if (captureDirtyForAction && preEntryWritableSnapshots != null && !preEntryWritableSnapshots.isEmpty()) {
                boolean[] dirtyTruncated = new boolean[1];
                List<String> extractedStrings = new ArrayList<>();
                List<JsonObject> dirtyRegions = diffWritableRegionSnapshots(spec, emulator.getBackend(), module, preEntryWritableSnapshots, dirtyTruncated, extractedStrings);
                response.add("dirty_regions", toJsonArray(dirtyRegions));
                response.addProperty("dirty_regions_truncated", dirtyTruncated[0]);
                response.add("extracted_strings", toStringArray(extractedStrings));
            } else {
                response.add("dirty_regions", new JsonArray()); response.addProperty("dirty_regions_truncated", false);
                response.add("extracted_strings", new JsonArray());
            }

            if ("call".equals(action) && (hasNonNull(spec, "dump_address") || hasNonNull(spec, "address")) && !timedOut.get() && !insnLimitHit.get()) {
                long dumpAddr = resolveDumpAddress(spec, module, platform);
                byte[] dumpBytes = safeReadMemoryPages(emulator.getBackend(), module, dumpAddr, resolveDumpSize(spec, module, dumpAddr, maxDumpBytes));
                response.addProperty("dump_address", hex(dumpAddr));
                if (dumpBytes.length == 0) {
                    response.addProperty("dump_status", "empty_or_unmapped");
                    response.addProperty("dump_size", 0);
                } else {
                    writeOutboxDump(response, j.outboxRoot(), j.outboxDir(), j.targetFile().getName(), dumpBytes);
                    int hexLen = Math.min(dumpBytes.length, MAX_DUMP_HEX_BYTES);
                    byte[] hexSlice = hexLen == dumpBytes.length ? dumpBytes : Arrays.copyOf(dumpBytes, hexLen);
                    response.addProperty("dump_hex", bytesToHex(hexSlice));
                    if (dumpBytes.length > MAX_DUMP_HEX_BYTES) response.addProperty("dump_hex_truncated", true);
                    response.addProperty("dump_status", "ok");
                }
            }

            if (hasNonNull(spec, "dump_relocated_data") && spec.get("dump_relocated_data").isJsonPrimitive() && spec.get("dump_relocated_data").getAsBoolean()) {
                response.add("relocation_overlay", dumpRelocationOverlay(emulator, module, memory.getLoadedModules(), jobGhidraImageBase));
            }
            if (hasNonNull(spec, "read_memory")) response.add("memory_reads", executeReadMemory(spec, emulator.getBackend(), module, platform));
            freeBlocks(deferredBlocks);

            if (isCoverageProbe) {
                attachCoverageTelemetry(response, module, coverageCollector, envTracker, covSnapshot,
                        covInitMs, covExecMs, covRoundsExecuted, covExecsPerSec, covStopReason,
                        covNewCoverageInputs, covRoundResults, j.startNs());
            } else if (isIndirectBranchMode) attachIndirectBranchTelemetry(response, indirectCollector);
            else if ("trace".equals(action)) {
                response.add("trace", toJsonArray(traceEntries));
                response.addProperty("trace_truncated", standardTraceTruncated.get() || traceEntries.size() >= maxTraceEntries);
            }

            attachJniTelemetry(response, ruleJni);
            attachHookTelemetry(response, hookRuntime);
            attachInsnsExecuted(response, budgetTracker, hasInsnCounting);
            if (detEnv != null) response.add("deterministic_env_applied", detEnv.toJson());
            response.addProperty("duration_ms", elapsedMs(j.startNs()));

            if (faultCapture.missingJniException != null) throw faultCapture.missingJniException;
            if (faultCapture.hasJniFault()) {
                return buildJniFaultResponse(response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime,
                        faultCapture, budgetTracker, hasInsnCounting, executionPhase, "JNI fault during " + executionPhase + ": " + faultCapture.jniFaultReason, j.startNs());
            }
            if (timedOut.get()) {
                response.addProperty("ok", false); response.addProperty("status", "timeout");
                response.addProperty("error", "Emulation timed out after " + j.timeoutMs() + " ms");
                if ("batch_oracle".equals(action)) response.addProperty("analysis_status", batchOkRows > 0 ? "partial" : "failed");
            } else if (budgetTracker.initLimitHit.get()) {
                response.addProperty("ok", false); response.addProperty("status", "init_insn_limit");
                response.addProperty("error", "Init instruction limit reached (" + j.initMaxInsns() + ") during " + executionPhase
                        + ((entry != null && !entry.isBlank()) ? "; target entry '" + entry + "' was not reached" : "; target entry was not reached"));
            } else if (insnLimitHit.get()) {
                response.addProperty("ok", false); response.addProperty("status", "insn_limit");
                response.addProperty("error", "Instruction limit reached: " + j.maxInsns());
                if ("batch_oracle".equals(action)) response.addProperty("analysis_status", batchOkRows > 0 ? "partial" : "failed");
            } else if (dumpFailed) {
                response.addProperty("ok", false); response.addProperty("status", "sample_fault");
                response.addProperty("error", "dump_read_empty_or_unmapped");
            } else if ("batch_oracle".equals(action) && batchTotalRows > 0 && batchOkRows == 0 && batchFailedRows > 0) {
                response.addProperty("ok", false); response.addProperty("status", "batch_failed");
                response.addProperty("analysis_status", "failed");
                response.addProperty("error", "All " + batchFailedRows + "/" + batchTotalRows + " batch_oracle rows failed"
                        + (firstBatchRowError != null ? "; first error: " + firstBatchRowError : ""));
            } else if ("batch_oracle".equals(action) && (batchFailedRows > 0 || batchUnexecutedRows > 0)) {
                response.addProperty("ok", true); response.addProperty("status", "partial");
                response.addProperty("analysis_status", "partial");
                response.addProperty("partial", true);
            } else {
                response.addProperty("ok", true); response.addProperty("status", "ok");
                if ("batch_oracle".equals(action)) response.addProperty("analysis_status", "complete");
            }
            return response;
        } catch (JniFaultException jfe) {
            if (isCoverageProbe) attachCoverageTelemetry(response, module, coverageCollector, envTracker, covSnapshot, covInitMs, covExecMs, covRoundsExecuted, covExecsPerSec, covStopReason, covNewCoverageInputs, covRoundResults, j.startNs());
            return buildJniFaultResponse(response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime,
                    faultCapture, budgetTracker, hasInsnCounting, executionPhase, jfe.getMessage(), j.startNs());
        } catch (UnsupportedOperationException e) {
            if (isCoverageProbe) attachCoverageTelemetry(response, module, coverageCollector, envTracker, covSnapshot, covInitMs, covExecMs, covRoundsExecuted, covExecsPerSec, covStopReason, covNewCoverageInputs, covRoundResults, j.startNs());
            return finalizeFailure(response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime, faultCapture,
                    budgetTracker, hasInsnCounting, executionPhase, "missing_jni", safeMsg(e), true, false, null, j.startNs());
        } catch (SecurityException | IllegalArgumentException e) {
            return finalizeFailure(response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime, faultCapture,
                    budgetTracker, hasInsnCounting, executionPhase, "invalid_request", safeMsg(e), false, false, null, j.startNs());
        } catch (BackendException be) {
            if (isCoverageProbe) attachCoverageTelemetry(response, module, coverageCollector, envTracker, covSnapshot, covInitMs, covExecMs, covRoundsExecuted, covExecsPerSec, covStopReason, covNewCoverageInputs, covRoundResults, j.startNs());
            if (faultCapture.hasJniFault()) {
                return buildJniFaultResponse(response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime,
                        faultCapture, budgetTracker, hasInsnCounting, executionPhase, "JNI fault during " + executionPhase + ": " + faultCapture.jniFaultReason, j.startNs());
            }
            if ("dynarmic".equals(backendChoice)) throw be;
            return finalizeFailure(response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime, faultCapture,
                    budgetTracker, hasInsnCounting, executionPhase, timedOut.get() ? "timeout" : "sample_fault", safeMsg(be),
                    true, true, be, j.startNs());
        } catch (IllegalStateException ise) {
            if (isCoverageProbe) attachCoverageTelemetry(response, module, coverageCollector, envTracker, covSnapshot, covInitMs, covExecMs, covRoundsExecuted, covExecsPerSec, covStopReason, covNewCoverageInputs, covRoundResults, j.startNs());
            if (faultCapture.hasJniFault() || (module != null && isJniThrowable(ise))) {
                if (!faultCapture.hasJniFault()) faultCapture.recordJniFault(emulator, ise, 2, 0);
                return buildJniFaultResponse(response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime,
                        faultCapture, budgetTracker, hasInsnCounting, executionPhase, "JNI fault during " + executionPhase + ": " + faultCapture.jniFaultReason, j.startNs());
            }
            if (timedOut.get()) {
                return finalizeFailure(response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime, faultCapture,
                        budgetTracker, hasInsnCounting, executionPhase, "timeout", safeMsg(ise),
                        true, faultCapture.captured || "unicorn2".equals(backendChoice), ise, j.startNs());
            }
            if (faultCapture.captured) {
                return finalizeFailure(response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime, faultCapture,
                        budgetTracker, hasInsnCounting, executionPhase, "sample_fault", safeMsg(ise),
                        true, true, ise, j.startNs());
            }
            response.addProperty("infra_fault", true);
            return finalizeFailure(response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime, faultCapture,
                    budgetTracker, hasInsnCounting, executionPhase, "infra_fault", "Internal platform error: " + safeMsg(ise),
                    false, false, null, j.startNs());
        } catch (Throwable t) {
            if (isCoverageProbe) attachCoverageTelemetry(response, module, coverageCollector, envTracker, covSnapshot, covInitMs, covExecMs, covRoundsExecuted, covExecsPerSec, covStopReason, covNewCoverageInputs, covRoundResults, j.startNs());
            if (faultCapture.hasJniFault() || (module != null && isJniThrowable(t))) {
                if (!faultCapture.hasJniFault()) faultCapture.recordJniFault(emulator, t, 2, 0);
                return buildJniFaultResponse(response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime,
                        faultCapture, budgetTracker, hasInsnCounting, executionPhase, "JNI fault during " + executionPhase + ": " + faultCapture.jniFaultReason, j.startNs());
            }
            return finalizeFailure(response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime, faultCapture,
                    budgetTracker, hasInsnCounting, executionPhase, timedOut.get() ? "timeout" : "sample_fault", safeMsg(t),
                    true, faultCapture.captured || "unicorn2".equals(backendChoice), t, j.startNs());
        } finally {
            finished.set(true);
            if (watchdogFuture != null) watchdogFuture.cancel(false);
            ScheduledFuture<?> haltFuture = haltFutureRef.getAndSet(null);
            if (haltFuture != null) haltFuture.cancel(false);
            try { freeBlocks(deferredBlocks); } catch (Throwable ignored) {}
            if (covSnapshot != null && emulator != null) { try { covSnapshot.close(emulator.getBackend()); } catch (Throwable ignored) {} }
            if (emulator != null) {
                boolean closedOk = false;
                try {
                    emulator.close();
                    closedOk = true;
                } catch (Throwable ignored) {
                }
                if (!closedOk) {
                    try { emulator.getBackend().destroy(); } catch (Throwable ignored) {}
                }
            }
        }
    }

    // deterministic_env: generic entropy / wall-clock interception
    private static final long DEFAULT_DET_SEED = 0x5eed1234L, DEFAULT_DET_EPOCH_SEC = 1_700_000_000L;
    private static final int MAX_DET_FILL_BYTES = 1024 * 1024, MAX_RELOC_SLOTS = 4096, MAX_SIBLING_LIBS = 16;
    private static final long MAX_RELOC_SCAN_BYTES = 64L * 1024L * 1024L;
    private static final List<String> DET_SYMBOLS = List.of(
            "arc4random", "arc4random_buf", "arc4random_uniform", "SecRandomCopyBytes",
            "getrandom", "getentropy", "rand", "random", "rand_r", "lrand48", "mrand48",
            "time", "gettimeofday", "clock_gettime", "mach_absolute_time");

    static DeterministicEnv parseDeterministicEnv(JsonObject spec) {
        if (!hasNonNull(spec, "deterministic_env")) return null;
        JsonElement el = spec.get("deterministic_env");
        long seed = DEFAULT_DET_SEED, epoch = DEFAULT_DET_EPOCH_SEC;
        if (el.isJsonPrimitive() && el.getAsJsonPrimitive().isBoolean()) {
            if (!el.getAsBoolean()) return null;
        } else if (el.isJsonObject()) {
            JsonObject o = el.getAsJsonObject();
            if (hasNonNull(o, "enabled") && !o.get("enabled").getAsBoolean()) return null;
            if (hasNonNull(o, "seed")) seed = parseAddressOrLong(o.get("seed"));
            if (hasNonNull(o, "epoch_sec")) epoch = parseAddressOrLong(o.get("epoch_sec"));
        } else {
            throw new IllegalArgumentException("deterministic_env must be a boolean or an object {seed, epoch_sec}");
        }
        return new DeterministicEnv(seed, epoch);
    }

    static final class DeterministicEnv {
        final long seed, epochSec;
        private long state;
        private final Map<String, UnidbgPointer> stubs = new HashMap<>();
        private final Set<String> hooked = new LinkedHashSet<>();
        private final List<String> skipped = new ArrayList<>();
        private final Map<String, AtomicLong> hits = new LinkedHashMap<>();
        private final Set<Long> patchedAddrs = new HashSet<>();

        DeterministicEnv(long seed, long epochSec) { this.seed = seed; this.epochSec = epochSec; this.state = seed; }

        synchronized long next() {
            state += 0x9E3779B97F4A7C15L;
            long z = state;
            z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
            z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
            return z ^ (z >>> 31);
        }

        byte[] bytes(int n) {
            byte[] out = new byte[n];
            for (int i = 0; i < n; ) {
                long v = next();
                for (int k = 0; k < 8 && i < n; k++, i++) out[i] = (byte) (v >>> (8 * k));
            }
            return out;
        }

        private static String normalize(String symbolName) {
            if (symbolName == null) return null;
            int at = symbolName.indexOf('@');
            String n = at > 0 ? symbolName.substring(0, at) : symbolName;
            if (!DET_SYMBOLS.contains(n) && n.startsWith("_") && DET_SYMBOLS.contains(n.substring(1))) n = n.substring(1);
            return DET_SYMBOLS.contains(n) ? n : null;
        }

        synchronized UnidbgPointer stubFor(Emulator<?> emulator, String name) {
            UnidbgPointer p = stubs.get(name);
            if (p != null) return p;
            final DeterministicEnv self = this;
            p = emulator.is64Bit()
                    ? emulator.getSvcMemory().registerSvc(new Arm64Svc("det_" + name) { @Override public long handle(Emulator<?> e) { return self.onCall(e, name); } })
                    : emulator.getSvcMemory().registerSvc(new ArmSvc("det_" + name) { @Override public long handle(Emulator<?> e) { return self.onCall(e, name); } });
            stubs.put(name, p);
            return p;
        }

        void installImportListener(Emulator<?> emulator, Memory memory) {
            try {
                memory.addHookListener((svcMemory, libraryName, symbolName, old) -> {
                    try {
                        String n = normalize(symbolName);
                        if (n == null) return 0L;
                        UnidbgPointer p = stubFor(emulator, n);
                        synchronized (DeterministicEnv.this) { hooked.add(n + "@import"); }
                        return p.peer;
                    } catch (Throwable t) { return 0L; }
                });
            } catch (Throwable t) { skipped.add("import_listener: " + safeMsg(t)); }
        }

        void patchExports(Emulator<?> emulator, Collection<Module> modules, boolean codeHooksAvailable) {
            if (modules == null) return;
            for (Module m : new ArrayList<>(modules)) {
                for (String name : DET_SYMBOLS) {
                    try {
                        Symbol s = m.findSymbolByName(name, false);
                        if (s == null) s = m.findSymbolByName("_" + name, false);
                        if (s == null || s.isUndef()) continue;
                        long addr = s.getAddress(), clean = emulator.is64Bit() ? addr : (addr & ~1L);
                        if (addr == 0L || clean < m.base || clean >= m.base + m.size || !patchedAddrs.add(clean)) continue;
                        String label = m.name + "!" + name;
                        if (patchInline(emulator, addr, symbolSize(s), name)) hooked.add(label);
                        else if (codeHooksAvailable && installCodeHook(emulator, clean, name)) hooked.add(label + "@code_hook");
                        else skipped.add(label);
                    } catch (Throwable t) { skipped.add(m.name + "!" + name + ": " + safeMsg(t)); }
                }
            }
        }

        private static long symbolSize(Symbol s) {
            try {
                Field f = s.getClass().getDeclaredField("elfSymbol");
                f.setAccessible(true);
                Object es = f.get(s);
                return es == null ? -1L : es.getClass().getField("size").getLong(es);
            } catch (Throwable t) { return -1L; }
        }

        private boolean patchInline(Emulator<?> emulator, long addr, long symSize, String name) {
            if (symSize <= 0L) return false;
            long stub = stubFor(emulator, name).peer;
            java.nio.ByteBuffer bb;
            long at = addr;
            if (emulator.is64Bit()) {
                if (symSize < 16L || (addr & 3L) != 0L) return false;
                bb = java.nio.ByteBuffer.allocate(16).order(java.nio.ByteOrder.LITTLE_ENDIAN)
                        .putInt(0x58000051).putInt(0xD61F0220).putLong(stub);
            } else if ((addr & 1L) == 0L) {
                if (symSize < 8L || (addr & 3L) != 0L) return false;
                bb = java.nio.ByteBuffer.allocate(8).order(java.nio.ByteOrder.LITTLE_ENDIAN)
                        .putInt(0xE51FF004).putInt((int) stub);
            } else {
                at = addr & ~1L;
                boolean aligned = (at & 3L) == 0L;
                int len = aligned ? 8 : 10;
                if (symSize < len) return false;
                bb = java.nio.ByteBuffer.allocate(len).order(java.nio.ByteOrder.LITTLE_ENDIAN);
                if (!aligned) bb.putShort((short) 0xBF00);
                bb.putShort((short) 0xF8DF).putShort((short) 0xF000).putInt((int) stub);
            }
            emulator.getBackend().mem_write(at, bb.array());
            return true;
        }

        private boolean installCodeHook(Emulator<?> emulator, long va, String name) {
            boolean isArm32 = !emulator.is64Bit();
            try {
                addCodeHook(emulator.getBackend(), va, va, (b, addr, sz) -> {
                    long ret = onCall(emulator, name);
                    if (isArm32) {
                        b.reg_write(ArmConst.UC_ARM_REG_R0, ret & 0xFFFFFFFFL);
                        writePc(b, b.reg_read(ArmConst.UC_ARM_REG_LR).longValue() & 0xFFFFFFFFL, true);
                    } else {
                        b.reg_write(Arm64Const.UC_ARM64_REG_X0, ret);
                        writePc(b, b.reg_read(Arm64Const.UC_ARM64_REG_X30).longValue(), false);
                    }
                }, null);
                return true;
            } catch (Throwable t) { return false; }
        }

        private void fill(Backend b, long ptr, long n) {
            if (ptr != 0L && n > 0L) b.mem_write(ptr, bytes((int) Math.min(n, MAX_DET_FILL_BYTES)));
        }

        private static void writeWord(Backend b, long ptr, long v, int ws) {
            byte[] out = new byte[ws];
            for (int k = 0; k < ws; k++) out[k] = (byte) (v >>> (8 * k));
            b.mem_write(ptr, out);
        }

        long onCall(Emulator<?> e, String name) {
            synchronized (this) { hits.computeIfAbsent(name, k -> new AtomicLong()).incrementAndGet(); }
            Backend b = e.getBackend();
            boolean isArm32 = !e.is64Bit();
            int ws = isArm32 ? 4 : 8;
            try {
                return switch (name) {
                    case "arc4random" -> next() & 0xFFFFFFFFL;
                    case "arc4random_uniform" -> { long n = readArgValue(b, 0, isArm32) & 0xFFFFFFFFL; yield n == 0L ? 0L : Long.remainderUnsigned(next() >>> 1, n); }
                    case "arc4random_buf", "getentropy" -> { fill(b, readArgValue(b, 0, isArm32), readArgValue(b, 1, isArm32)); yield 0L; }
                    case "SecRandomCopyBytes" -> { fill(b, readArgValue(b, 2, isArm32), readArgValue(b, 1, isArm32)); yield 0L; }
                    case "getrandom" -> { long n = Math.min(readArgValue(b, 1, isArm32), MAX_DET_FILL_BYTES); fill(b, readArgValue(b, 0, isArm32), n); yield n; }
                    case "rand", "random", "rand_r", "lrand48" -> (next() >>> 33) & 0x7FFFFFFFL;
                    case "mrand48" -> (long) (int) (next() >>> 32);
                    case "time" -> { long t = readArgValue(b, 0, isArm32); if (t != 0L) writeWord(b, t, epochSec, ws); yield epochSec; }
                    case "gettimeofday", "clock_gettime" -> {
                        long ptr = readArgValue(b, "clock_gettime".equals(name) ? 1 : 0, isArm32);
                        if (ptr != 0L) { writeWord(b, ptr, epochSec, ws); writeWord(b, ptr + ws, 0L, ws); }
                        yield 0L;
                    }
                    case "mach_absolute_time" -> epochSec * 1_000_000_000L;
                    default -> 0L;
                };
            } catch (Throwable t) { return -1L; }
        }

        synchronized JsonObject toJson() {
            JsonObject o = new JsonObject();
            o.addProperty("enabled", true);
            o.addProperty("seed", hex(seed));
            o.addProperty("epoch_sec", epochSec);
            o.add("hooked_symbols", toStringArray(hooked));
            if (!skipped.isEmpty()) o.add("skipped", toStringArray(skipped));
            JsonObject ho = new JsonObject();
            hits.forEach((k, v) -> ho.addProperty(k, v.get()));
            o.add("hits", ho);
            return o;
        }
    }

    private static JsonObject dumpRelocationOverlay(Emulator<?> emulator, Module module, Collection<Module> loaded, long ghidraImageBase) {
        JsonObject out = new JsonObject();
        JsonArray slots = new JsonArray(), scanned = new JsonArray();
        boolean truncated = false;
        int ps = emulator.is64Bit() ? 8 : 4, count = 0;
        Backend b = emulator.getBackend();
        List<Module> targets = new ArrayList<>(loaded != null ? loaded : Collections.singletonList(module));
        long svcBase = 0L, svcEnd = 0L;
        try { svcBase = emulator.getSvcMemory().getBase(); svcEnd = svcBase + emulator.getSvcMemory().getSize(); } catch (Throwable ignored) {}

        List<long[]> scanRanges = new ArrayList<>();
        if (module.getRegions() != null) {
            for (MemRegion reg : module.getRegions()) {
                if (reg != null && (reg.perms & UnicornConst.UC_PROT_READ) != 0 && (reg.perms & UnicornConst.UC_PROT_EXEC) == 0
                        && Long.compareUnsigned(reg.end, reg.begin) > 0) {
                    scanRanges.add(new long[]{reg.begin, reg.end, reg.perms});
                }
            }
        }
        long scannedBytes = 0L;
        outer:
        for (long[] r : scanRanges) {
            JsonObject ro = new JsonObject();
            ro.addProperty("begin", hex(r[0])); ro.addProperty("end", hex(r[1])); ro.addProperty("perms", formatPerms((int) r[2]));
            scanned.add(ro);
            long start = (r[0] + ps - 1) & ~((long) ps - 1);
            for (long chunk = start; chunk < r[1]; chunk += 0x10000L) {
                if (scannedBytes >= MAX_RELOC_SCAN_BYTES) { truncated = true; break outer; }
                int len = (int) Math.min(0x10000L, r[1] - chunk);
                byte[] data;
                try { data = b.mem_read(chunk, len); }
                catch (Throwable t) { data = safeReadMemoryPages(b, module, chunk, len); if (data == null || data.length == 0) continue; }
                scannedBytes += data.length;
                for (int off = 0; off + ps <= data.length; off += ps) {
                    long v = 0L;
                    for (int k = ps - 1; k >= 0; k--) v = (v << 8) | (data[off + k] & 0xFFL);
                    if (v == 0L) continue;
                    long clean = ps == 4 ? (v & ~1L) : v;
                    Module tm = null;
                    for (Module m : targets) {
                        if (Long.compareUnsigned(clean, m.base) >= 0 && Long.compareUnsigned(clean, m.base + m.size) < 0) { tm = m; break; }
                    }
                    boolean inSvc = tm == null && svcEnd > svcBase && Long.compareUnsigned(clean, svcBase) >= 0 && Long.compareUnsigned(clean, svcEnd) < 0;
                    if (tm == null && !inSvc) continue;
                    if (count >= MAX_RELOC_SLOTS) { truncated = true; break outer; }
                    long va = chunk + off;
                    long effBase = effectiveImageBase(module);
                    JsonObject s = new JsonObject();
                    s.addProperty("va", hex(va)); s.addProperty("target_va", hex(v)); s.addProperty("offset", hex(va - effBase));
                    if (ghidraImageBase != 0L) s.addProperty("ghidra_va", hex(va - effBase + ghidraImageBase));
                    if (tm != null) { s.addProperty("target_module", tm.name); s.addProperty("target_offset", hex(v - effectiveImageBase(tm))); }
                    else s.addProperty("target_module", "[svc]");
                    slots.add(s); count++;
                }
            }
        }
        out.add("slots", slots); out.addProperty("count", count); out.addProperty("truncated", truncated);
        out.addProperty("pointer_size", ps); out.addProperty("module_base", hex(module.base)); out.addProperty("image_base", hex(effectiveImageBase(module))); out.add("regions_scanned", scanned);
        return out;
    }

    private static final String STORE_ID_FILENAME = ".store_id";
    private static final long MAX_STORE_ID_BYTES = 1024L;

    static void attachFilesMountHealth(JsonObject health) {
        attachFilesMountHealth(health, resolveCanonicalRoot());
    }

    static void attachFilesMountHealth(JsonObject health, Path filesRoot) {
        boolean rootExists = false;
        String storeId = null;
        try {
            if (filesRoot != null && Files.isDirectory(filesRoot)) {
                rootExists = true;
                Path sentinel = filesRoot.resolve(STORE_ID_FILENAME);
                if (Files.isRegularFile(sentinel) && Files.isReadable(sentinel)) {
                    long sz = Files.size(sentinel);
                    if (sz > 0L && sz <= MAX_STORE_ID_BYTES) {
                        String raw = Files.readString(sentinel, StandardCharsets.UTF_8).trim();
                        if (!raw.isEmpty()) {
                            storeId = raw;
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
            // Health probes must stay fast and exception-safe.
        }
        health.addProperty("files_root_exists", rootExists);
        if (storeId != null) {
            health.addProperty("files_store_id", storeId);
        } else {
            health.add("files_store_id", JsonNull.INSTANCE);
        }
    }

    private static Path resolveCanonicalRoot() {
        String rootEnv = System.getenv().getOrDefault("UNIDBG_FILES_ROOT", DEFAULT_FILES_ROOT);
        Path root = Paths.get((rootEnv == null || rootEnv.isBlank()) ? DEFAULT_FILES_ROOT : rootEnv).toAbsolutePath().normalize();
        if (Files.exists(root)) { try { return root.toRealPath(); } catch (IOException ignored) {} }
        return root;
    }

    static Path resolveCanonicalOutboxRoot() {
        String rootEnv = System.getenv().getOrDefault("UNIDBG_OUTBOX_DIR", DEFAULT_OUTBOX_ROOT);
        Path root = Paths.get((rootEnv == null || rootEnv.isBlank()) ? DEFAULT_OUTBOX_ROOT : rootEnv).toAbsolutePath().normalize();
        if (Files.exists(root)) { try { return root.toRealPath(); } catch (IOException ignored) {} }
        return root;
    }

    static Path validatePathWithinRoot(String rawPath, Path canonicalRoot, String fieldName) {
        if (rawPath == null || rawPath.isBlank()) {
            throw new IllegalArgumentException("Invalid path for " + fieldName);
        }
        Path parsed;
        try {
            parsed = Paths.get(rawPath);
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid path for " + fieldName, e);
        }
        if (!parsed.isAbsolute()) {
            throw new SecurityException("Path for '" + fieldName + "' must be absolute within sandbox root");
        }
        for (Path part : parsed) {
            String seg = part.toString();
            if ("..".equals(seg)) {
                throw new SecurityException("Path for '" + fieldName + "' escapes allowed sandbox root");
            }
        }
        Path normalized = parsed.toAbsolutePath().normalize();
        Path resolved = normalized;
        if (Files.exists(normalized, LinkOption.NOFOLLOW_LINKS) || Files.exists(normalized)) {
            try {
                resolved = normalized.toRealPath();
            } catch (IOException e) {
                throw new SecurityException("Cannot canonicalize " + fieldName + " path");
            }
        } else {
            Path ancestor = normalized.getParent();
            while (ancestor != null && !Files.exists(ancestor, LinkOption.NOFOLLOW_LINKS) && !Files.exists(ancestor)) {
                ancestor = ancestor.getParent();
            }
            if (ancestor != null) {
                try {
                    Path realAncestor = ancestor.toRealPath();
                    resolved = realAncestor.resolve(ancestor.relativize(normalized)).normalize();
                } catch (IOException e) {
                    throw new SecurityException("Cannot canonicalize " + fieldName + " ancestor path");
                }
            }
        }
        if (!resolved.startsWith(canonicalRoot)) {
            throw new SecurityException("Path for '" + fieldName + "' escapes allowed sandbox root");
        }
        return resolved;
    }

    private static String detectActualBackend(Backend backend) {
        if (backend == null) return "unknown";
        String name = backend.getClass().getSimpleName().toLowerCase(Locale.ROOT);
        if (name.contains("dynarmic")) return "dynarmic";
        if (name.contains("unicorn2")) return "unicorn2";
        if (name.contains("unicorn")) return "unicorn";
        return name;
    }

    private static void installFaultHook(Emulator<?> emulator, FaultCapture capture) {
        try {
            emulator.getBackend().hook_add_new(new EventMemHook() {
                @Override public boolean hook(Backend backend, long address, int size, long value, Object user, UnmappedType unmappedType) {
                    String evType = unmappedType != null ? "unmapped_" + unmappedType.name().toLowerCase(Locale.ROOT) : "invalid_memory_access";
                    PcLr r = readCtxPcLr(emulator, 0L, false, 0L, false);
                    capture.lastFaultType = evType; capture.lastFaultVaddr = address; capture.lastPc = r.pc; capture.lastHasPc = r.hasPc;
                    capture.eventCount.incrementAndGet();
                    if (!capture.captured) {
                        capture.captured = true; capture.faultVaddr = address; capture.faultSize = size; capture.faultType = evType;
                        capture.pc = r.pc; capture.hasPc = r.hasPc; capture.lr = r.lr; capture.hasLr = r.hasLr;
                    }
                    return false;
                }
                @Override public void onAttach(UnHook unHook) {}
                @Override public void detach() {}
            }, UnicornConst.UC_HOOK_MEM_INVALID, null);
        } catch (Throwable ignored) {}
    }

    private static void attachFaultTelemetry(JsonObject response, Emulator<?> emulator, Module module, FaultCapture capture, Throwable err) {
        PcLr r = readCtxPcLr(emulator, capture.lastHasPc ? capture.lastPc : capture.pc, capture.lastHasPc || capture.hasPc, capture.lr, capture.hasLr);
        if (capture.captured) {
            response.addProperty("fault_type", capture.lastFaultType != null ? capture.lastFaultType : capture.faultType);
            response.addProperty("fault_vaddr", hex(capture.lastFaultType != null ? capture.lastFaultVaddr : capture.faultVaddr));
            response.addProperty("fault_events", capture.eventCount.get());
            if (capture.eventCount.get() > 1) {
                response.addProperty("first_fault_type", capture.faultType);
                response.addProperty("first_fault_vaddr", hex(capture.faultVaddr));
            }
        } else if (err != null) {
            response.addProperty("fault_type", err.getClass().getSimpleName());
        }
        addPcLrFields(response, module, r, false);
    }

    private static void runAndroidInitFunctions(Emulator<?> emulator, Module targetModule, List<Module> siblingModules,
                                                AtomicBoolean timedOut, AtomicBoolean insnLimitHit, FaultCapture faultCapture) {
        Set<Module> visited = Collections.newSetFromMap(new IdentityHashMap<>());
        if (siblingModules != null) for (Module sib : siblingModules) runAndroidModuleInitPostOrder(emulator, sib, visited, timedOut, insnLimitHit, faultCapture);
        runAndroidModuleInitPostOrder(emulator, targetModule, visited, timedOut, insnLimitHit, faultCapture);
    }

    private static JsonArray loadSiblingLibs(JsonObject spec, Emulator<?> emulator, List<Module> out) {
        if (!hasNonNull(spec, "sibling_libs")) return null;
        if (!spec.get("sibling_libs").isJsonArray()) throw new IllegalArgumentException("sibling_libs must be a JSON array of paths");
        JsonArray libs = spec.getAsJsonArray("sibling_libs");
        if (libs.size() > MAX_SIBLING_LIBS) throw new IllegalArgumentException("sibling_libs exceeds maximum (" + MAX_SIBLING_LIBS + "): " + libs.size());
        Path root = resolveCanonicalRoot();
        JsonArray status = new JsonArray();
        for (int i = 0; i < libs.size(); i++) {
            JsonElement el = libs.get(i);
            JsonObject st = new JsonObject();
            st.addProperty("index", i);
            String rawPath = (el != null && el.isJsonPrimitive()) ? el.getAsString()
                    : (el != null && el.isJsonObject() ? getString(el.getAsJsonObject(), "path", null) : null);
            st.addProperty("path", rawPath != null ? rawPath : "");
            if (rawPath == null || rawPath.isBlank()) {
                st.addProperty("status", "error"); st.addProperty("error", "missing path"); status.add(st); continue;
            }
            try {
                File f = validatePathWithinRoot(rawPath, root, "sibling_libs[" + i + "]").toFile();
                if (!f.isFile() || !f.canRead()) throw new IllegalArgumentException("not found or unreadable");
                Module m = emulator.loadLibrary(f, false);
                out.add(m);
                st.addProperty("status", "loaded"); st.addProperty("name", m.name); st.addProperty("base", hex(m.base)); st.addProperty("size", m.size);
            } catch (SecurityException se) { throw se; }
            catch (Throwable t) { st.addProperty("status", "error"); st.addProperty("error", safeMsg(t)); }
            status.add(st);
        }
        return status;
    }

    private static boolean shouldStopInit(AtomicBoolean timedOut, AtomicBoolean insnLimitHit, FaultCapture fc) {
        return timedOut.get() || insnLimitHit.get() || (fc != null && fc.shouldAbort());
    }

    private static void runAndroidModuleInitPostOrder(Emulator<?> emulator, Module mod, Set<Module> visited,
                                                      AtomicBoolean timedOut, AtomicBoolean insnLimitHit, FaultCapture faultCapture) {
        if (mod == null || !visited.add(mod) || shouldStopInit(timedOut, insnLimitHit, faultCapture)) return;
        Collection<Module> needed = mod.getNeededLibraries();
        if (needed != null) {
            for (Module dep : needed) {
                runAndroidModuleInitPostOrder(emulator, dep, visited, timedOut, insnLimitHit, faultCapture);
                if (shouldStopInit(timedOut, insnLimitHit, faultCapture)) return;
            }
        }
        if (mod instanceof LinuxModule linuxModule && linuxModule.initFunctionList != null) {
            for (InitFunction initFn : linuxModule.initFunctionList) {
                if (shouldStopInit(timedOut, insnLimitHit, faultCapture)) return;
                initFn.call(emulator);
            }
        }
    }

    private static void runIosInitializers(Emulator<?> emulator, Module module, AtomicBoolean timedOut, AtomicBoolean insnLimitHit) {
        if (!(module instanceof MachOModule machOModule) || timedOut.get() || insnLimitHit.get()) return;
        try {
            Method doInit = MachOModule.class.getDeclaredMethod("doInitialization", Emulator.class);
            doInit.setAccessible(true);
            doInit.invoke(machOModule, emulator);
            return;
        } catch (java.lang.reflect.InvocationTargetException ite) {
            Throwable cause = ite.getCause();
            if (cause instanceof RuntimeException re) throw re;
            throw new RuntimeException("iOS initializer failed: " + safeMsg(cause != null ? cause : ite), cause);
        } catch (ReflectiveOperationException ignored) {}
        try {
            Field listField = MachOModule.class.getDeclaredField("initFunctionList");
            listField.setAccessible(true);
            if (listField.get(machOModule) instanceof List<?> list) {
                for (Object item : list) {
                    if (timedOut.get() || insnLimitHit.get()) return;
                    if (item instanceof InitFunction fn) fn.call(emulator);
                }
            }
        } catch (ReflectiveOperationException ignored) {}
    }

    static JsonArray extractSegments(Module module) {
        JsonArray arr = new JsonArray();
        if (module == null || module.getRegions() == null) return arr;
        long imageBase = effectiveImageBase(module);
        long baseDelta = imageBase - module.base;
        for (MemRegion reg : module.getRegions()) {
            if (reg == null) continue;
            JsonObject obj = new JsonObject();
            obj.addProperty("name", reg.getName() != null ? reg.getName() : "");
            obj.addProperty("vaddr", hex(reg.begin));
            obj.addProperty("file_offset", hex(effectiveSegmentFileOffset(reg, baseDelta)));
            obj.addProperty("size", Math.max(0L, reg.end - reg.begin));
            obj.addProperty("perms", formatPerms(reg.perms));
            arr.add(obj);
        }
        return arr;
    }

    static long effectiveSegmentFileOffset(MemRegion reg, long baseDelta) {
        if (reg == null) return 0L;
        if (baseDelta != 0L && reg.perms != 0 && !"__PAGEZERO".equals(reg.getName())
                && Long.compareUnsigned(reg.offset, baseDelta) >= 0) {
            return reg.offset - baseDelta;
        }
        return reg.offset;
    }

    private static String formatPerms(int perms) {
        return "" + ((perms & UnicornConst.UC_PROT_READ) != 0 ? 'r' : '-')
                + ((perms & UnicornConst.UC_PROT_WRITE) != 0 ? 'w' : '-')
                + ((perms & UnicornConst.UC_PROT_EXEC) != 0 ? 'x' : '-');
    }

    private static List<RegisteredNative> collectRegisteredNatives(VM vm, Module module) {
        List<RegisteredNative> list = new ArrayList<>();
        if (!(vm instanceof BaseVM baseVm)) return list;
        try {
            Field cmf = BaseVM.class.getDeclaredField("classMap"); cmf.setAccessible(true);
            if (!(cmf.get(baseVm) instanceof Map<?, ?> classMap)) return list;
            Field nmf = DvmClass.class.getDeclaredField("nativesMap"); nmf.setAccessible(true);
            for (Object clsObj : classMap.values()) {
                if (!(clsObj instanceof DvmClass dvmClass)) continue;
                if (!(nmf.get(dvmClass) instanceof Map<?, ?> nativesMap) || nativesMap.isEmpty()) continue;
                String className = dvmClass.getClassName();
                for (Map.Entry<?, ?> entry : nativesMap.entrySet()) {
                    if (!(entry.getValue() instanceof UnidbgPointer ptr)) continue;
                    String key = String.valueOf(entry.getKey());
                    int paren = key.indexOf('(');
                    list.add(new RegisteredNative(className, paren >= 0 ? key.substring(0, paren) : key, paren >= 0 ? key.substring(paren) : "", ptr.peer));
                }
            }
        } catch (Throwable ignored) {}
        return list;
    }

    private static JsonArray extractRegisteredNatives(VM vm, Module module) {
        JsonArray arr = new JsonArray();
        for (RegisteredNative rn : collectRegisteredNatives(vm, module)) {
            JsonObject item = new JsonObject();
            item.addProperty("class", rn.className); item.addProperty("method", rn.methodName);
            item.addProperty("signature", rn.signature); item.addProperty("fn_addr", hex(rn.fnAddr));
            if (module != null && rn.fnAddr >= module.base && rn.fnAddr < module.base + module.size) item.addProperty("fn_offset", hex(rn.fnAddr - module.base));
            else item.add("fn_offset", JsonNull.INSTANCE);
            arr.add(item);
        }
        return arr;
    }

    private static boolean hasDumpAddressOrSize(JsonObject spec) {
        return hasNonNull(spec, "address") || hasNonNull(spec, "dump_address") || hasNonNull(spec, "size") || hasNonNull(spec, "dump_size");
    }

    private static long resolveDumpAddress(JsonObject spec, Module module, String platform) {
        JsonElement addrEl = hasNonNull(spec, "address") ? spec.get("address") : (hasNonNull(spec, "dump_address") ? spec.get("dump_address") : null);
        if (addrEl == null) return effectiveModuleBase(module);
        AddressResolution res = resolveTargetAddress(parseAddressOrLong(addrEl), module, platform, getAddressSpace(spec), getGhidraImageBase(spec));
        if (res.error != null) throw new IllegalArgumentException(res.error);
        return res.va;
    }

    private static int resolveDumpSize(JsonObject spec, Module module, long dumpAddr, int maxDumpBytes) {
        JsonElement sizeEl = hasNonNull(spec, "size") ? spec.get("size") : (hasNonNull(spec, "dump_size") ? spec.get("dump_size") : null);
        long modEnd = module.base + module.size;
        long requested = sizeEl != null ? parseAddressOrLong(sizeEl)
                : ((Long.compareUnsigned(dumpAddr, module.base) >= 0 && Long.compareUnsigned(dumpAddr, modEnd) < 0) ? (modEnd - dumpAddr) : module.size);
        if (requested <= 0) throw new IllegalArgumentException("Dump size must be positive: " + requested);
        return (int) Math.min(requested, maxDumpBytes);
    }

    private static void installStandardTraceHook(Emulator<?> emulator, Module module, InsnBudgetTracker budgetTracker,
                                                 List<JsonObject> traceEntries, int maxTraceEntries, AtomicBoolean standardTraceTruncated,
                                                 boolean recordTrace, AtomicReference<UnHook> hookRefOut) {
        boolean isArm32 = !emulator.is64Bit();
        long modBase = effectiveImageBase(module), modEnd = module.base + module.size;
        addCodeHook(emulator.getBackend(), modBase, modEnd, (b, address, size) -> {
            boolean exceeded = budgetTracker.onInstructions(1L);
            if (recordTrace) {
                if (traceEntries.size() < maxTraceEntries) traceEntries.add(buildTraceStep(emulator, b, address, size, modBase, modEnd, isArm32));
                else standardTraceTruncated.set(true);
            }
            if (exceeded) b.emu_stop();
        }, hookRefOut);
    }

    private static JsonObject buildTraceStep(Emulator<?> emulator, Backend b, long address, int size, long modBase, long modEnd, boolean isArm32) {
        JsonObject step = new JsonObject();
        String addrHex = hex(address);
        step.addProperty("address", addrHex); step.addProperty("pc", addrHex);
        if (Long.compareUnsigned(address, modBase) >= 0 && Long.compareUnsigned(address, modEnd) < 0) step.addProperty("offset", hex(address - modBase));
        step.addProperty("size", size);
        boolean thumb = isArm32 && isThumbState(b);
        if (isArm32) step.addProperty("thumb", thumb);
        byte[] code = null;
        if (size > 0 && size <= 16) {
            try { code = b.mem_read(address, size); step.addProperty("bytes_hex", bytesToHex(code)); } catch (Throwable ignored) {}
        }
        if (code != null) {
            try {
                capstone.api.Instruction[] insns = emulator.disassemble(address, code, thumb, 1);
                if (insns != null && insns.length > 0 && insns[0] != null) {
                    step.addProperty("mnemonic", insns[0].getMnemonic());
                    step.addProperty("op_str", insns[0].getOpStr());
                }
            } catch (Throwable ignored) {}
        }
        if (!step.has("mnemonic")) { step.add("mnemonic", JsonNull.INSTANCE); step.add("op_str", JsonNull.INSTANCE); }
        return step;
    }

    private static void installBlockInsnCounterHook(Backend backend, Module module, String arch, InsnBudgetTracker budgetTracker, AtomicReference<UnHook> hookRefOut) {
        boolean isArm32 = "arm32".equals(arch);
        backend.hook_add_new(new BlockHook() {
            @Override public void hookBlock(Backend b, long address, int size, Object user) {
                if (size <= 0) return;
                boolean thumb = isArm32 && ((address & 1L) != 0L || isThumbState(b));
                if (budgetTracker.onInstructions(Math.max(1L, size / (thumb ? 2 : 4)))) b.emu_stop();
            }
            @Override public void onAttach(UnHook unHook) { if (hookRefOut != null) hookRefOut.set(unHook); }
            @Override public void detach() {}
        }, module.base, module.base + module.size, null);
    }

    private static void attachInsnsExecuted(JsonObject response, InsnBudgetTracker budgetTracker, boolean counted) {
        if (counted && budgetTracker != null) {
            response.addProperty("insns_executed", budgetTracker.insnCounter.get());
            if (budgetTracker.inEntryPhase.get()) response.addProperty("init_insns_executed", budgetTracker.initInsnsExecuted.get());
        } else {
            response.add("insns_executed", JsonNull.INSTANCE);
        }
    }

    private static JsonObject readMemError(JsonObject item, String error) {
        if (!item.has("address")) item.add("address", JsonNull.INSTANCE);
        if (!item.has("resolved_va")) item.add("resolved_va", JsonNull.INSTANCE);
        item.addProperty("status", "error");
        item.addProperty("size", 0); item.addProperty("bytes_read", 0); item.addProperty("bytes_requested", 0);
        item.add("data_b64", JsonNull.INSTANCE); item.add("data_hex", JsonNull.INSTANCE);
        item.add("unmapped_ranges", new JsonArray());
        item.addProperty("error", error);
        return item;
    }

    private static JsonArray executeReadMemory(JsonObject spec, Backend backend, Module module, String platform) {
        JsonElement raw = spec.get("read_memory");
        if (!raw.isJsonArray()) throw new IllegalArgumentException("read_memory must be a JSON array");
        JsonArray reqArr = raw.getAsJsonArray(), results = new JsonArray();
        int count = Math.min(reqArr.size(), MAX_READ_MEMORY_ENTRIES);
        String defaultSpace = getAddressSpace(spec);
        long ghidraImageBase = getGhidraImageBase(spec);
        for (int i = 0; i < count; i++) {
            JsonElement el = reqArr.get(i);
            JsonObject item = new JsonObject();
            if (el == null || !el.isJsonObject()) { results.add(readMemError(item, "read_memory[" + i + "] must be a JSON object")); continue; }
            JsonObject obj = el.getAsJsonObject();
            if (!hasNonNull(obj, "address")) { results.add(readMemError(item, "Missing required field: address")); continue; }
            JsonElement addrEl = obj.get("address");
            long rawAddr;
            try { rawAddr = parseAddressOrLong(addrEl); }
            catch (Exception e) { item.addProperty("address", addrEl.toString()); results.add(readMemError(item, "Invalid address: " + safeMsg(e))); continue; }
            AddressResolution addrRes = resolveTargetAddress(rawAddr, module, platform,
                    hasNonNull(obj, "address_space") ? getAddressSpace(obj) : defaultSpace, ghidraImageBase);
            item.addProperty("address", addrEl.isJsonPrimitive() && addrEl.getAsJsonPrimitive().isString() ? addrEl.getAsString() : hex(rawAddr));
            item.addProperty("address_space", addrRes.resolvedSpace);
            if (addrRes.error != null) { results.add(readMemError(item, addrRes.error)); continue; }
            item.addProperty("resolved_va", hex(addrRes.va));
            if (addrRes.ambiguous) { item.addProperty("ambiguous", true); item.addProperty("alternate_va", hex(addrRes.alternateVa)); }

            JsonElement sizeField = hasNonNull(obj, "size") ? obj.get("size") : (hasNonNull(obj, "length") ? obj.get("length") : null);
            if (sizeField == null) { results.add(readMemError(item, "Missing required field: size")); continue; }
            long reqSize;
            try { reqSize = parseAddressOrLong(sizeField); }
            catch (Exception e) { results.add(readMemError(item, "Invalid size: " + safeMsg(e))); continue; }
            if (reqSize <= 0L) { results.add(readMemError(item, "Size must be positive: " + reqSize)); continue; }

            MemoryReadResult mr = safeReadMemoryDetailed(backend, module, addrRes.va, (int) Math.min(reqSize, MAX_READ_MEMORY_BYTES));
            item.addProperty("bytes_read", mr.bytesRead);
            item.addProperty("bytes_requested", mr.bytesRequested);
            item.add("unmapped_ranges", formatUnmappedRanges(mr.unmappedRanges));
            if (mr.bytesRead == 0) {
                item.addProperty("status", "unmapped"); item.addProperty("partial", false); item.addProperty("size", 0);
                item.add("data_b64", JsonNull.INSTANCE); item.add("data_hex", JsonNull.INSTANCE);
                item.addProperty("error", "unmapped_or_unreadable");
            } else {
                if (mr.isPartial()) {
                    item.addProperty("status", "partial");
                    item.addProperty("partial", true);
                    item.addProperty("warning", "Partial read: unmapped holes were zero-filled; inspect unmapped_ranges");
                } else {
                    item.addProperty("status", "ok");
                    item.addProperty("partial", false);
                }
                item.addProperty("size", mr.data.length);
                item.addProperty("data_b64", Base64.getEncoder().encodeToString(mr.data));
                item.addProperty("data_hex", bytesToHex(mr.data));
            }
            results.add(item);
        }
        return results;
    }

    private static long parseAddressOrLong(JsonElement el) {
        if (el == null || el.isJsonNull()) throw new IllegalArgumentException("Expected numeric or hex address");
        return (el.isJsonPrimitive() && el.getAsJsonPrimitive().isNumber()) ? parseJsonIntegral(el.getAsJsonPrimitive()) : parseIntegerText(el.getAsString());
    }

    private static boolean hasNonNull(JsonObject obj, String key) {
        return obj != null && obj.has(key) && !obj.get(key).isJsonNull();
    }

    private static Debugger lazyHeadlessDebugger(Emulator<?> emu, FaultCapture fc, AtomicReference<Debugger> ref) {
        Debugger d = ref.get();
        if (d == null) { d = createHeadlessDebugger(emu, fc); ref.set(d); }
        return d;
    }

    private static void attachCoverageTelemetry(
            JsonObject response, Module module, CoverageProbeSupport.CoverageCollector collector,
            CoverageProbeSupport.EnvBlockTracker envTracker, CoverageProbeSupport.RoundSnapshot snapshot,
            long initMs, long execMs, int roundsExecuted, double execsPerSec, String stopReason,
            JsonArray newCoverageInputs, JsonArray roundResults, long startNs) {
        if (module != null && !response.has("module_size")) response.addProperty("module_size", module.size);
        response.addProperty("snapshot_mode", snapshot != null ? snapshot.mode : "none");
        if (snapshot != null) response.add("snapshot_details", snapshot.toDetailsJson());
        long effInitMs = initMs > 0L || roundsExecuted > 0 ? initMs : elapsedMs(startNs);
        response.addProperty("init_ms", effInitMs);
        response.addProperty("exec_ms", execMs);
        response.addProperty("rounds_executed", roundsExecuted);
        response.addProperty("execs_per_sec", execsPerSec);
        response.addProperty("stop_reason", stopReason != null ? stopReason : "completed");
        if (collector != null) {
            response.add("hit_block_offsets", collector.sortedHitBlockOffsetsJson());
            response.addProperty("hit_block_count", collector.hitBlocks.size());
            response.addProperty("init_block_count", collector.initBlockCount);
            response.addProperty("hit_edge_count", collector.hitEdges.size());
        } else {
            response.add("hit_block_offsets", new JsonArray());
            response.addProperty("hit_block_count", 0);
            response.addProperty("init_block_count", 0);
            response.addProperty("hit_edge_count", 0);
        }
        response.add("new_coverage_inputs", newCoverageInputs != null ? newCoverageInputs : new JsonArray());
        response.add("env_blocks", envTracker != null ? envTracker.toJsonArray() : new JsonArray());
        response.add("round_results", roundResults != null ? roundResults : new JsonArray());
        boolean truncBlocks = collector != null && collector.hitBlocks.isTruncated();
        boolean truncEdges = collector != null && collector.hitEdges.isTruncated();
        boolean truncEnv = envTracker != null && envTracker.isTruncated();
        response.addProperty("truncated", truncBlocks || truncEdges || truncEnv);
        JsonObject td = new JsonObject();
        td.addProperty("blocks", truncBlocks);
        td.addProperty("edges", truncEdges);
        td.addProperty("env_blocks", truncEnv);
        response.add("truncated_details", td);
    }

    private static void installAndroidSystemPropertyHook(Emulator<?> emulator, Memory memory, CoverageProbeSupport.EnvBlockTracker envTracker) {
        try {
            SystemPropertyHook hook = new SystemPropertyHook(emulator);
            hook.setPropertyProvider(new SystemPropertyProvider() {
                @Override
                public String getProperty(String key) {
                    return envTracker.resolveProperty(key, emulator);
                }

                @Override
                public com.sun.jna.Pointer __system_property_find(String key) {
                    envTracker.resolveProperty(key, emulator);
                    return null;
                }
            });
            memory.addHookListener(hook);
        } catch (Throwable ignored) {}
    }

    private static void installDirectSystemPropertyGetHook(Emulator<?> emulator, Collection<Module> loadedModules, CoverageProbeSupport.EnvBlockTracker envTracker) {
        if (loadedModules == null || envTracker == null) return;
        boolean isArm32 = !emulator.is64Bit();
        Set<Long> hooked = new HashSet<>();
        for (Module m : new ArrayList<>(loadedModules)) {
            if (m == null) continue;
            try {
                Symbol sym = m.findSymbolByName("__system_property_get", false);
                if (sym == null || sym.isUndef()) continue;
                long addr = sym.getAddress();
                long clean = isArm32 ? (addr & ~1L) : addr;
                if (clean == 0L || clean < m.base || clean >= m.base + m.size || !hooked.add(clean)) continue;
                addCodeHook(emulator.getBackend(), clean, clean, (b, pc, sz) -> {
                    long keyPtr = readArgValue(b, 0, isArm32);
                    long valPtr = readArgValue(b, 1, isArm32);
                    String key = null;
                    if (keyPtr != 0L) {
                        try {
                            UnidbgPointer kp = UnidbgPointer.pointer(emulator, keyPtr);
                            if (kp != null) key = kp.getString(0);
                        } catch (Throwable ignored) {}
                    }
                    String resolved = (key != null && !key.isEmpty()) ? envTracker.resolveProperty(key, emulator) : null;
                    long retLen = 0L;
                    if (valPtr != 0L) {
                        try {
                            if (resolved != null) {
                                byte[] utf8 = resolved.getBytes(StandardCharsets.UTF_8);
                                int len = Math.min(utf8.length, CoverageProbeSupport.MAX_PROP_VALUE_UTF8_BYTES);
                                byte[] out = Arrays.copyOf(utf8, len + 1);
                                out[len] = 0;
                                b.mem_write(valPtr, out);
                                retLen = len;
                            } else {
                                b.mem_write(valPtr, new byte[]{0});
                            }
                        } catch (Throwable ignored) {}
                    }
                    if (isArm32) {
                        b.reg_write(ArmConst.UC_ARM_REG_R0, retLen & 0xFFFFFFFFL);
                        writePc(b, b.reg_read(ArmConst.UC_ARM_REG_LR).longValue() & 0xFFFFFFFFL, true);
                    } else {
                        b.reg_write(Arm64Const.UC_ARM64_REG_X0, retLen);
                        writePc(b, b.reg_read(Arm64Const.UC_ARM64_REG_X30).longValue(), false);
                    }
                }, null);
            } catch (Throwable ignored) {}
        }
    }

    private static void invokeSyscallWithCapture(Emulator<?> self, Backend backend, FaultCapture fc, CoverageProbeSupport.EnvBlockTracker envTracker, boolean is64, int intno, int swi, Runnable superHook) {
        boolean[] hasPc = new boolean[1], hasLr = new boolean[1];
        long mask = is64 ? -1L : 0xFFFFFFFFL;
        long prePc = readRegSafe(backend, is64 ? Arm64Const.UC_ARM64_REG_PC : ArmConst.UC_ARM_REG_PC, mask, hasPc);
        long preLr = readRegSafe(backend, is64 ? Arm64Const.UC_ARM64_REG_LR : ArmConst.UC_ARM_REG_LR, mask, hasLr);
        try { superHook.run(); }
        catch (LongJumpException | StopEmulatorException e) { throw e; }
        catch (Throwable t) { handleInterceptedSyscallThrowable(self, backend, fc, envTracker, intno, swi, prePc, hasPc[0], preLr, hasLr[0], t); }
    }

    private Emulator<?> buildEmulator(String platform, String arch, Map<String, String> profileVars, BackendFactory factory, FaultCapture fc, CoverageProbeSupport.EnvBlockTracker envTracker) {
        String processName = profileVars.getOrDefault("process_name", "com.ghidramcp.target");
        boolean is64 = "arm64".equals(arch);
        AtomicReference<Debugger> dbgRef = new AtomicReference<>();
        if ("ios".equals(platform)) {
            DarwinEmulatorBuilder builder = new DarwinEmulatorBuilder(is64) {
                @Override public ARMEmulator<DarwinFileIO> build() {
                    String[] envs = envList.toArray(new String[0]);
                    return is64 ? new DarwinARM64Emulator(processName, rootDir, backendFactories, envs) {
                        @Override protected Debugger createConsoleDebugger() { return lazyHeadlessDebugger(this, fc, dbgRef); }
                        @Override protected UnixSyscallHandler<DarwinFileIO> createSyscallHandler(SvcMemory svc) {
                            var h = new com.github.unidbg.ios.ARM64SyscallHandler(svc) {
                                @Override public void hook(Backend b, int intno, int swi, Object user) {
                                    invokeSyscallWithCapture(self(), b, fc, envTracker, true, intno, swi, () -> super.hook(b, intno, swi, user));
                                }
                                @Override protected boolean handleUnknownSyscall(Emulator<?> emu, int nr) {
                                    if (envTracker != null) envTracker.markUnimplementedSyscall(nr, emu);
                                    return super.handleUnknownSyscall(emu, nr);
                                }
                                @Override protected DarwinFileIO createDriverFileIO(Emulator<?> emu, int oflags, String pathname) {
                                    DarwinFileIO io = super.createDriverFileIO(emu, oflags, pathname);
                                    if (io == null && envTracker != null) envTracker.record("failed_file_open", pathname, emu);
                                    return io;
                                }
                                {
                                    if (envTracker != null) {
                                        addIOResolver((emu, pathname, oflags) -> {
                                            byte[] data = envTracker.resolveFile(pathname);
                                            return data != null ? FileResult.success(createByteArrayFileIO(pathname, oflags, data)) : null;
                                        });
                                    }
                                }
                            };
                            h.setBreaker(createConsoleDebugger()); return h;
                        }
                        private Emulator<?> self() { return this; }
                    } : new DarwinARMEmulator(processName, rootDir, backendFactories, envs) {
                        @Override protected Debugger createConsoleDebugger() { return lazyHeadlessDebugger(this, fc, dbgRef); }
                        @Override protected UnixSyscallHandler<DarwinFileIO> createSyscallHandler(SvcMemory svc) {
                            var h = new com.github.unidbg.ios.ARM32SyscallHandler(svc) {
                                @Override public void hook(Backend b, int intno, int swi, Object user) {
                                    invokeSyscallWithCapture(self(), b, fc, envTracker, false, intno, swi, () -> super.hook(b, intno, swi, user));
                                }
                                @Override protected boolean handleUnknownSyscall(Emulator<?> emu, int nr) {
                                    if (envTracker != null) envTracker.markUnimplementedSyscall(nr, emu);
                                    return super.handleUnknownSyscall(emu, nr);
                                }
                                @Override protected DarwinFileIO createDriverFileIO(Emulator<?> emu, int oflags, String pathname) {
                                    DarwinFileIO io = super.createDriverFileIO(emu, oflags, pathname);
                                    if (io == null && envTracker != null) envTracker.record("failed_file_open", pathname, emu);
                                    return io;
                                }
                                {
                                    if (envTracker != null) {
                                        addIOResolver((emu, pathname, oflags) -> {
                                            byte[] data = envTracker.resolveFile(pathname);
                                            return data != null ? FileResult.success(createByteArrayFileIO(pathname, oflags, data)) : null;
                                        });
                                    }
                                }
                            };
                            h.setBreaker(createConsoleDebugger()); return h;
                        }
                        private Emulator<?> self() { return this; }
                    };
                }
            };
            builder.setProcessName(processName); builder.addBackendFactory(factory); return builder.build();
        }
        AndroidEmulatorBuilder builder = new AndroidEmulatorBuilder(is64) {
            @Override public AndroidEmulator build() {
                return is64 ? new AndroidARM64Emulator(processName, rootDir, backendFactories) {
                    @Override protected Debugger createConsoleDebugger() { return lazyHeadlessDebugger(this, fc, dbgRef); }
                    @Override protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svc) {
                        var h = new ARM64SyscallHandler(svc) {
                            @Override public void hook(Backend b, int intno, int swi, Object user) {
                                invokeSyscallWithCapture(self(), b, fc, envTracker, true, intno, swi, () -> super.hook(b, intno, swi, user));
                            }
                            @Override protected boolean handleUnknownSyscall(Emulator<?> emu, int nr) {
                                if (envTracker != null) envTracker.markUnimplementedSyscall(nr, emu);
                                return super.handleUnknownSyscall(emu, nr);
                            }
                            @Override protected AndroidFileIO createDriverFileIO(Emulator<?> emu, int oflags, String pathname) {
                                AndroidFileIO io = super.createDriverFileIO(emu, oflags, pathname);
                                if (io == null && envTracker != null) envTracker.record("failed_file_open", pathname, emu);
                                return io;
                            }
                            {
                                if (envTracker != null) {
                                    addIOResolver((emu, pathname, oflags) -> {
                                        byte[] data = envTracker.resolveFile(pathname);
                                        return data != null ? FileResult.success(createByteArrayFileIO(pathname, oflags, data)) : null;
                                    });
                                }
                            }
                        };
                        h.setBreaker(createConsoleDebugger()); return h;
                    }
                    private Emulator<?> self() { return this; }
                } : new AndroidARMEmulator(processName, rootDir, backendFactories) {
                    @Override protected Debugger createConsoleDebugger() { return lazyHeadlessDebugger(this, fc, dbgRef); }
                    @Override protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svc) {
                        var h = new ARM32SyscallHandler(svc) {
                            @Override public void hook(Backend b, int intno, int swi, Object user) {
                                invokeSyscallWithCapture(self(), b, fc, envTracker, false, intno, swi, () -> super.hook(b, intno, swi, user));
                            }
                            @Override protected boolean handleUnknownSyscall(Emulator<?> emu, int nr) {
                                if (envTracker != null) envTracker.markUnimplementedSyscall(nr, emu);
                                return super.handleUnknownSyscall(emu, nr);
                            }
                            @Override protected AndroidFileIO createDriverFileIO(Emulator<?> emu, int oflags, String pathname) {
                                AndroidFileIO io = super.createDriverFileIO(emu, oflags, pathname);
                                if (io == null && envTracker != null) envTracker.record("failed_file_open", pathname, emu);
                                return io;
                            }
                            {
                                if (envTracker != null) {
                                    addIOResolver((emu, pathname, oflags) -> {
                                        byte[] data = envTracker.resolveFile(pathname);
                                        return data != null ? FileResult.success(createByteArrayFileIO(pathname, oflags, data)) : null;
                                    });
                                }
                            }
                        };
                        h.setBreaker(createConsoleDebugger()); return h;
                    }
                    private Emulator<?> self() { return this; }
                };
            }
        };
        builder.setProcessName(processName); builder.addBackendFactory(factory); return builder.build();
    }

    private static void stopAfterTrap(Emulator<?> emulator, FaultCapture fc, boolean onlyIfNotCaptured, String type, String reason, Long pc) {
        if (fc != null && !fc.hasJniFault() && (!onlyIfNotCaptured || !fc.captured)) fc.recordDebuggerTrap(emulator, type, reason, pc);
        try { emulator.getBackend().emu_stop(); } catch (Throwable ignored) {}
    }

    private static Debugger createHeadlessDebugger(Emulator<?> emulator, FaultCapture fc) {
        return (Debugger) Proxy.newProxyInstance(Debugger.class.getClassLoader(), new Class<?>[]{Debugger.class}, (proxy, method, args) ->
            switch (method.getName()) {
                case "debug" -> {
                    String reason = (args != null && args.length > 0 && args[0] != null) ? String.valueOf(args[0]) : "debugger_break";
                    stopAfterTrap(emulator, fc, true, "debugger_break", reason, null);
                    yield null;
                }
                case "brk" -> {
                    UnidbgPointer pcPtr = (args != null && args.length > 0 && args[0] instanceof UnidbgPointer p) ? p : null;
                    int code = (args != null && args.length > 1 && args[1] instanceof Number n) ? n.intValue() : 0;
                    stopAfterTrap(emulator, fc, false, "trap_brk", "brk #" + code, pcPtr != null ? pcPtr.peer : null);
                    yield null;
                }
                case "onBreak" -> {
                    Long addr = (args != null && args.length > 1 && args[1] instanceof Number n) ? n.longValue() : null;
                    stopAfterTrap(emulator, fc, true, "breakpoint", "onBreak", addr);
                    yield null;
                }
                case "isDebugging", "hasRunnable", "removeBreakPoint" -> Boolean.FALSE;
                case "getBreakPoints" -> Collections.emptyMap();
                case "run" -> (args != null && args.length == 1 && args[0] instanceof DebugRunnable<?> dr) ? dr.runWithArgs(new String[0]) : null;
                case "equals" -> proxy == (args != null && args.length > 0 ? args[0] : null);
                case "hashCode" -> System.identityHashCode(proxy);
                case "toString" -> "HeadlessDebugger";
                default -> {
                    Class<?> rt = method.getReturnType();
                    yield rt == boolean.class ? Boolean.FALSE : (rt == int.class ? 0 : (rt == long.class ? 0L : null));
                }
            }
        );
    }

    private static void handleInterceptedSyscallThrowable(
            Emulator<?> emulator, Backend backend, FaultCapture fc, CoverageProbeSupport.EnvBlockTracker envTracker, int intno, int swi,
            long prePc, boolean hasPrePc, long preLr, boolean hasPreLr, Throwable t) {
        if (fc != null) {
            if (t instanceof UnsupportedOperationException uoe && fc.ruleJni != null && !fc.ruleJni.getMissingJni().isEmpty() && isJniThrowable(t)) {
                fc.missingJniException = uoe;
            } else if (isJniThrowable(t)) {
                fc.recordJniFaultWithRegs(t, prePc, hasPrePc, preLr, hasPreLr, intno, swi);
            } else {
                if (envTracker != null && t instanceof UnsupportedOperationException) {
                    envTracker.currentRoundUnimplementedSyscall = true;
                    envTracker.record("unimplemented_syscall", safeMsg(t), emulator);
                }
                fc.recordSyscallFaultWithRegs(t, prePc, hasPrePc, preLr, hasPreLr, intno, swi);
            }
        }
        try { backend.emu_stop(); } catch (Throwable ignored) {}
    }

    private static long readRegSafe(Backend backend, int regConst, long mask, boolean[] okOut) {
        try {
            Number n = backend.reg_read(regConst);
            if (n != null) { okOut[0] = true; return n.longValue() & mask; }
        } catch (Throwable ignored) {}
        okOut[0] = false;
        return 0L;
    }

    private record CallOptions(FaultCapture faultCapture, boolean thumb, List<MemoryBlock> deferredFree, JsonObject preRegisters) {}

    private InvokeOutcome invokeEntry(
            Emulator<?> emulator, VM vm, Module module, String platform, String entry, JsonArray rawArgs,
            boolean isStaticDefault, List<RegisteredNative> registeredNatives, String addressSpace, long ghidraImageBase, CallOptions opts) {
        FaultCapture fc = opts != null ? opts.faultCapture() : null;
        long faultsBefore = fc != null ? fc.eventCount.get() : 0L;
        long jniFaultsBefore = fc != null ? fc.jniFaultCount.get() : 0L;
        InvokeOutcome outcome;
        try {
            outcome = invokeEntryInner(emulator, vm, module, platform, entry, rawArgs, isStaticDefault, registeredNatives, addressSpace, ghidraImageBase, opts);
        } catch (UnsupportedOperationException | IllegalArgumentException | JniFaultException | NativeFaultException e) {
            throw e;
        } catch (Throwable t) {
            if (fc != null && fc.missingJniException != null) throw fc.missingJniException;
            if ((fc != null && fc.jniFaultCount.get() > jniFaultsBefore) || isJniThrowable(t)) {
                if (fc != null && fc.jniFaultCount.get() == jniFaultsBefore) fc.recordJniFault(emulator, t, 2, 0);
                throw new JniFaultException("JNI fault during entry '" + entry + "': " + (fc != null && fc.jniFaultReason != null ? fc.jniFaultReason : safeMsg(t)));
            }
            throw t;
        }
        if (fc != null && fc.missingJniException != null) throw fc.missingJniException;
        if (fc != null && fc.jniFaultCount.get() > jniFaultsBefore) throw new JniFaultException("JNI fault during entry '" + entry + "': " + fc.jniFaultReason);
        if (fc != null && fc.eventCount.get() > faultsBefore) {
            StringBuilder sb = new StringBuilder("Guest fault during entry '").append(entry).append("': ")
                    .append(fc.lastFaultType != null ? fc.lastFaultType : "invalid_memory_access");
            if (fc.lastFaultReason != null && !fc.lastFaultReason.isBlank()) sb.append(" (").append(fc.lastFaultReason).append(")");
            else sb.append(" at vaddr ").append(hex(fc.lastFaultVaddr));
            if (fc.lastHasPc) {
                sb.append(", pc=").append(hex(fc.lastPc));
                long effBase = effectiveImageBase(module);
                if (module != null && isInEffectiveModuleBounds(fc.lastPc, module, effBase)) sb.append(" (offset ").append(hex(fc.lastPc - effBase)).append(")");
            }
            sb.append(" (").append(fc.eventCount.get() - faultsBefore).append(" fault event(s))");
            throw new NativeFaultException(sb.toString());
        }
        return outcome;
    }

    private InvokeOutcome invokeJniTarget(Emulator<?> emulator, VM vm, String className, String methodSig, JsonArray rawArgs, JsonObject preRegisters, boolean isStatic) {
        DvmClass dvmClass = vm.resolveClass(className);
        Object[] jniArgs = convertJniArgs(vm, rawArgs);
        applyRegistersDirect(emulator, preRegisters);
        return new InvokeOutcome(dispatchJniCall(emulator, dvmClass, methodSig, jniArgs, isStatic), null);
    }

    private InvokeOutcome invokeEntryInner(
            Emulator<?> emulator, VM vm, Module module, String platform, String entry, JsonArray rawArgs,
            boolean isStaticDefault, List<RegisteredNative> registeredNatives, String addressSpace, long ghidraImageBase, CallOptions opts) {
        boolean thumb = opts != null && opts.thumb();
        List<MemoryBlock> deferredFree = opts != null ? opts.deferredFree() : null;
        JsonObject preRegisters = opts != null ? opts.preRegisters() : null;
        String effectiveEntry = entry.trim();
        boolean isStatic = isStaticDefault;
        if (effectiveEntry.startsWith("instance:")) { isStatic = false; effectiveEntry = effectiveEntry.substring("instance:".length()).trim(); }
        else if (effectiveEntry.startsWith("static:")) { isStatic = true; effectiveEntry = effectiveEntry.substring("static:".length()).trim(); }

        if (vm != null && effectiveEntry.contains("->")) {
            int arrow = effectiveEntry.indexOf("->");
            String className = effectiveEntry.substring(0, arrow).trim().replace('.', '/');
            String methodPart = effectiveEntry.substring(arrow + 2).trim();
            if (!methodPart.contains("(")) {
                RegisteredNative matched = resolveRegisteredNative(registeredNatives, className, methodPart, effectiveEntry);
                if (matched == null) throw new IllegalArgumentException("No registered native matches JNI shorthand '" + effectiveEntry + "' (registered count: " + registeredNatives.size() + ")");
                className = matched.className.replace('.', '/');
                methodPart = matched.methodName + matched.signature;
            }
            return invokeJniTarget(emulator, vm, className, methodPart, rawArgs, preRegisters, isStatic);
        }
        if (effectiveEntry.startsWith("0x") || effectiveEntry.startsWith("0X")) {
            long addr = Long.parseUnsignedLong(effectiveEntry.substring(2), 16);
            AddressResolution addrRes = resolveTargetAddress(addr, module, platform, addressSpace, ghidraImageBase);
            if (addrRes.error != null) throw new IllegalArgumentException(addrRes.error);
            long callVa = (!emulator.is64Bit() && (thumb || (addr & 1L) != 0L)) ? (addrRes.va | 1L) : addrRes.va;
            return callNative(emulator, vm, rawArgs, deferredFree, preRegisters, callVa, nativeArgs -> module.callFunction(emulator, callVa - module.base, nativeArgs));
        }
        Symbol sym = module.findSymbolByName(effectiveEntry, false);
        if (sym != null) return callNative(emulator, vm, rawArgs, deferredFree, preRegisters, sym.getAddress(), nativeArgs -> sym.call(emulator, nativeArgs));

        if (vm != null) {
            int paren = effectiveEntry.indexOf('(');
            if (paren > 0) {
                String beforeParen = effectiveEntry.substring(0, paren).trim();
                int lastDot = beforeParen.lastIndexOf('.');
                if (lastDot > 0) {
                    return invokeJniTarget(emulator, vm, beforeParen.substring(0, lastDot).trim().replace('.', '/'),
                            beforeParen.substring(lastDot + 1).trim() + effectiveEntry.substring(paren).trim(), rawArgs, preRegisters, isStatic);
                }
            } else {
                int lastDot = effectiveEntry.lastIndexOf('.');
                String classQuery = (lastDot > 0 && lastDot + 1 < effectiveEntry.length()) ? effectiveEntry.substring(0, lastDot).trim().replace('.', '/') : null;
                String methodQuery = classQuery != null ? effectiveEntry.substring(lastDot + 1).trim() : effectiveEntry;
                RegisteredNative matched = resolveRegisteredNative(registeredNatives, classQuery, methodQuery, effectiveEntry);
                if (matched != null) {
                    return invokeJniTarget(emulator, vm, matched.className.replace('.', '/'), matched.methodName + matched.signature, rawArgs, preRegisters, isStatic);
                }
            }
        }
        String bareHexHint = effectiveEntry.matches("^[0-9a-fA-F]{5,16}$")
                ? " (hint: prefix hex addresses/offsets with '0x', e.g. '0x" + effectiveEntry + "')"
                : "";
        throw new IllegalArgumentException("Symbol not found in target module" + (vm != null ? " and no registered native matches" : "") + ": " + effectiveEntry + bareHexHint);
    }

    @FunctionalInterface
    private interface NativeInvoker { Number invoke(Object[] nativeArgs); }

    private InvokeOutcome callNative(Emulator<?> emulator, VM vm, JsonArray rawArgs, List<MemoryBlock> deferredFree,
                                     JsonObject preRegisters, long entryVa, NativeInvoker invoker) {
        List<MemoryBlock> tempBlocks = new ArrayList<>();
        List<OutBufferSpec> outBufSpecs = new ArrayList<>();
        JsonArray materialized = new JsonArray();
        UnHook preHook = null;
        try {
            Object[] nativeArgs = convertNativeArgs(emulator, vm, rawArgs, tempBlocks, outBufSpecs, materialized);
            preHook = installPreRegisterHook(emulator, entryVa, preRegisters);
            Number retVal = invoker.invoke(nativeArgs);
            return new InvokeOutcome(serializeNativeReturn(emulator, retVal), readOutBuffers(outBufSpecs), materialized);
        } finally {
            if (preHook != null) { try { preHook.unhook(); } catch (Throwable ignored) {} }
            if (deferredFree != null) deferredFree.addAll(tempBlocks);
            else freeBlocks(tempBlocks);
        }
    }

    private static void freeBlocks(List<MemoryBlock> blocks) {
        if (blocks == null) return;
        for (MemoryBlock block : blocks) { try { block.free(); } catch (Throwable ignored) {} }
        blocks.clear();
    }

    private static UnHook installPreRegisterHook(Emulator<?> emulator, long entryVa, JsonObject regs) {
        if (regs == null || regs.size() == 0) return null;
        boolean isArm32 = !emulator.is64Bit();
        List<Map.Entry<ResolvedReg, Long>> writes = resolveRegisterWrites(regs, isArm32);
        long hookVa = isArm32 ? (entryVa & ~1L) : entryVa;
        AtomicBoolean fired = new AtomicBoolean(false);
        AtomicReference<UnHook> ref = new AtomicReference<>(null);
        try {
            addCodeHook(emulator.getBackend(), hookVa, hookVa, (b, addr, sz) -> {
                if (fired.compareAndSet(false, true)) for (var w : writes) b.reg_write(w.getKey().ucRegConst(), w.getValue());
            }, ref);
            return ref.get();
        } catch (Throwable t) {
            applyRegistersDirect(emulator, regs);
            return null;
        }
    }

    private static void applyRegistersDirect(Emulator<?> emulator, JsonObject regs) {
        if (regs == null || regs.size() == 0) return;
        Backend b = emulator.getBackend();
        for (var w : resolveRegisterWrites(regs, !emulator.is64Bit())) b.reg_write(w.getKey().ucRegConst(), w.getValue());
    }

    private static List<Map.Entry<ResolvedReg, Long>> resolveRegisterWrites(JsonObject regs, boolean isArm32) {
        List<Map.Entry<ResolvedReg, Long>> out = new ArrayList<>();
        for (Map.Entry<String, JsonElement> e : regs.entrySet()) {
            ResolvedReg reg = resolveRegForWrite(e.getKey(), isArm32);
            if (reg == null) throw new IllegalArgumentException("Unsupported register name: " + e.getKey());
            long v = parseAddressOrLong(e.getValue());
            out.add(Map.entry(reg, isArm32 ? (v & 0xFFFFFFFFL) : v));
        }
        return out;
    }

    private static ResolvedReg resolveRegForWrite(String rawName, boolean isArm32) {
        if (rawName == null) return null;
        String name = rawName.trim().toLowerCase(Locale.ROOT);
        if (!isArm32) {
            if ("pc".equals(name)) return new ResolvedReg(Arm64Const.UC_ARM64_REG_PC, "pc");
            if ("x30".equals(name) || "w30".equals(name)) return new ResolvedReg(Arm64Const.UC_ARM64_REG_X30, "x30");
            if ("tpidr_el0".equals(name)) return new ResolvedReg(Arm64Const.UC_ARM64_REG_TPIDR_EL0, "tpidr_el0");
            if ("tpidrro_el0".equals(name)) return new ResolvedReg(Arm64Const.UC_ARM64_REG_TPIDRRO_EL0, "tpidrro_el0");
        } else if ("cpsr".equals(name)) {
            return new ResolvedReg(ArmConst.UC_ARM_REG_CPSR, "cpsr");
        }
        return parseRegisterOverride(name, isArm32);
    }

    // pre_state / memory_writes / native_hooks / batch_oracle constants
    private static final int MAX_MEMORY_WRITES = 256, MAX_NATIVE_HOOKS = 64, MAX_HOOK_EVENTS = 256;
    private static final int MAX_HOOK_DEREF_BYTES = 64, MAX_HOOK_WRITE_BYTES = 64 * 1024;
    private static final long DEFAULT_BATCH_SNAPSHOT_MB = 64L, MAX_BATCH_SNAPSHOT_MB = 256L;

    private static boolean resolveDefaultAutoMap(JsonObject spec) {
        if (spec == null) return false;
        if (hasNonNull(spec, "auto_map")) {
            JsonElement el = spec.get("auto_map");
            if (!el.isJsonPrimitive() || !el.getAsJsonPrimitive().isBoolean()) {
                throw new IllegalArgumentException("auto_map must be a boolean");
            }
            return el.getAsBoolean();
        }
        return false;
    }

    private static JsonArray collectMemoryWrites(JsonObject spec) {
        JsonArray all = new JsonArray();
        boolean topAutoMap = resolveDefaultAutoMap(spec);
        if (hasNonNull(spec, "memory_writes")) {
            if (!spec.get("memory_writes").isJsonArray()) throw new IllegalArgumentException("memory_writes must be a JSON array");
            for (JsonElement el : spec.getAsJsonArray("memory_writes")) {
                all.add(withDefaultAutoMap(el, topAutoMap));
            }
        }
        JsonObject pre = getPreState(spec);
        if (pre != null && hasNonNull(pre, "memory_writes")) {
            if (!pre.get("memory_writes").isJsonArray()) throw new IllegalArgumentException("pre_state.memory_writes must be a JSON array");
            boolean preAutoMap = topAutoMap;
            if (hasNonNull(pre, "auto_map")) {
                JsonElement el = pre.get("auto_map");
                if (!el.isJsonPrimitive() || !el.getAsJsonPrimitive().isBoolean()) {
                    throw new IllegalArgumentException("pre_state.auto_map must be a boolean");
                }
                preAutoMap = el.getAsBoolean();
            }
            for (JsonElement el : pre.getAsJsonArray("memory_writes")) {
                all.add(withDefaultAutoMap(el, preAutoMap));
            }
        }
        if (all.size() > MAX_MEMORY_WRITES) throw new IllegalArgumentException("memory_writes exceeds maximum entries (" + MAX_MEMORY_WRITES + "): " + all.size());
        return all;
    }

    private static JsonElement withDefaultAutoMap(JsonElement el, boolean defaultAutoMap) {
        if (!defaultAutoMap || el == null || !el.isJsonObject()) return el;
        JsonObject obj = el.getAsJsonObject();
        if (hasNonNull(obj, "auto_map")) return obj;
        JsonObject copy = obj.deepCopy();
        copy.addProperty("auto_map", true);
        return copy;
    }

    private static JsonObject getPreState(JsonObject spec) {
        if (!hasNonNull(spec, "pre_state")) return null;
        if (!spec.get("pre_state").isJsonObject()) throw new IllegalArgumentException("pre_state must be a JSON object");
        return spec.getAsJsonObject("pre_state");
    }

    private static JsonObject getPreStateRegisters(JsonObject spec) {
        JsonObject pre = getPreState(spec);
        if (pre == null || !hasNonNull(pre, "registers")) return null;
        if (!pre.get("registers").isJsonObject()) throw new IllegalArgumentException("pre_state.registers must be a JSON object");
        JsonObject regs = pre.getAsJsonObject("registers");
        return regs.size() == 0 ? null : regs;
    }

    private static boolean isPageMapped(Backend backend, long page) {
        try { byte[] b = backend.mem_read(page, 1); return b != null && b.length == 1; } catch (Throwable t) { return false; }
    }

    private static JsonArray applyMemoryWrites(JsonArray writes, Emulator<?> emulator, Module module, String platform, String defaultAddressSpace, long ghidraImageBase) {
        return applyMemoryWrites(writes, emulator, module, platform, defaultAddressSpace, ghidraImageBase, false);
    }

    private static JsonArray applyMemoryWrites(JsonArray writes, Emulator<?> emulator, Module module, String platform, String defaultAddressSpace, long ghidraImageBase, boolean defaultAutoMap) {
        JsonArray results = new JsonArray();
        if (writes == null || writes.isEmpty()) return results;
        Backend backend = emulator.getBackend();
        Memory memory = emulator.getMemory();
        long pageSize = Math.max(0x1000L, emulator.getPageAlign()), totalBytes = 0L, totalMapped = 0L;
        for (int i = 0; i < writes.size(); i++) {
            JsonElement el = writes.get(i);
            if (el == null || !el.isJsonObject()) throw new IllegalArgumentException("memory_writes[" + i + "] must be a JSON object");
            JsonObject obj = el.getAsJsonObject();
            if (!hasNonNull(obj, "address")) throw new IllegalArgumentException("memory_writes[" + i + "] missing required field: address");
            long raw = parseAddressOrLong(obj.get("address"));
            AddressResolution res = resolveTargetAddress(raw, module, platform, hasNonNull(obj, "address_space") ? getAddressSpace(obj) : defaultAddressSpace, ghidraImageBase);
            if (res.error != null) throw new IllegalArgumentException("memory_writes[" + i + "]: " + res.error);
            byte[] data = extractByteArg(obj);
            if (data.length == 0) throw new IllegalArgumentException("memory_writes[" + i + "] has no data (value_hex/value_b64/value)");
            totalBytes = checkNativeAllocCap(totalBytes, data.length);
            boolean autoMap = hasNonNull(obj, "auto_map") ? obj.get("auto_map").getAsBoolean() : defaultAutoMap;
            long va = res.va, start = va & -pageSize, end = (va + data.length + pageSize - 1) & -pageSize, mappedHere = 0L, runStart = -1L;
            for (long page = start; Long.compareUnsigned(page, end) < 0; page += pageSize) {
                boolean mapped = isPageMapped(backend, page);
                if (!mapped && runStart == -1L) runStart = page;
                boolean last = Long.compareUnsigned(page + pageSize, end) >= 0;
                if (runStart != -1L && (mapped || last)) {
                    long runEnd = mapped ? page : page + pageSize, runLen = runEnd - runStart;
                    if (!autoMap) {
                        throw new IllegalArgumentException(String.format(
                                "memory_writes[%d]: target range 0x%x..0x%x is unmapped (set memory_writes[%d].auto_map=true or top-level auto_map=true to map RW)",
                                i, runStart, runEnd, i));
                    }
                    totalMapped = checkNativeAllocCap(totalMapped, runLen);
                    mapUnmappedRwRegion(backend, memory, platform, runStart, runLen, i);
                    mappedHere += runLen; runStart = -1L;
                }
            }
            backend.mem_write(va, data);
            JsonObject r = new JsonObject();
            r.addProperty("index", i);
            r.addProperty("address", obj.get("address").isJsonPrimitive() ? obj.get("address").getAsString() : hex(raw));
            r.addProperty("resolved_va", hex(va));
            r.addProperty("address_space", res.resolvedSpace);
            r.addProperty("byte_len", data.length);
            r.addProperty("head_hex", headHex(data));
            r.addProperty("auto_mapped_bytes", mappedHere);
            r.addProperty("status", "ok");
            results.add(r);
        }
        return results;
    }

    private static void mapUnmappedRwRegion(Backend backend, Memory memory, String platform, long runStart, long runLen, int writeIndex) {
        int prot = UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE;
        if ("ios".equals(platform)) {
            // MachOLoader.mmap2(..., MAP_FIXED) throws IllegalStateException when target pages are unmapped.
            // Map directly via backend.mem_map on unmapped runs and register in AbstractLoader.memoryMap.
            long subPage = 0x1000L;
            long runEnd = runStart + runLen;
            boolean hasSubOverlap = false;
            for (long p = runStart; Long.compareUnsigned(p, runEnd) < 0; p += subPage) {
                if (isPageMapped(backend, p)) {
                    hasSubOverlap = true;
                    break;
                }
            }
            if (!hasSubOverlap) {
                backend.mem_map(runStart, runLen, prot);
                registerMemoryMapEntry(memory, runStart, runLen, prot);
            } else {
                long subStart = -1L;
                for (long p = runStart; Long.compareUnsigned(p, runEnd) < 0; p += subPage) {
                    boolean subMapped = isPageMapped(backend, p);
                    if (!subMapped && subStart == -1L) subStart = p;
                    boolean subLast = Long.compareUnsigned(p + subPage, runEnd) >= 0;
                    if (subStart != -1L && (subMapped || subLast)) {
                        long subEnd = subMapped ? p : p + subPage;
                        long subLen = subEnd - subStart;
                        backend.mem_map(subStart, subLen, prot);
                        registerMemoryMapEntry(memory, subStart, subLen, prot);
                        subStart = -1L;
                    }
                }
            }
            return;
        }
        int flags = 0x20 | 0x10 | 0x02;
        long got = memory.mmap2(runStart, (int) runLen, prot, flags, -1, 0);
        if (got != runStart) {
            throw new IllegalArgumentException(String.format("memory_writes[%d]: auto_map at 0x%x failed (mmap returned 0x%x)", writeIndex, runStart, got));
        }
    }

    @SuppressWarnings("unchecked")
    private static void registerMemoryMapEntry(Memory memory, long base, long size, int prot) {
        if (memory == null) return;
        try {
            Class<?> cls = memory.getClass();
            while (cls != null) {
                try {
                    Field f = cls.getDeclaredField("memoryMap");
                    f.setAccessible(true);
                    Object raw = f.get(memory);
                    if (raw instanceof Map<?, ?> map) {
                        ((Map<Long, com.github.unidbg.memory.MemoryMap>) map).put(
                                base, new com.github.unidbg.memory.MemoryMap(base, size, prot));
                    }
                    return;
                } catch (NoSuchFieldException ignored) {
                    cls = cls.getSuperclass();
                }
            }
        } catch (Throwable ignored) {
            // Best-effort bookkeeping; backend.mem_map already succeeded.
        }
    }

    // Declarative native_hooks
    private static final class HookDef {
        final int index; final long va, maxHits; final String action; final JsonObject spec;
        final AtomicLong hits = new AtomicLong(0L);
        HookDef(int index, long va, String action, JsonObject spec, long maxHits) {
            this.index = index; this.va = va; this.action = action; this.spec = spec; this.maxHits = maxHits;
        }
    }

    private static final class HookRuntime {
        final List<HookDef> defs = new ArrayList<>();
        final List<JsonObject> events = Collections.synchronizedList(new ArrayList<>());
        final AtomicBoolean truncated = new AtomicBoolean(false);
        final AtomicLong totalHits = new AtomicLong(0L);
        volatile int currentRow = -1;
        void record(JsonObject ev) {
            synchronized (events) { if (events.size() < MAX_HOOK_EVENTS) events.add(ev); else truncated.set(true); }
        }
    }

    private static boolean hasNativeHooks(JsonObject spec) {
        return hasNonNull(spec, "native_hooks") && spec.get("native_hooks").isJsonArray() && !spec.getAsJsonArray("native_hooks").isEmpty();
    }

    private static HookRuntime installNativeHooks(JsonObject spec, Emulator<?> emulator, Module module, String platform, String defaultAddressSpace, long ghidraImageBase) {
        if (!hasNonNull(spec, "native_hooks")) return null;
        if (!spec.get("native_hooks").isJsonArray()) throw new IllegalArgumentException("native_hooks must be a JSON array");
        JsonArray arr = spec.getAsJsonArray("native_hooks");
        if (arr.isEmpty()) return null;
        if (arr.size() > MAX_NATIVE_HOOKS) throw new IllegalArgumentException("native_hooks exceeds maximum (" + MAX_NATIVE_HOOKS + "): " + arr.size());
        boolean isArm32 = !emulator.is64Bit();
        HookRuntime rt = new HookRuntime();
        for (int i = 0; i < arr.size(); i++) {
            JsonElement el = arr.get(i);
            if (el == null || !el.isJsonObject()) throw new IllegalArgumentException("native_hooks[" + i + "] must be a JSON object");
            JsonObject h = el.getAsJsonObject();
            if (!hasNonNull(h, "address")) throw new IllegalArgumentException("native_hooks[" + i + "] missing required field: address");
            String action = getString(h, "action", "tap").trim().toLowerCase(Locale.ROOT);
            if (!"replace".equals(action) && !"tap".equals(action) && !"set".equals(action) && !"skip".equals(action)) {
                throw new IllegalArgumentException("native_hooks[" + i + "] unsupported action '" + action + "' (expected replace, tap, set, skip)");
            }
            AddressResolution res = resolveTargetAddress(parseAddressOrLong(h.get("address")), module, platform,
                    hasNonNull(h, "address_space") ? getAddressSpace(h) : defaultAddressSpace, ghidraImageBase);
            if (res.error != null) throw new IllegalArgumentException("native_hooks[" + i + "]: " + res.error);
            if (hasNonNull(h, "registers")) {
                if (!h.get("registers").isJsonObject()) throw new IllegalArgumentException("native_hooks[" + i + "].registers must be a JSON object");
                resolveRegisterWrites(h.getAsJsonObject("registers"), isArm32);
            }
            HookDef def = new HookDef(i, isArm32 ? (res.va & ~1L) : res.va, action, h, Math.max(0L, getLong(h, "max_hits", 0L)));
            rt.defs.add(def);
            try {
                addCodeHook(emulator.getBackend(), def.va, def.va, (b, addr, sz) -> onNativeHook(emulator, b, module, rt, def, addr, sz, isArm32), null);
            } catch (Throwable t) {
                throw new IllegalArgumentException("native_hooks[" + i + "] could not be installed (requires unicorn2 code hooks): " + safeMsg(t));
            }
        }
        return rt;
    }

    private static void onNativeHook(Emulator<?> emulator, Backend b, Module module, HookRuntime rt, HookDef def, long address, int size, boolean isArm32) {
        if (def.maxHits > 0 && def.hits.get() >= def.maxHits) return;
        long callIndex = def.hits.getAndIncrement();
        rt.totalHits.incrementAndGet();
        JsonObject ev = new JsonObject();
        ev.addProperty("hook_index", def.index);
        ev.addProperty("address", hex(address));
        long effBase = effectiveImageBase(module);
        if (module != null && isInEffectiveModuleBounds(address, module, effBase)) ev.addProperty("offset", hex(address - effBase));
        ev.addProperty("action", def.action);
        ev.addProperty("call_index", callIndex);
        if (rt.currentRow >= 0) ev.addProperty("row", rt.currentRow);
        JsonObject h = def.spec;
        try {
            ev.add("regs", readHookRegs(b, isArm32));
            if (hasNonNull(h, "deref_args") && h.get("deref_args").isJsonArray()) {
                int derefLen = (int) clamp(getLong(h, "deref_len", MAX_HOOK_DEREF_BYTES), 1L, MAX_HOOK_DEREF_BYTES);
                JsonArray previews = new JsonArray();
                for (JsonElement idxEl : h.getAsJsonArray("deref_args")) previews.add(previewPointerArg(b, (int) parseAddressOrLong(idxEl), derefLen, isArm32));
                ev.add("ptr_previews", previews);
            }
            switch (def.action) {
                case "set" -> {
                    if (hasNonNull(h, "registers")) {
                        for (var w : resolveRegisterWrites(h.getAsJsonObject("registers"), isArm32)) b.reg_write(w.getKey().ucRegConst(), w.getValue());
                    }
                    if (hasNonNull(h, "memory") && h.get("memory").isJsonArray()) {
                        for (JsonElement mEl : h.getAsJsonArray("memory")) {
                            JsonObject m = mEl.getAsJsonObject();
                            byte[] data = extractByteArg(m);
                            if (data.length > MAX_HOOK_WRITE_BYTES) throw new IllegalArgumentException("hook memory write exceeds " + MAX_HOOK_WRITE_BYTES);
                            b.mem_write(parseAddressOrLong(m.get("address")), data);
                        }
                    }
                    if (hasNonNull(h, "write_arg_buf")) applyWriteArgBuf(b, h.get("write_arg_buf"), isArm32);
                }
                case "skip" -> {
                    boolean thumb = isArm32 && isThumbState(b);
                    long next = address + (size > 0 ? size : (thumb ? 2 : 4));
                    writePc(b, thumb ? (next | 1L) : next, isArm32);
                    ev.addProperty("next_pc", hex(next));
                }
                case "replace" -> {
                    if (hasNonNull(h, "write_arg_buf")) applyWriteArgBuf(b, h.get("write_arg_buf"), isArm32);
                    long ret = hasNonNull(h, "ret_value") ? parseAddressOrLong(h.get("ret_value")) : 0L;
                    long lr;
                    if (isArm32) {
                        b.reg_write(ArmConst.UC_ARM_REG_R0, ret & 0xFFFFFFFFL);
                        if (hasNonNull(h, "ret_value_hi")) b.reg_write(ArmConst.UC_ARM_REG_R1, parseAddressOrLong(h.get("ret_value_hi")) & 0xFFFFFFFFL);
                        lr = b.reg_read(ArmConst.UC_ARM_REG_LR).longValue() & 0xFFFFFFFFL;
                    } else {
                        b.reg_write(Arm64Const.UC_ARM64_REG_X0, ret);
                        lr = b.reg_read(Arm64Const.UC_ARM64_REG_X30).longValue();
                    }
                    writePc(b, lr, isArm32);
                    ev.addProperty("return_to", hex(lr));
                    ev.addProperty("ret_value", hex(ret));
                }
                default -> {}
            }
            ev.addProperty("applied", true);
        } catch (Throwable t) {
            ev.addProperty("applied", false); ev.addProperty("error", safeMsg(t));
        }
        rt.record(ev);
    }

    private static boolean isThumbState(Backend b) {
        try { Number cpsr = b.reg_read(ArmConst.UC_ARM_REG_CPSR); return cpsr != null && (cpsr.longValue() & 0x20L) != 0L; }
        catch (Throwable t) { return false; }
    }

    private static void writePc(Backend b, long pc, boolean isArm32) {
        if (isArm32) b.reg_write(ArmConst.UC_ARM_REG_PC, pc & 0xFFFFFFFFL);
        else b.reg_write(Arm64Const.UC_ARM64_REG_PC, pc);
    }

    private static JsonObject readHookRegs(Backend b, boolean isArm32) {
        JsonObject regs = new JsonObject();
        long mask = isArm32 ? 0xFFFFFFFFL : -1L;
        int cnt = isArm32 ? 4 : 8;
        for (int r = 0; r < cnt; r++) regs.addProperty((isArm32 ? "r" : "x") + r, hex(b.reg_read(isArm32 ? ARM32_R_REGS[r] : ARM64_X_REGS[r]).longValue() & mask));
        regs.addProperty("sp", hex(b.reg_read(isArm32 ? ArmConst.UC_ARM_REG_SP : Arm64Const.UC_ARM64_REG_SP).longValue() & mask));
        regs.addProperty("lr", hex(b.reg_read(isArm32 ? ArmConst.UC_ARM_REG_LR : Arm64Const.UC_ARM64_REG_X30).longValue() & mask));
        return regs;
    }

    private static long readArgValue(Backend b, int argIdx, boolean isArm32) {
        if (argIdx < 0) throw new IllegalArgumentException("Negative arg index: " + argIdx);
        if (isArm32) {
            if (argIdx < 4) return b.reg_read(ARM32_R_REGS[argIdx]).longValue() & 0xFFFFFFFFL;
            long sp = b.reg_read(ArmConst.UC_ARM_REG_SP).longValue() & 0xFFFFFFFFL;
            return readLittleEndian32(b.mem_read(sp + 4L * (argIdx - 4), 4)) & 0xFFFFFFFFL;
        }
        if (argIdx < 8) return b.reg_read(ARM64_X_REGS[argIdx]).longValue();
        byte[] raw = b.mem_read(b.reg_read(Arm64Const.UC_ARM64_REG_SP).longValue() + 8L * (argIdx - 8), 8);
        long v = 0L;
        for (int k = 7; k >= 0; k--) v = (v << 8) | (raw[k] & 0xFFL);
        return v;
    }

    private static JsonObject previewPointerArg(Backend b, int argIdx, int len, boolean isArm32) {
        JsonObject p = new JsonObject();
        p.addProperty("arg_index", argIdx);
        long ptr;
        try { ptr = readArgValue(b, argIdx, isArm32); }
        catch (Throwable t) { p.addProperty("error", "arg_unreadable: " + safeMsg(t)); return p; }
        p.addProperty("ptr", hex(ptr));
        byte[] data = null;
        for (int tryLen = len; tryLen > 0 && data == null; ) {
            try { data = b.mem_read(ptr, tryLen); }
            catch (Throwable t) {
                int toPageEnd = (int) Math.min(len, ((ptr | 0xFFFL) + 1L) - ptr);
                tryLen = tryLen > toPageEnd ? toPageEnd : 0;
            }
        }
        if (data == null) { p.addProperty("error", "unmapped_or_unreadable"); return p; }
        p.addProperty("hex", bytesToHex(data));
        int nul = 0;
        while (nul < data.length && data[nul] != 0) nul++;
        String utf8 = new String(data, 0, nul, StandardCharsets.UTF_8);
        if (!utf8.isEmpty() && isMostlyPrintable(utf8)) p.addProperty("utf8", utf8);
        return p;
    }

    private static void applyWriteArgBuf(Backend b, JsonElement spec, boolean isArm32) {
        List<JsonObject> items = new ArrayList<>();
        if (spec.isJsonArray()) for (JsonElement e : spec.getAsJsonArray()) items.add(e.getAsJsonObject());
        else if (spec.isJsonObject()) items.add(spec.getAsJsonObject());
        else throw new IllegalArgumentException("write_arg_buf must be an object or array of objects");
        for (JsonObject item : items) {
            int argIdx = (int) getLong(item, "arg_index", 0L);
            byte[] data = extractByteArg(item);
            if (data.length > MAX_HOOK_WRITE_BYTES) throw new IllegalArgumentException("write_arg_buf exceeds " + MAX_HOOK_WRITE_BYTES + " bytes");
            long ptr = readArgValue(b, argIdx, isArm32) + getLong(item, "offset", 0L);
            if (ptr == 0L) throw new IllegalArgumentException("write_arg_buf target arg " + argIdx + " is NULL");
            b.mem_write(ptr, data);
        }
    }

    private static void attachHookTelemetry(JsonObject response, HookRuntime rt) {
        if (rt == null) return;
        JsonArray events = new JsonArray();
        synchronized (rt.events) { rt.events.forEach(events::add); }
        response.add("hook_events", events);
        response.addProperty("hook_events_truncated", rt.truncated.get());
        JsonArray installed = new JsonArray();
        for (HookDef d : rt.defs) {
            JsonObject o = new JsonObject();
            o.addProperty("index", d.index); o.addProperty("va", hex(d.va)); o.addProperty("action", d.action); o.addProperty("hits", d.hits.get());
            installed.add(o);
        }
        response.add("hooks_installed", installed);
    }

    // batch_oracle isolation (chunk Unicorn JNI mem_read/mem_write to <=256KB to avoid native stack VLA overflow)
    private static final int SAFE_MEM_IO_CHUNK_BYTES = 256 * 1024;
    private record MemSnapshot(long base, byte[] data) {}

    private static byte[] readMemoryChunked(Backend backend, long base, int totalLen) {
        if (totalLen <= SAFE_MEM_IO_CHUNK_BYTES) return backend.mem_read(base, totalLen);
        byte[] out = new byte[totalLen];
        int off = 0;
        while (off < totalLen) {
            int n = Math.min(SAFE_MEM_IO_CHUNK_BYTES, totalLen - off);
            byte[] chunk = backend.mem_read(base + off, n);
            System.arraycopy(chunk, 0, out, off, Math.min(chunk.length, n));
            off += n;
        }
        return out;
    }

    private static void writeMemoryChunked(Backend backend, long base, byte[] data) {
        if (data.length <= SAFE_MEM_IO_CHUNK_BYTES) { backend.mem_write(base, data); return; }
        int off = 0;
        while (off < data.length) {
            int n = Math.min(SAFE_MEM_IO_CHUNK_BYTES, data.length - off);
            backend.mem_write(base + off, Arrays.copyOfRange(data, off, off + n));
            off += n;
        }
    }

    private static List<MemSnapshot> snapshotWritableMemory(Emulator<?> emulator, Module module, long capBytes, boolean[] truncated) {
        Backend backend = emulator.getBackend();
        List<long[]> ranges = new ArrayList<>();
        try {
            Collection<com.github.unidbg.memory.MemoryMap> maps = emulator.getMemory().getMemoryMap();
            if (maps != null) for (var m : maps) if (m != null && (m.prot & UnicornConst.UC_PROT_WRITE) != 0 && (m.prot & UnicornConst.UC_PROT_READ) != 0 && m.size > 0) ranges.add(new long[]{m.base, m.size});
        } catch (Throwable ignored) {}
        if (module != null && module.getRegions() != null) {
            for (MemRegion reg : module.getRegions()) {
                if (reg != null && (reg.perms & UnicornConst.UC_PROT_WRITE) != 0 && (reg.perms & UnicornConst.UC_PROT_READ) != 0 && reg.end > reg.begin) {
                    boolean covered = ranges.stream().anyMatch(r -> reg.begin >= r[0] && reg.end <= r[0] + r[1]);
                    if (!covered) ranges.add(new long[]{reg.begin, reg.end - reg.begin});
                }
            }
        }
        long modBase = module != null ? module.base : 0L, modEnd = module != null ? module.base + module.size : 0L;
        ranges.sort((a, b) -> {
            boolean am = a[0] < modEnd && a[0] + a[1] > modBase, bm = b[0] < modEnd && b[0] + b[1] > modBase;
            return am != bm ? (am ? -1 : 1) : Long.compare(a[1], b[1]);
        });
        List<MemSnapshot> snaps = new ArrayList<>();
        long total = 0L;
        for (long[] r : ranges) {
            if (total + r[1] > capBytes || r[1] > Integer.MAX_VALUE) { truncated[0] = true; continue; }
            try { snaps.add(new MemSnapshot(r[0], readMemoryChunked(backend, r[0], (int) r[1]))); total += r[1]; }
            catch (Throwable t) { truncated[0] = true; }
        }
        return snaps;
    }

    private static int restoreWritableMemory(Backend backend, List<MemSnapshot> snaps) {
        int failures = 0;
        for (MemSnapshot s : snaps) { try { writeMemoryChunked(backend, s.base(), s.data()); } catch (Throwable t) { failures++; } }
        return failures;
    }

    private static Map<Integer, byte[]> outBufferBytes(JsonArray outBuffers) {
        Map<Integer, byte[]> map = new LinkedHashMap<>();
        if (outBuffers == null) return map;
        for (JsonElement e : outBuffers) {
            try {
                JsonObject o = e.getAsJsonObject();
                byte[] data = hasNonNull(o, "hex") ? hexToBytes(o.get("hex").getAsString())
                        : (hasNonNull(o, "base64") ? Base64.getDecoder().decode(o.get("base64").getAsString()) : new byte[0]);
                map.put(o.get("index").getAsInt(), data);
            } catch (Throwable ignored) {}
        }
        return map;
    }

    private static JsonObject diffFromRow0(JsonElement row0Result, Map<Integer, byte[]> row0Bufs, JsonElement rowResult, Map<Integer, byte[]> rowBufs) {
        JsonObject d = new JsonObject();
        boolean retChanged = !String.valueOf(row0Result).equals(String.valueOf(rowResult)), outChanged = false;
        d.addProperty("ret_changed", retChanged);
        JsonArray perBuf = new JsonArray(), compact = new JsonArray();
        Map<Integer, byte[]> m0 = row0Bufs != null ? row0Bufs : Collections.emptyMap();
        Map<Integer, byte[]> m1 = rowBufs != null ? rowBufs : Collections.emptyMap();
        Set<Integer> keys = new LinkedHashSet<>(m0.keySet());
        keys.addAll(m1.keySet());
        for (Integer k : keys) {
            byte[] a = m0.get(k), b = m1.get(k);
            JsonObject bd = new JsonObject(), cb = new JsonObject();
            bd.addProperty("index", k); cb.addProperty("index", k);
            if (a == null || b == null) {
                String missing = a == null ? "row0" : "row";
                bd.addProperty("missing_in", missing);
                cb.addProperty("differing_bytes", Math.max(a == null ? 0 : a.length, b == null ? 0 : b.length));
                cb.addProperty("first_diff_offset", 0); cb.addProperty("missing_in", missing);
                outChanged = true;
            } else {
                int n = Math.max(a.length, b.length), diffCount = 0, firstDiff = -1;
                for (int i = 0; i < n; i++) {
                    if ((i < a.length ? (a[i] & 0xFF) : -1) != (i < b.length ? (b[i] & 0xFF) : -1)) {
                        diffCount++; if (firstDiff < 0) firstDiff = i;
                    }
                }
                bd.addProperty("changed", diffCount > 0); bd.addProperty("differing_bytes", diffCount);
                if (firstDiff >= 0) { bd.addProperty("first_diff_offset", firstDiff); outChanged = true; }
                if (a.length != b.length) bd.addProperty("size_changed", true);
                cb.addProperty("differing_bytes", diffCount); cb.addProperty("first_diff_offset", firstDiff);
            }
            perBuf.add(bd); compact.add(cb);
        }
        d.addProperty("out_changed", outChanged);
        d.addProperty("changed", retChanged || outChanged);
        d.add("buffers", compact);
        if (!perBuf.isEmpty()) d.add("out_buffers", perBuf);
        return d;
    }

    private static String getAddressSpace(JsonObject obj) {
        if (obj == null || !hasNonNull(obj, "address_space")) return "auto";
        String raw = obj.get("address_space").getAsString().trim().toLowerCase(Locale.ROOT);
        if (raw.isEmpty()) return "auto";
        if (!"auto".equals(raw) && !"ghidra_va".equals(raw) && !"runtime_va".equals(raw) && !"offset".equals(raw)) {
            throw new IllegalArgumentException("Unsupported address_space '" + raw + "'; expected auto, ghidra_va, runtime_va, or offset");
        }
        return raw;
    }

    private static long getGhidraImageBase(JsonObject spec) {
        if (spec == null || !hasNonNull(spec, "ghidra_image_base")) return 0L;
        try { long v = parseAddressOrLong(spec.get("ghidra_image_base")); return Long.compareUnsigned(v, 0L) > 0 ? v : 0L; }
        catch (Exception ignored) { return 0L; }
    }

    static long effectiveImageBase(Module module) {
        if (module == null) return 0L;
        if (module.base != 0L) return module.base;
        long minBegin = -1L;
        List<MemRegion> regions = module.getRegions();
        if (regions != null) {
            for (MemRegion reg : regions) {
                if (reg == null || Long.compareUnsigned(reg.end, reg.begin) <= 0) continue;
                if ((reg.perms & (UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC)) == 0) continue;
                if ("__PAGEZERO".equals(reg.getName())) continue;
                if (minBegin == -1L || Long.compareUnsigned(reg.begin, minBegin) < 0) minBegin = reg.begin;
            }
        }
        return minBegin != -1L ? minBegin : module.base;
    }

    private static long effectiveModuleBase(Module module) {
        return effectiveImageBase(module);
    }

    private static boolean isMappedInModuleRegions(long va, Module module) {
        if (module == null) return false;
        List<MemRegion> regions = module.getRegions();
        if (regions != null && !regions.isEmpty()) {
            boolean sawMapped = false;
            for (MemRegion reg : regions) {
                if (reg == null || Long.compareUnsigned(reg.end, reg.begin) <= 0) continue;
                if ((reg.perms & (UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC)) == 0) continue;
                if ("__PAGEZERO".equals(reg.getName())) continue;
                sawMapped = true;
                if (Long.compareUnsigned(va, reg.begin) >= 0 && Long.compareUnsigned(va, reg.end) < 0) return true;
            }
            if (sawMapped) return false;
        }
        return Long.compareUnsigned(va, module.base) >= 0 && Long.compareUnsigned(va, module.base + module.size) < 0;
    }

    static boolean isInEffectiveModuleBounds(long addr, Module module, long imageBase) {
        if (module == null) return false;
        long modEnd = module.base + module.size;
        if (Long.compareUnsigned(addr, imageBase) >= 0 && Long.compareUnsigned(addr, modEnd) < 0) {
            return true;
        }
        return Long.compareUnsigned(addr, imageBase) >= 0 && isMappedInModuleRegions(addr, module);
    }

    private static final class AddressResolution {
        final long va, alternateVa;
        final String resolvedSpace, alternateSpace, error;
        final boolean inModuleRegions, ambiguous;
        AddressResolution(long va, String resolvedSpace, boolean inModuleRegions, boolean ambiguous, long alternateVa, String error) {
            this(va, resolvedSpace, inModuleRegions, ambiguous, alternateVa, null, error);
        }
        AddressResolution(long va, String resolvedSpace, boolean inModuleRegions, boolean ambiguous, long alternateVa, String alternateSpace, String error) {
            this.va = va; this.resolvedSpace = resolvedSpace; this.inModuleRegions = inModuleRegions;
            this.ambiguous = ambiguous; this.alternateVa = alternateVa; this.alternateSpace = alternateSpace; this.error = error;
        }
    }

    private static AddressResolution resolveTargetAddress(long addr, Module module, String platform, String addressSpace, long ghidraImageBase) {
        String space = (addressSpace == null || addressSpace.isBlank()) ? "auto" : addressSpace.trim().toLowerCase(Locale.ROOT);
        long effBase = effectiveModuleBase(module);
        boolean explicitGhidraBase = ghidraImageBase > 0L;
        long effGhidraBase = explicitGhidraBase ? ghidraImageBase : ("ios".equals(platform) ? 0x100000000L : 0L);
        if ("runtime_va".equals(space)) return new AddressResolution(addr, "runtime_va", isMappedInModuleRegions(addr, module), false, 0L, null);
        if ("offset".equals(space)) { long va = effBase + addr; return new AddressResolution(va, "offset", isMappedInModuleRegions(va, module), false, 0L, null); }
        if ("ghidra_va".equals(space)) {
            if (effGhidraBase > 0L && Long.compareUnsigned(addr, effGhidraBase) < 0) {
                return new AddressResolution(0L, "ghidra_va", false, false, 0L,
                        String.format("Address 0x%x is below ghidra_image_base 0x%x for address_space='ghidra_va'", addr, effGhidraBase));
            }
            long va = effGhidraBase > 0L ? (effBase + (addr - effGhidraBase)) : (effBase + addr);
            return new AddressResolution(va, "ghidra_va", isMappedInModuleRegions(va, module), false, 0L, null);
        }
        if (isMappedInModuleRegions(addr, module)) return new AddressResolution(addr, "runtime_va", true, false, 0L, null);
        long offsetVa = effBase + addr, ghidraVa = 0L;
        boolean offsetValid = Long.compareUnsigned(addr, 0L) >= 0 && isMappedInModuleRegions(offsetVa, module);
        boolean ghidraValid = false;
        if (effGhidraBase > 0L && Long.compareUnsigned(addr, effGhidraBase) >= 0) {
            ghidraVa = effBase + (addr - effGhidraBase);
            ghidraValid = isMappedInModuleRegions(ghidraVa, module);
        }
        if (offsetValid && ghidraValid && offsetVa != ghidraVa) {
            if (explicitGhidraBase) {
                return new AddressResolution(ghidraVa, "ghidra_va", true, true, offsetVa, "offset", null);
            }
            return new AddressResolution(offsetVa, "offset", true, true, ghidraVa, "ghidra_va", null);
        }
        if (ghidraValid) return new AddressResolution(ghidraVa, "ghidra_va", true, false, 0L, null);
        if (offsetValid) return new AddressResolution(offsetVa, "offset", true, false, 0L, null);
        return new AddressResolution(addr, "runtime_va_external", false, false, 0L, null);
    }

    static long resolveTargetAddressVaForTest(long addr, Module module, String platform, String addressSpace, long ghidraImageBase) {
        return resolveTargetAddress(addr, module, platform, addressSpace, ghidraImageBase).va;
    }

    private static RegisteredNative resolveRegisteredNative(List<RegisteredNative> registeredNatives, String classQuery, String methodQuery, String rawEntry) {
        if (registeredNatives == null || registeredNatives.isEmpty() || methodQuery == null || methodQuery.isEmpty()) return null;
        String normClass = (classQuery != null && !classQuery.isEmpty()) ? classQuery.replace('.', '/') : null;
        List<RegisteredNative> exactMatches = new ArrayList<>(), suffixMatches = new ArrayList<>();
        for (RegisteredNative rn : registeredNatives) {
            if (!methodQuery.equals(rn.methodName)) continue;
            if (normClass == null) exactMatches.add(rn);
            else {
                String rnClass = rn.className != null ? rn.className.replace('.', '/') : "";
                if (rnClass.equals(normClass)) exactMatches.add(rn);
                else if (rnClass.endsWith("/" + normClass)) suffixMatches.add(rn);
            }
        }
        List<RegisteredNative> matches = !exactMatches.isEmpty() ? exactMatches : suffixMatches;
        if (matches.isEmpty()) return null;
        if (matches.size() == 1) return matches.get(0);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < matches.size(); i++) {
            if (i > 0) sb.append(", ");
            RegisteredNative m = matches.get(i);
            sb.append(m.className).append("->").append(m.methodName).append(m.signature);
        }
        throw new IllegalArgumentException("Ambiguous JNI entry '" + rawEntry + "' matches " + matches.size() + " registered natives. Specify full signature: [" + sb + "]");
    }

    private JsonElement dispatchJniCall(Emulator<?> emulator, DvmClass dvmClass, String methodSig, Object[] jniArgs, boolean isStatic) {
        String retDesc = extractJniReturnType(methodSig);
        DvmObject<?> receiver = isStatic ? null : dvmClass.newObject(null);
        JsonObject out = new JsonObject();
        switch (retDesc) {
            case "V" -> {
                if (isStatic) dvmClass.callStaticJniMethod(emulator, methodSig, jniArgs);
                else receiver.callJniMethod(emulator, methodSig, jniArgs);
                out.addProperty("type", "void"); out.add("value", JsonNull.INSTANCE);
                return out;
            }
            case "Z" -> {
                boolean v = isStatic ? dvmClass.callStaticJniMethodBoolean(emulator, methodSig, jniArgs)
                        : receiver.callJniMethodBoolean(emulator, methodSig, jniArgs);
                out.addProperty("type", "boolean"); out.addProperty("value", v);
                return out;
            }
            case "B", "C", "S", "I", "F" -> {
                int raw = isStatic ? dvmClass.callStaticJniMethodInt(emulator, methodSig, jniArgs)
                        : receiver.callJniMethodInt(emulator, methodSig, jniArgs);
                switch (retDesc) {
                    case "B" -> { out.addProperty("type", "byte"); out.addProperty("value", (byte) raw); }
                    case "C" -> { char c = (char) raw; out.addProperty("type", "char"); out.addProperty("value", String.valueOf(c)); out.addProperty("int_value", (int) c); }
                    case "S" -> { out.addProperty("type", "short"); out.addProperty("value", (short) raw); }
                    case "I" -> { out.addProperty("type", "int"); out.addProperty("value", raw); out.addProperty("hex_value", String.format("0x%x", raw)); }
                    case "F" -> { out.addProperty("type", "float"); out.addProperty("value", readFloatReturn(emulator, raw)); }
                }
                return out;
            }
            case "J", "D" -> {
                long raw = isStatic ? dvmClass.callStaticJniMethodLong(emulator, methodSig, jniArgs)
                        : receiver.callJniMethodLong(emulator, methodSig, jniArgs);
                if ("J".equals(retDesc)) {
                    out.addProperty("type", "long"); out.addProperty("value", raw); out.addProperty("hex_value", hex(raw));
                } else {
                    out.addProperty("type", "double"); out.addProperty("value", readDoubleReturn(emulator, raw));
                }
                return out;
            }
            default -> {
                DvmObject<?> ret = isStatic ? dvmClass.callStaticJniMethodObject(emulator, methodSig, jniArgs)
                        : receiver.callJniMethodObject(emulator, methodSig, jniArgs);
                return serializeDvmReturn(ret);
            }
        }
    }

    private static float readFloatReturn(Emulator<?> emulator, int fallbackBits) {
        if (emulator.is64Bit()) {
            try { Number s0 = emulator.getBackend().reg_read(Arm64Const.UC_ARM64_REG_S0); if (s0 != null) return Float.intBitsToFloat(s0.intValue()); }
            catch (Throwable ignored) {}
        }
        return Float.intBitsToFloat(fallbackBits);
    }

    private static double readDoubleReturn(Emulator<?> emulator, long fallbackBits) {
        if (emulator.is64Bit()) {
            try { Number d0 = emulator.getBackend().reg_read(Arm64Const.UC_ARM64_REG_D0); if (d0 != null) return Double.longBitsToDouble(d0.longValue()); }
            catch (Throwable ignored) {}
        }
        return Double.longBitsToDouble(fallbackBits);
    }

    private static String extractJniReturnType(String methodSig) {
        int paren = methodSig != null ? methodSig.lastIndexOf(')') : -1;
        return (paren >= 0 && paren + 1 < methodSig.length()) ? methodSig.substring(paren + 1).trim() : "Ljava/lang/Object;";
    }

    private Object[] convertJniArgs(VM vm, JsonArray rawArgs) {
        Object[] out = new Object[rawArgs.size()];
        for (int i = 0; i < rawArgs.size(); i++) out[i] = convertJniValue(vm, rawArgs.get(i), i, 0, false);
        return out;
    }

    private Object convertJniValue(VM vm, JsonElement el, int index, int depth, boolean box) {
        if (el == null || el.isJsonNull()) return null;
        if (el.isJsonPrimitive()) {
            JsonPrimitive prim = el.getAsJsonPrimitive();
            if (prim.isString()) return new StringObject(vm, prim.getAsString());
            Object v = prim.isBoolean() ? prim.getAsBoolean() : (prim.isNumber() ? jsonPrimitiveToJavaValue(prim) : prim.getAsString());
            return box ? (v instanceof String s ? new StringObject(vm, s) : ProxyDvmObject.createObject(vm, v)) : v;
        }
        if (el.isJsonArray()) return buildDvmObjectArray(vm, el.getAsJsonArray(), box ? depth + 1 : 0);
        if (el.isJsonObject()) {
            JsonObject obj = el.getAsJsonObject();
            String type = getString(obj, "type", "str").toLowerCase(Locale.ROOT);
            String val = getString(obj, "value", "");
            return switch (type) {
                case "hex" -> new ByteArray(vm, extractByteArg(obj, "hex"));
                case "base64" -> new ByteArray(vm, extractByteArg(obj, "base64"));
                case "bytes", "buffer" -> new ByteArray(vm, extractByteArg(obj, "utf8"));
                case "jbytearray" -> new ByteArray(vm, extractByteArg(obj));
                case "jintarray" -> new IntArray(vm, extractIntArrayArg(obj));
                case "jstring", "str", "string" -> (obj.has("value") && obj.get("value").isJsonNull()) ? null : new StringObject(vm, val);
                case "jobjectarray" -> buildDvmObjectArray(vm, extractArrayElements(obj), box ? depth + 1 : 0);
                case "jstringarray" -> buildDvmStringArray(vm, extractArrayElements(obj));
                case "int", "int32" -> {
                    long v = parseScalarValue(obj, index);
                    checkFits32(v, type, index);
                    yield box ? ProxyDvmObject.createObject(vm, (int) v) : (int) v;
                }
                case "long", "int64" -> {
                    long v = parseScalarValue(obj, index);
                    yield box ? ProxyDvmObject.createObject(vm, v) : v;
                }
                case "boolean", "bool" -> {
                    boolean b = Boolean.parseBoolean(val.trim());
                    yield box ? ProxyDvmObject.createObject(vm, b) : b;
                }
                case "null" -> null;
                case "jni_env" -> throw new IllegalArgumentException(
                        "Arg type 'jni_env' is only valid for native symbol/address entries; JNI method entries ('Class->method') inject JNIEnv* and jclass/jobject automatically");
                default -> throw new IllegalArgumentException("Unsupported arg type: " + type + (box ? " (JNI array element)" : " (JNI arg index " + index + ")"));
            };
        }
        return new StringObject(vm, el.toString());
    }

    private ArrayObject buildDvmObjectArray(VM vm, JsonArray jsonArr, int depth) {
        if (depth > MAX_ARRAY_NESTING_DEPTH) throw new IllegalArgumentException("Nested JSON array exceeds maximum depth (" + MAX_ARRAY_NESTING_DEPTH + ")");
        DvmObject<?>[] elements = new DvmObject<?>[jsonArr.size()];
        for (int i = 0; i < jsonArr.size(); i++) elements[i] = (DvmObject<?>) convertJniValue(vm, jsonArr.get(i), -1, depth, true);
        return new ArrayObject(elements);
    }

    private ArrayObject buildDvmStringArray(VM vm, JsonArray jsonArr) {
        DvmObject<?>[] elements = new DvmObject<?>[jsonArr.size()];
        for (int i = 0; i < jsonArr.size(); i++) {
            JsonElement el = jsonArr.get(i);
            if (el == null || el.isJsonNull()) elements[i] = null;
            else if (el.isJsonPrimitive()) elements[i] = new StringObject(vm, el.getAsString());
            else if (el.isJsonObject()) {
                JsonObject obj = el.getAsJsonObject();
                elements[i] = (obj.has("value") && obj.get("value").isJsonNull()) ? null : new StringObject(vm, getString(obj, "value", el.toString()));
            } else elements[i] = new StringObject(vm, el.toString());
        }
        return new ArrayObject(elements);
    }

    private static JsonArray extractArrayElements(JsonObject obj) {
        if (obj == null) return new JsonArray();
        if (obj.has("elements") && obj.get("elements").isJsonArray()) return obj.getAsJsonArray("elements");
        if (obj.has("value") && obj.get("value").isJsonArray()) return obj.getAsJsonArray("value");
        return new JsonArray();
    }

    private static Object jsonPrimitiveToJavaValue(JsonPrimitive prim) {
        if (prim.isBoolean()) return prim.getAsBoolean();
        if (prim.isNumber()) {
            String raw = prim.getAsString();
            if (raw.indexOf('.') >= 0 || raw.indexOf('e') >= 0 || raw.indexOf('E') >= 0) return prim.getAsDouble();
            try {
                long lv = Long.parseLong(raw);
                return (lv >= Integer.MIN_VALUE && lv <= Integer.MAX_VALUE) ? (int) lv : lv;
            } catch (NumberFormatException ignored) {
                return prim.getAsDouble();
            }
        }
        return prim.getAsString();
    }

    private static void requireVm(VM vm, String argType) {
        if (vm == null) throw new IllegalArgumentException("Native arg type '" + argType + "' requires Android Dalvik VM");
    }

    private Object[] convertNativeArgs(Emulator<?> emulator, VM vm, JsonArray rawArgs,
                                       List<MemoryBlock> tempBlocks, List<OutBufferSpec> outBufSpecs, JsonArray materialized) {
        Memory memory = emulator.getMemory();
        final boolean is64 = emulator.is64Bit();
        Object[] out = new Object[rawArgs.size()];
        long[] totalAllocated = {0L};

        for (int i = 0; i < rawArgs.size(); i++) {
            JsonElement el = rawArgs.get(i);
            JsonObject mat = new JsonObject();
            mat.addProperty("index", i);
            if (el == null || el.isJsonNull()) {
                out[i] = nativeWord(0L, is64); mat.addProperty("type", "null"); mat.addProperty("value", "0x0");
            } else if (el.isJsonPrimitive()) {
                JsonPrimitive prim = el.getAsJsonPrimitive();
                if (prim.isBoolean()) {
                    out[i] = prim.getAsBoolean() ? 1 : 0; mat.addProperty("type", "bool"); mat.addProperty("value", prim.getAsBoolean() ? "0x1" : "0x0");
                } else if (prim.isNumber()) {
                    long v = parseJsonIntegral(prim);
                    out[i] = nativeNumber(v, is64);
                    mat.addProperty("type", out[i] instanceof Integer ? "int32" : "int64");
                    mat.addProperty("value", formatWord(v, out[i] instanceof Integer));
                } else {
                    out[i] = allocCString(memory, prim.getAsString(), tempBlocks, totalAllocated, mat, "str");
                }
            } else if (el.isJsonArray()) {
                if (vm == null) throw new IllegalArgumentException("Native JSON array arg at index " + i + " requires Android Dalvik VM (jobjectarray)");
                int handle = vm.addLocalObject(buildDvmObjectArray(vm, el.getAsJsonArray(), 0));
                out[i] = handle; mat.addProperty("type", "jobjectarray"); mat.addProperty("value", hex(handle));
            } else if (el.isJsonObject()) {
                JsonObject obj = el.getAsJsonObject();
                String type = getString(obj, "type", "str").trim().toLowerCase(Locale.ROOT);
                mat.addProperty("type", type);
                switch (type) {
                    case "jni_env" -> {
                        requireVm(vm, type);
                        Object env = vm.getJNIEnv();
                        out[i] = env;
                        if (env instanceof UnidbgPointer p) mat.addProperty("value", hex(p.peer));
                    }
                    case "jstring" -> {
                        requireVm(vm, type);
                        if (obj.has("value") && obj.get("value").isJsonNull()) { out[i] = nativeWord(0L, is64); mat.addProperty("value", "0x0"); }
                        else { int h = vm.addLocalObject(new StringObject(vm, getString(obj, "value", ""))); out[i] = h; mat.addProperty("value", hex(h)); }
                    }
                    case "jbytearray" -> {
                        requireVm(vm, type);
                        byte[] bytes = extractByteArg(obj);
                        totalAllocated[0] = checkNativeAllocCap(totalAllocated[0], bytes.length);
                        int h = vm.addLocalObject(new ByteArray(vm, bytes));
                        out[i] = h; mat.addProperty("value", hex(h)); mat.addProperty("byte_len", bytes.length); mat.addProperty("head_hex", headHex(bytes));
                    }
                    case "jintarray" -> {
                        requireVm(vm, type);
                        int[] ints = extractIntArrayArg(obj);
                        totalAllocated[0] = checkNativeAllocCap(totalAllocated[0], (long) ints.length * 4L);
                        int h = vm.addLocalObject(new IntArray(vm, ints));
                        out[i] = h; mat.addProperty("value", hex(h)); mat.addProperty("byte_len", ints.length * 4);
                    }
                    case "jobjectarray", "jstringarray" -> {
                        requireVm(vm, type);
                        ArrayObject ao = "jobjectarray".equals(type) ? buildDvmObjectArray(vm, extractArrayElements(obj), 0) : buildDvmStringArray(vm, extractArrayElements(obj));
                        int h = vm.addLocalObject(ao);
                        out[i] = h; mat.addProperty("value", hex(h));
                    }
                    case "str", "string", "cstr", "cstring" -> {
                        if (obj.has("value") && obj.get("value").isJsonNull()) { out[i] = nativeWord(0L, is64); mat.addProperty("value", "0x0"); }
                        else out[i] = allocCString(memory, getString(obj, "value", ""), tempBlocks, totalAllocated, mat, type);
                    }
                    case "out_buf" -> {
                        long sizeLong = getLong(obj, "size", 0L);
                        if (sizeLong <= 0 || sizeLong > MAX_OUT_BUF_BYTES) throw new IllegalArgumentException("out_buf size must be in 1.." + MAX_OUT_BUF_BYTES + " bytes, got: " + sizeLong);
                        byte[] prefill = hasAnyByteValue(obj) ? extractByteArg(obj) : new byte[0];
                        if (prefill.length > sizeLong) throw new IllegalArgumentException("out_buf pre-fill (" + prefill.length + " bytes) exceeds size " + sizeLong + " at arg index " + i);
                        int size = (int) sizeLong;
                        MemoryBlock blk = allocFilledBlock(memory, prefill, size, tempBlocks, totalAllocated);
                        outBufSpecs.add(new OutBufferSpec(i, getString(obj, "name", null), blk, size));
                        out[i] = blk.getPointer();
                        describeBlock(mat, blk, prefill, size);
                        if (prefill.length > 0) mat.addProperty("prefill_len", prefill.length);
                    }
                    case "buffer", "bytes", "hex", "base64" -> {
                        byte[] bytes = extractByteArg(obj, "hex".equals(type) ? "hex" : ("base64".equals(type) ? "base64" : "utf8"));
                        long sizeLong = hasNonNull(obj, "size") ? parseAddressOrLong(obj.get("size")) : bytes.length;
                        if (sizeLong < bytes.length) throw new IllegalArgumentException(type + " data (" + bytes.length + " bytes) exceeds declared size " + sizeLong + " at arg index " + i);
                        if (sizeLong > MAX_TOTAL_NATIVE_ARG_BYTES) throw new IllegalArgumentException(type + " size exceeds cap: " + sizeLong);
                        int allocSize = (int) Math.max(1L, sizeLong);
                        MemoryBlock blk = allocFilledBlock(memory, bytes, allocSize, tempBlocks, totalAllocated);
                        if ((hasNonNull(obj, "out") && obj.get("out").getAsBoolean()) || (hasNonNull(obj, "capture") && obj.get("capture").getAsBoolean())) {
                            if (allocSize > MAX_OUT_BUF_BYTES) throw new IllegalArgumentException("Captured " + type + " exceeds " + MAX_OUT_BUF_BYTES + " bytes at arg index " + i);
                            outBufSpecs.add(new OutBufferSpec(i, getString(obj, "name", null), blk, allocSize));
                        }
                        out[i] = blk.getPointer();
                        describeBlock(mat, blk, bytes, (int) sizeLong);
                    }
                    case "int", "int32", "uint32" -> {
                        long v = parseScalarValue(obj, i); checkFits32(v, type, i);
                        out[i] = (int) v; mat.addProperty("value", formatWord(v, true));
                    }
                    case "long", "int64", "uint64" -> {
                        long v = parseScalarValue(obj, i);
                        out[i] = v; mat.addProperty("value", formatWord(v, false));
                    }
                    case "ptr", "pointer", "addr" -> {
                        long v = parseScalarValue(obj, i);
                        if (!is64) checkFits32(v, type, i);
                        out[i] = nativeWord(v, is64); mat.addProperty("value", formatWord(v, !is64));
                    }
                    case "bool", "boolean" -> {
                        JsonElement ve = obj.get("value");
                        boolean b = (ve != null && ve.isJsonPrimitive() && ve.getAsJsonPrimitive().isBoolean())
                                ? ve.getAsBoolean() : Boolean.parseBoolean(getString(obj, "value", "false").trim());
                        out[i] = b ? 1 : 0; mat.addProperty("value", b ? "0x1" : "0x0");
                    }
                    case "null", "nullptr" -> { out[i] = nativeWord(0L, is64); mat.addProperty("value", "0x0"); }
                    default -> throw new IllegalArgumentException("Unsupported arg type: " + type + " (arg index " + i + ")");
                }
            } else {
                throw new IllegalArgumentException("Unsupported native arg JSON at index " + i + ": " + el);
            }
            if (materialized != null) materialized.add(mat);
        }
        return out;
    }

    private static Number nativeWord(long v, boolean is64) { return is64 ? (Number) Long.valueOf(v) : (Number) Integer.valueOf((int) v); }
    private static Number nativeNumber(long v, boolean is64) { return (!is64 && fits32(v)) ? (Number) Integer.valueOf((int) v) : (Number) Long.valueOf(v); }
    private static boolean fits32(long v) { return v >= Integer.MIN_VALUE && v <= 0xFFFFFFFFL; }
    private static String formatWord(long v, boolean as32) { return hex(as32 ? (v & 0xFFFFFFFFL) : v); }

    private static void checkFits32(long v, String type, int index) {
        if (!fits32(v)) throw new IllegalArgumentException(String.format("Value 0x%x does not fit 32 bits for arg type '%s' at index %d", v, type, index));
    }

    private static long parseJsonIntegral(JsonPrimitive prim) {
        String raw = prim.getAsString().trim();
        if (raw.indexOf('.') >= 0 || raw.indexOf('e') >= 0 || raw.indexOf('E') >= 0) {
            try { return new java.math.BigDecimal(raw).toBigIntegerExact().longValue(); }
            catch (ArithmeticException ae) { throw new IllegalArgumentException("Non-integral numeric native arg: " + raw); }
        }
        return parseIntegerText(raw);
    }

    static long parseIntegerText(String text) {
        if (text == null) throw new IllegalArgumentException("Expected integer, got null");
        String s = text.trim().replace("_", "");
        if (s.isEmpty()) throw new IllegalArgumentException("Expected integer, got empty string");
        boolean neg = s.startsWith("-");
        if (neg || s.startsWith("+")) s = s.substring(1);
        long v;
        try {
            if (s.startsWith("0x") || s.startsWith("0X")) v = Long.parseUnsignedLong(s.substring(2), 16);
            else if (s.startsWith("0b") || s.startsWith("0B")) v = Long.parseUnsignedLong(s.substring(2), 2);
            else v = Long.parseUnsignedLong(s, 10);
        } catch (NumberFormatException nfe) {
            throw new IllegalArgumentException("Invalid integer literal: '" + text + "'");
        }
        if (neg) {
            if (Long.compareUnsigned(v, Long.MIN_VALUE) > 0) throw new IllegalArgumentException("Integer literal out of 64-bit range: '" + text + "'");
            return -v;
        }
        return v;
    }

    private static long parseScalarValue(JsonObject obj, int index) {
        JsonElement ve = obj.has("value") ? obj.get("value") : null;
        if (ve == null || ve.isJsonNull()) throw new IllegalArgumentException("Missing 'value' for scalar arg at index " + index);
        if (ve.isJsonPrimitive() && ve.getAsJsonPrimitive().isNumber()) return parseJsonIntegral(ve.getAsJsonPrimitive());
        if (ve.isJsonPrimitive() && ve.getAsJsonPrimitive().isBoolean()) return ve.getAsBoolean() ? 1L : 0L;
        return parseIntegerText(ve.getAsString());
    }

    private static UnidbgPointer allocCString(Memory memory, String value, List<MemoryBlock> tempBlocks, long[] totalAllocated, JsonObject mat, String type) {
        byte[] utf8 = value.getBytes(StandardCharsets.UTF_8);
        byte[] withNul = Arrays.copyOf(utf8, utf8.length + 1);
        MemoryBlock blk = allocFilledBlock(memory, withNul, withNul.length, tempBlocks, totalAllocated);
        mat.addProperty("type", type);
        describeBlock(mat, blk, withNul, withNul.length);
        return blk.getPointer();
    }

    private static MemoryBlock allocFilledBlock(Memory memory, byte[] data, int size, List<MemoryBlock> tempBlocks, long[] totalAllocated) {
        int allocSize = Math.max(1, size);
        totalAllocated[0] = checkNativeAllocCap(totalAllocated[0], allocSize);
        // Explicitly allocate via host-side mmap (MemoryBlockImpl.alloc == memory.malloc(len, runtime=true))
        // rather than memory.malloc(len, false) which invokes guest _malloc/_free and faults on iOS when
        // libsystem_malloc is uninitialized or absent.
        MemoryBlock blk = MemoryBlockImpl.alloc(memory, allocSize);
        if (blk == null || blk.getPointer() == null || blk.getPointer().peer == 0L || blk.getPointer().peer == -1L) {
            throw new IllegalStateException("Host-side buffer allocation failed for " + allocSize + " bytes");
        }
        tempBlocks.add(blk);
        byte[] buf = new byte[allocSize];
        if (data != null && data.length > 0) System.arraycopy(data, 0, buf, 0, Math.min(data.length, allocSize));
        blk.getPointer().write(0, buf, 0, allocSize);
        return blk;
    }

    private static void describeBlock(JsonObject mat, MemoryBlock blk, byte[] data, int size) {
        mat.addProperty("addr", hex(blk.getPointer().peer));
        mat.addProperty("byte_len", size);
        byte[] head;
        try { head = blk.getPointer().getByteArray(0, Math.min(16, Math.max(0, size))); }
        catch (Throwable t) { head = data != null ? Arrays.copyOf(data, Math.min(16, data.length)) : new byte[0]; }
        mat.addProperty("head_hex", bytesToHex(head));
    }

    private static String headHex(byte[] data) {
        return data == null ? "" : bytesToHex(Arrays.copyOf(data, Math.min(16, data.length)));
    }

    private static long checkNativeAllocCap(long currentTotal, long addBytes) {
        long next = currentTotal + Math.max(0L, addBytes);
        if (next > MAX_TOTAL_NATIVE_ARG_BYTES) throw new IllegalArgumentException("Total native argument allocations exceed cap (" + MAX_TOTAL_NATIVE_ARG_BYTES + " bytes)");
        return next;
    }

    private static int[] extractIntArrayArg(JsonObject obj) {
        JsonArray arr = extractArrayElements(obj);
        int[] out = new int[arr.size()];
        for (int i = 0; i < arr.size(); i++) {
            JsonElement el = arr.get(i);
            if (el == null || el.isJsonNull()) { out[i] = 0; continue; }
            if (!el.isJsonPrimitive()) throw new IllegalArgumentException("Invalid int element in jintarray: " + el);
            JsonPrimitive prim = el.getAsJsonPrimitive();
            long v = prim.isNumber() ? parseJsonIntegral(prim) : (prim.isString() ? parseIntegerText(prim.getAsString()) : Long.MIN_VALUE);
            if (!prim.isNumber() && !prim.isString()) throw new IllegalArgumentException("Invalid int element in jintarray: " + el);
            if (!fits32(v)) throw new IllegalArgumentException("jintarray element does not fit 32 bits: " + el);
            out[i] = (int) v;
        }
        return out;
    }

    private static boolean hasAnyByteValue(JsonObject obj) {
        return hasNonNull(obj, "value_hex") || hasNonNull(obj, "hex") || hasNonNull(obj, "value_b64")
                || hasNonNull(obj, "base64") || hasNonNull(obj, "value");
    }

    private static byte[] extractByteArg(JsonObject obj) { return extractByteArg(obj, "utf8"); }

    private static byte[] extractByteArg(JsonObject obj, String valueEncoding) {
        if (hasNonNull(obj, "value_hex")) return hexToBytes(obj.get("value_hex").getAsString());
        if (hasNonNull(obj, "hex")) return hexToBytes(obj.get("hex").getAsString());
        if (hasNonNull(obj, "value_b64")) return Base64.getDecoder().decode(obj.get("value_b64").getAsString().trim());
        if (hasNonNull(obj, "base64")) return Base64.getDecoder().decode(obj.get("base64").getAsString().trim());
        if (!hasNonNull(obj, "value")) return new byte[0];
        JsonElement ve = obj.get("value");
        if (ve.isJsonArray()) {
            JsonArray arr = ve.getAsJsonArray();
            byte[] out = new byte[arr.size()];
            for (int i = 0; i < arr.size(); i++) {
                JsonElement item = arr.get(i);
                long b = item.isJsonPrimitive() && item.getAsJsonPrimitive().isNumber() ? item.getAsLong() : parseIntegerText(item.getAsString());
                if (b < -128 || b > 255) throw new IllegalArgumentException("Byte value out of range at element " + i + ": " + b);
                out[i] = (byte) b;
            }
            return out;
        }
        String enc = valueEncoding;
        if (hasNonNull(obj, "encoding")) {
            String ex = obj.get("encoding").getAsString().trim().toLowerCase(Locale.ROOT);
            enc = switch (ex) {
                case "hex" -> "hex";
                case "base64", "b64" -> "base64";
                case "utf-8", "utf8", "ascii" -> "utf8";
                default -> throw new IllegalArgumentException("Unsupported byte encoding: " + ex);
            };
        }
        String text = ve.getAsString();
        return switch (enc) {
            case "hex" -> hexToBytes(text);
            case "base64" -> Base64.getDecoder().decode(text.trim());
            default -> text.getBytes(StandardCharsets.UTF_8);
        };
    }

    private static JsonArray readOutBuffers(List<OutBufferSpec> outBufSpecs) {
        if (outBufSpecs == null || outBufSpecs.isEmpty()) return null;
        JsonArray arr = new JsonArray();
        for (OutBufferSpec spec : outBufSpecs) {
            byte[] data = spec.block.getPointer().getByteArray(0, spec.size);
            JsonObject item = new JsonObject();
            item.addProperty("index", spec.argIndex);
            if (spec.name != null && !spec.name.isBlank()) item.addProperty("name", spec.name);
            item.addProperty("size", data.length);
            item.addProperty("hex", bytesToHex(data));
            item.addProperty("base64", Base64.getEncoder().encodeToString(data));
            String utf8 = new String(data, StandardCharsets.UTF_8);
            int nul = utf8.indexOf('\0');
            String trimmed = nul >= 0 ? utf8.substring(0, nul) : utf8;
            if (!trimmed.isEmpty() && isMostlyPrintable(trimmed)) item.addProperty("utf8", trimmed);
            arr.add(item);
        }
        return arr;
    }

    private JsonElement serializeDvmReturn(DvmObject<?> ret) {
        if (ret == null) return JsonNull.INSTANCE;
        Object val = ret.getValue();
        JsonObject out = new JsonObject();
        out.addProperty("type", ret.getObjectType() != null ? ret.getObjectType().getClassName() : "object");
        if (val instanceof byte[] bytes) {
            out.addProperty("hex", bytesToHex(bytes));
            out.addProperty("base64", Base64.getEncoder().encodeToString(bytes));
            out.addProperty("utf8", new String(bytes, StandardCharsets.UTF_8));
        } else if (val != null) {
            out.addProperty("value", String.valueOf(val));
        } else {
            out.add("value", JsonNull.INSTANCE);
        }
        return out;
    }

    private JsonElement serializeNativeReturn(Emulator<?> emulator, Number retVal) {
        JsonObject out = new JsonObject();
        if (retVal == null) { out.add("int_value", JsonNull.INSTANCE); return out; }
        long v = retVal.longValue();
        if (emulator.is32Bit()) {
            long r0 = v & 0xFFFFFFFFL;
            out.addProperty("int_value", (int) r0);
            out.addProperty("hex_value", hex(r0));
            out.addProperty("int64_value", v);
            out.addProperty("int64_hex_value", hex(v));
            v = r0;
        } else {
            out.addProperty("int_value", v);
            out.addProperty("hex_value", hex(v));
        }
        if (v > 0x10000L) {
            try {
                UnidbgPointer ptr = UnidbgPointer.pointer(emulator, v);
                if (ptr != null) {
                    String cstr = ptr.getString(0);
                    if (cstr != null && !cstr.isEmpty() && cstr.length() <= 512 && isMostlyPrintable(cstr)) out.addProperty("cstr_preview", cstr);
                }
            } catch (Throwable ignored) {}
        }
        return out;
    }

    private static Map<String, String> extractApkFields(VM vm, File apkFile) {
        Map<String, String> fields = new LinkedHashMap<>();
        if (vm != null && vm.getPackageName() != null) fields.put("package_name", vm.getPackageName());
        if (apkFile != null) { fields.put("apk_path", apkFile.getAbsolutePath()); fields.put("apk_name", apkFile.getName()); }
        return fields;
    }

    private static final class MemoryReadResult {
        final byte[] data;
        final int bytesRead, bytesRequested;
        final List<long[]> unmappedRanges;
        MemoryReadResult(byte[] data, int bytesRead, int bytesRequested, List<long[]> unmappedRanges) {
            this.data = data; this.bytesRead = bytesRead; this.bytesRequested = bytesRequested; this.unmappedRanges = unmappedRanges;
        }
        boolean isPartial() { return bytesRead > 0 && !unmappedRanges.isEmpty(); }
    }

    private static void appendUnmappedRange(List<long[]> ranges, long start, long end) {
        if (end <= start) return;
        if (!ranges.isEmpty() && ranges.get(ranges.size() - 1)[1] == start) { ranges.get(ranges.size() - 1)[1] = end; return; }
        ranges.add(new long[]{start, end});
    }

    private static JsonArray formatUnmappedRanges(List<long[]> ranges) {
        JsonArray arr = new JsonArray();
        if (ranges == null) return arr;
        for (long[] r : ranges) {
            JsonObject obj = new JsonObject();
            obj.addProperty("start", hex(r[0])); obj.addProperty("end", hex(r[1])); obj.addProperty("size", Math.max(0L, r[1] - r[0]));
            arr.add(obj);
        }
        return arr;
    }

    private static int readPagesInto(Backend backend, long startAddr, int length, byte[] dst, int dstOffset, List<long[]> unmappedOut) {
        int bytesRead = 0, pos = 0;
        while (pos < length) {
            long addr = startAddr + pos;
            int chunkLen = Math.min(length - pos, DIRTY_PAGE_SIZE - (int) (addr & (DIRTY_PAGE_SIZE - 1)));
            try {
                byte[] page = backend.mem_read(addr, chunkLen);
                if (page != null && page.length > 0) {
                    int copyLen = Math.min(page.length, chunkLen);
                    System.arraycopy(page, 0, dst, dstOffset + pos, copyLen);
                    bytesRead += copyLen;
                    if (unmappedOut != null && copyLen < chunkLen) appendUnmappedRange(unmappedOut, addr + copyLen, addr + chunkLen);
                } else if (unmappedOut != null) {
                    appendUnmappedRange(unmappedOut, addr, addr + chunkLen);
                }
            } catch (Throwable ignored) {
                if (unmappedOut != null) appendUnmappedRange(unmappedOut, addr, addr + chunkLen);
            }
            pos += chunkLen;
        }
        return bytesRead;
    }

    private static MemoryReadResult safeReadMemoryDetailed(Backend backend, Module module, long base, int length) {
        List<long[]> unmapped = new ArrayList<>();
        if (length <= 0) return new MemoryReadResult(new byte[0], 0, 0, unmapped);
        try {
            byte[] direct = backend.mem_read(base, length);
            if (direct != null && direct.length == length) return new MemoryReadResult(direct, length, length, unmapped);
        } catch (Throwable ignored) {}
        byte[] out = new byte[length];
        int bytesRead = readPagesInto(backend, base, length, out, 0, unmapped);
        return new MemoryReadResult(bytesRead > 0 ? out : new byte[0], bytesRead, length, unmapped);
    }

    private static byte[] safeReadMemoryPages(Backend backend, Module module, long base, int length) {
        if (length <= 0) return new byte[0];
        try { return readMemoryChunked(backend, base, length); } catch (Throwable ignored) {}
        byte[] out = new byte[length];
        long rangeEnd = base + length;
        boolean anyRead = false;
        if (module != null && module.getRegions() != null && !module.getRegions().isEmpty()) {
            for (MemRegion reg : module.getRegions()) {
                if (reg == null || (reg.perms & UnicornConst.UC_PROT_READ) == 0) continue;
                long segStart = Math.max(base, reg.begin), segEnd = Math.min(rangeEnd, reg.end);
                if (segEnd <= segStart) continue;
                int segLen = (int) (segEnd - segStart), dstOff = (int) (segStart - base);
                try {
                    byte[] chunk = readMemoryChunked(backend, segStart, segLen);
                    System.arraycopy(chunk, 0, out, dstOff, Math.min(chunk.length, segLen));
                    anyRead = true;
                } catch (Throwable ignored) {
                    if (readPagesInto(backend, segStart, segLen, out, dstOff, null) > 0) anyRead = true;
                }
            }
        }
        if (!anyRead) anyRead = readPagesInto(backend, base, length, out, 0, null) > 0;
        return anyRead ? out : new byte[0];
    }

    private static boolean rangeDirty(byte[] before, byte[] after, int start, int end) {
        for (int i = start; i < end; i++) if (before[i] != after[i]) return true;
        return false;
    }

    private static List<JsonObject> computeDirtyRegions(byte[] before, byte[] after, long moduleBase, boolean[] truncatedOut) {
        List<JsonObject> regions = new ArrayList<>();
        int len = Math.min(before.length, after.length), offset = 0;
        boolean truncated = false;
        while (offset < len) {
            int end = Math.min(len, offset + DIRTY_PAGE_SIZE);
            if (!rangeDirty(before, after, offset, end)) { offset = end; continue; }
            if (regions.size() >= MAX_DIRTY_REGIONS) { truncated = true; break; }
            int runStart = offset, runEnd = end;
            while (runEnd < len) {
                int nextEnd = Math.min(len, runEnd + DIRTY_PAGE_SIZE);
                if (!rangeDirty(before, after, runEnd, nextEnd)) break;
                runEnd = nextEnd;
            }
            JsonObject reg = new JsonObject();
            reg.addProperty("offset", hex(runStart));
            reg.addProperty("vaddr", hex(moduleBase + runStart));
            reg.addProperty("size", runEnd - runStart);
            regions.add(reg);
            offset = runEnd;
        }
        if (truncatedOut != null && truncatedOut.length > 0) truncatedOut[0] = truncated;
        return regions;
    }

    private record RegionSnapshot(long begin, byte[] beforeBytes) {}
    private record DirtyRegionSlice(JsonObject regionObj, byte[] afterBytes, int localOffset, int size) {}

    private static boolean shouldIncludeInlineDirtyBytes(JsonObject spec, long totalDirtyBytes) {
        if (totalDirtyBytes <= 0L || totalDirtyBytes > MAX_INLINE_DIRTY_BYTES_HARD_CAP) return false;
        return hasNonNull(spec, "include_dirty_bytes")
                ? spec.get("include_dirty_bytes").getAsBoolean()
                : totalDirtyBytes <= MAX_INLINE_DIRTY_BYTES_DEFAULT;
    }

    private static List<RegionSnapshot> snapshotWritableModuleRegions(Backend backend, Module module, int maxTotalBytes) {
        List<RegionSnapshot> snapshots = new ArrayList<>();
        if (module == null || maxTotalBytes <= 0) return snapshots;
        int remaining = maxTotalBytes;
        List<MemRegion> regions = module.getRegions();
        if (regions != null) {
            for (MemRegion reg : regions) {
                if (remaining <= 0) break;
                if (reg == null || (reg.perms & UnicornConst.UC_PROT_WRITE) == 0 || (reg.perms & UnicornConst.UC_PROT_READ) == 0
                        || Long.compareUnsigned(reg.end, reg.begin) <= 0) continue;
                int toRead = (int) Math.min(reg.end - reg.begin, remaining);
                if (toRead <= 0) continue;
                byte[] data = safeReadMemoryPages(backend, module, reg.begin, toRead);
                if (data.length > 0) { snapshots.add(new RegionSnapshot(reg.begin, data)); remaining -= data.length; }
            }
        }
        if (snapshots.isEmpty()) {
            long effBase = effectiveModuleBase(module);
            int fallbackLen = (int) Math.min(Math.max(0L, module.size), maxTotalBytes);
            if (fallbackLen > 0) {
                byte[] data = safeReadMemoryPages(backend, module, effBase, fallbackLen);
                if (data.length > 0) snapshots.add(new RegionSnapshot(effBase, data));
            }
        }
        return snapshots;
    }

    private static List<JsonObject> diffWritableRegionSnapshots(
            JsonObject spec, Backend backend, Module module, List<RegionSnapshot> preSnapshots,
            boolean[] truncatedOut, List<String> extractedStringsOut) {
        List<JsonObject> allDirty = new ArrayList<>();
        List<DirtyRegionSlice> slices = new ArrayList<>();
        Set<String> seenStrings = new LinkedHashSet<>();
        long effBase = effectiveModuleBase(module);
        boolean anyTruncated = false;

        for (RegionSnapshot snap : preSnapshots) {
            if (snap == null || snap.beforeBytes == null || snap.beforeBytes.length == 0) continue;
            byte[] afterBytes = safeReadMemoryPages(backend, module, snap.begin, snap.beforeBytes.length);
            if (afterBytes.length == 0) continue;
            boolean[] regTrunc = new boolean[1];
            List<JsonObject> regDirty = computeDirtyRegions(snap.beforeBytes, afterBytes, snap.begin, regTrunc);
            if (regTrunc[0]) anyTruncated = true;
            if (!regDirty.isEmpty() && extractedStringsOut != null && seenStrings.size() < MAX_EXTRACTED_STRINGS) {
                for (String s : extractPrintableStrings(snap.beforeBytes, afterBytes, regDirty)) {
                    if (seenStrings.size() >= MAX_EXTRACTED_STRINGS) break;
                    if (seenStrings.add(s)) extractedStringsOut.add(s);
                }
            }
            for (JsonObject reg : regDirty) {
                if (allDirty.size() >= MAX_DIRTY_REGIONS) { anyTruncated = true; break; }
                int localOffset = Integer.decode(reg.get("offset").getAsString());
                int size = reg.get("size").getAsInt();
                long vaddr = snap.begin + localOffset;
                reg.addProperty("offset", hex(vaddr - effBase));
                reg.addProperty("vaddr", hex(vaddr));
                allDirty.add(reg);
                slices.add(new DirtyRegionSlice(reg, afterBytes, localOffset, size));
            }
            if (allDirty.size() >= MAX_DIRTY_REGIONS) break;
        }
        long totalDirtyBytes = slices.stream().mapToLong(sl -> Math.max(0L, sl.size)).sum();
        if (!slices.isEmpty() && shouldIncludeInlineDirtyBytes(spec, totalDirtyBytes)) {
            for (DirtyRegionSlice sl : slices) {
                if (sl.localOffset >= 0 && sl.size > 0 && sl.localOffset + sl.size <= sl.afterBytes.length) {
                    sl.regionObj.addProperty("data_b64", Base64.getEncoder().encodeToString(Arrays.copyOfRange(sl.afterBytes, sl.localOffset, sl.localOffset + sl.size)));
                }
            }
        }
        if (truncatedOut != null && truncatedOut.length > 0) truncatedOut[0] = anyTruncated;
        return allDirty;
    }

    private static void attachInlineDirtyBytesIfEligible(JsonObject spec, List<JsonObject> dirtyRegions, byte[] afterSnapshot) {
        if (dirtyRegions == null || dirtyRegions.isEmpty() || afterSnapshot == null || afterSnapshot.length == 0) return;
        long total = dirtyRegions.stream().mapToLong(r -> Math.max(0L, getLong(r, "size", 0L))).sum();
        if (!shouldIncludeInlineDirtyBytes(spec, total)) return;
        for (JsonObject reg : dirtyRegions) {
            int start = Integer.decode(reg.get("offset").getAsString()), size = reg.get("size").getAsInt();
            if (start >= 0 && size > 0 && start + size <= afterSnapshot.length) {
                reg.addProperty("data_b64", Base64.getEncoder().encodeToString(Arrays.copyOfRange(afterSnapshot, start, start + size)));
            }
        }
    }

    private static IndirectBranchCollector installIndirectBranchHooks(
            JsonObject spec, JsonObject limits, Backend backend, Module module, String arch, String platform) {
        int maxHitsPerSite = (int) clamp(getLongWithFallback(spec, limits, "max_hits_per_site", DEFAULT_MAX_HITS_PER_SITE), 1L, MAX_HITS_PER_SITE_CAP);
        int maxTotalHits = (int) clamp(getLongWithFallback(spec, limits, "max_total_hits", DEFAULT_MAX_TOTAL_HITS), 1L, MAX_TOTAL_HITS_CAP);
        String addressSpace = getAddressSpace(spec);
        long ghidraImageBase = getGhidraImageBase(spec), effBase = effectiveModuleBase(module);

        List<Long> brOffsets = new ArrayList<>();
        List<String> brLabels = new ArrayList<>();
        if (hasNonNull(spec, "br_offsets")) {
            if (!spec.get("br_offsets").isJsonArray()) throw new IllegalArgumentException("br_offsets must be a JSON array of hex offsets");
            Set<Long> seen = new LinkedHashSet<>();
            for (JsonElement el : spec.getAsJsonArray("br_offsets")) {
                if (el == null || el.isJsonNull()) continue;
                long off = parseAddressOrLong(el);
                if (off < 0L || !seen.add(off)) continue;
                brOffsets.add(off);
                brLabels.add(el.isJsonPrimitive() && el.getAsJsonPrimitive().isString() ? el.getAsString().trim() : hex(off));
                if (brOffsets.size() >= MAX_INDIRECT_BRANCH_SITES) break;
            }
        }

        Map<Long, String> regOverrides = new HashMap<>();
        if (hasNonNull(spec, "br_regs")) {
            JsonElement brRegsEl = spec.get("br_regs");
            if (brRegsEl.isJsonObject()) {
                for (Map.Entry<String, JsonElement> entry : brRegsEl.getAsJsonObject().entrySet()) {
                    if (entry.getValue() == null || entry.getValue().isJsonNull()) continue;
                    String regName = entry.getValue().getAsString().trim();
                    if (!regName.isEmpty()) regOverrides.put(parseAddressOrLong(new JsonPrimitive(entry.getKey())), regName);
                }
            } else if (brRegsEl.isJsonArray()) {
                JsonArray arr = brRegsEl.getAsJsonArray();
                if (arr.size() == 1 && !brOffsets.isEmpty()) {
                    String regName = arr.get(0).getAsString().trim();
                    if (!regName.isEmpty()) for (long off : brOffsets) regOverrides.put(off, regName);
                } else if (arr.size() == brOffsets.size()) {
                    for (int i = 0; i < arr.size(); i++) {
                        if (arr.get(i) != null && !arr.get(i).isJsonNull()) {
                            String rn = arr.get(i).getAsString().trim();
                            if (!rn.isEmpty()) regOverrides.put(brOffsets.get(i), rn);
                        }
                    }
                } else if (arr.size() > 0) {
                    throw new IllegalArgumentException("br_regs array length must be 1 or match br_offsets length");
                }
            } else {
                throw new IllegalArgumentException("br_regs must be a JSON object mapping offset -> reg_name or a JSON array of register names");
            }
        }

        boolean isArm32 = "arm32".equals(arch);
        IndirectBranchCollector collector = new IndirectBranchCollector(effBase, module.base + module.size, isArm32, maxHitsPerSite, maxTotalHits);

        for (int i = 0; i < brOffsets.size(); i++) {
            long rawRequested = brOffsets.get(i);
            String requestedLabel = brLabels.get(i);
            AddressResolution addrRes = resolveTargetAddress(rawRequested, module, platform, addressSpace, ghidraImageBase);
            if (addrRes.error != null) {
                collector.siteResolutions.add(new SiteResolution(requestedLabel, null, addrRes.resolvedSpace, false, addrRes.error, null));
                continue;
            }
            long hookVa = isArm32 ? (addrRes.va & ~1L) : addrRes.va;
            String resolvedSpace = addrRes.resolvedSpace;
            if (!isMappedInModuleRegions(hookVa, module)) {
                collector.siteResolutions.add(new SiteResolution(requestedLabel, hookVa, resolvedSpace, false, "out_of_module_regions", null));
                continue;
            }
            String overrideRegName = regOverrides.get(rawRequested);
            if (overrideRegName == null && isArm32) overrideRegName = regOverrides.get(rawRequested & ~1L);
            ResolvedReg resolvedReg;
            String rejectReason;
            if (overrideRegName != null) {
                resolvedReg = parseRegisterOverride(overrideRegName, isArm32);
                rejectReason = resolvedReg == null ? "invalid_override_register" : null;
            } else {
                DecodeRegOutcome decoded = decodeIndirectBranchRegDetailed(backend, hookVa, rawRequested, isArm32);
                resolvedReg = decoded.reg; rejectReason = decoded.rejectReason;
                if (resolvedReg == null && addrRes.ambiguous && addrRes.alternateVa != 0L) {
                    long altVa = isArm32 ? (addrRes.alternateVa & ~1L) : addrRes.alternateVa;
                    if (isMappedInModuleRegions(altVa, module)) {
                        DecodeRegOutcome alt = decodeIndirectBranchRegDetailed(backend, altVa, rawRequested, isArm32);
                        if (alt.reg != null) {
                            hookVa = altVa;
                            resolvedSpace = addrRes.alternateSpace != null
                                    ? addrRes.alternateSpace
                                    : ("ghidra_va".equals(addrRes.resolvedSpace) ? "offset" : "ghidra_va");
                            resolvedReg = alt.reg;
                            rejectReason = null;
                        }
                    }
                }
            }
            if (resolvedReg == null) {
                collector.siteResolutions.add(new SiteResolution(requestedLabel, hookVa, resolvedSpace, false,
                        rejectReason != null ? rejectReason : "not_indirect_branch_insn", null));
                continue;
            }
            final long siteOffset = hookVa - effBase, siteVa = hookVa;
            final ResolvedReg targetReg = resolvedReg;
            try {
                addCodeHook(backend, hookVa, hookVa, (b, addr, sz) -> collector.onSiteHit(b, siteOffset, siteVa, targetReg), null);
                collector.sitesHooked++;
                collector.siteResolutions.add(new SiteResolution(requestedLabel, hookVa, resolvedSpace, true, null, resolvedReg.regName));
            } catch (Throwable hookErr) {
                collector.siteResolutions.add(new SiteResolution(requestedLabel, hookVa, resolvedSpace, false, "hook_install_failed", null));
            }
        }
        return collector;
    }

    private static void attachIndirectBranchTelemetry(JsonObject response, IndirectBranchCollector collector) {
        if (collector == null) {
            response.add("observed_edges", new JsonArray());
            response.addProperty("sites_requested", 0); response.addProperty("sites_hooked", 0); response.addProperty("sites_hit", 0);
            response.add("site_resolutions", new JsonArray());
            response.addProperty("total_hits", 0); response.addProperty("trace_truncated", false);
            return;
        }
        response.add("observed_edges", collector.toEdgesJsonArray());
        response.addProperty("sites_requested", collector.siteResolutions.size());
        response.addProperty("sites_hooked", collector.sitesHooked);
        response.addProperty("sites_hit", collector.siteHitCounts.size());
        response.add("site_resolutions", collector.toSiteResolutionsJsonArray());
        response.addProperty("total_hits", collector.totalHits);
        response.addProperty("trace_truncated", collector.truncated);
    }

    private record DecodeRegOutcome(ResolvedReg reg, String rejectReason) {}

    private static byte[] readMemOrNull(Backend b, long va, int len) {
        try { byte[] d = b.mem_read(va, len); return (d != null && d.length >= len) ? d : null; } catch (Throwable ignored) { return null; }
    }

    private static DecodeRegOutcome decodeIndirectBranchRegDetailed(Backend backend, long hookVa, long brOffset, boolean isArm32) {
        if (!isArm32) {
            byte[] insn = readMemOrNull(backend, hookVa, 4);
            if (insn == null) return new DecodeRegOutcome(null, "mem_read_failed");
            int w = readLittleEndian32(insn);
            boolean match = (w & 0xFFFFFC1F) == 0xD61F0000 || (w & 0xFFFFFC1F) == 0xD63F0000
                    || (w & 0xFFBFF000) == 0xD71F0000 || (w & 0xFFDFF800) == 0xD71F0800 || (w & 0xFFDFF81F) == 0xD61F081F;
            int rn = (w >>> 5) & 0x1F;
            if (match && rn <= 30) return new DecodeRegOutcome(new ResolvedReg(ARM64_X_REGS[rn], "x" + rn), null);
            return new DecodeRegOutcome(null, "not_indirect_branch_insn");
        }
        boolean thumbHint = (brOffset & 1L) != 0L;
        byte[] insn = readMemOrNull(backend, hookVa, thumbHint ? 2 : 4);
        if (insn == null) return new DecodeRegOutcome(null, "mem_read_failed");
        if (!thumbHint) {
            int w = readLittleEndian32(insn);
            if ((w & 0x0FFFFFF0) == 0x012FFF10 || (w & 0x0FFFFFF0) == 0x012FFF30) {
                int rm = w & 0xF;
                return new DecodeRegOutcome(new ResolvedReg(ARM32_R_REGS[rm], arm32RegName(rm)), null);
            }
        }
        int h = readLittleEndian16(insn);
        if ((h & 0xFF07) == 0x4700) {
            int rm = (h >>> 3) & 0xF;
            return new DecodeRegOutcome(new ResolvedReg(ARM32_R_REGS[rm], arm32RegName(rm)), null);
        }
        return new DecodeRegOutcome(null, "not_indirect_branch_insn");
    }

    private static ResolvedReg parseRegisterOverride(String rawName, boolean isArm32) {
        if (rawName == null || rawName.isBlank()) return null;
        String name = rawName.trim().toLowerCase(Locale.ROOT);
        if (!isArm32) {
            return switch (name) {
                case "fp" -> new ResolvedReg(Arm64Const.UC_ARM64_REG_X29, "x29");
                case "lr" -> new ResolvedReg(Arm64Const.UC_ARM64_REG_X30, "x30");
                case "sp" -> new ResolvedReg(Arm64Const.UC_ARM64_REG_SP, "sp");
                default -> {
                    if ((name.startsWith("x") || name.startsWith("w")) && name.length() >= 2) {
                        int idx = parseIntOrDefault(name.substring(1), -1);
                        if (idx >= 0 && idx <= 30) yield new ResolvedReg(ARM64_X_REGS[idx], "x" + idx);
                    }
                    yield null;
                }
            };
        }
        return switch (name) {
            case "sb" -> new ResolvedReg(ARM32_R_REGS[9], "r9");
            case "sl" -> new ResolvedReg(ARM32_R_REGS[10], "r10");
            case "fp" -> new ResolvedReg(ARM32_R_REGS[11], "r11");
            case "ip" -> new ResolvedReg(ARM32_R_REGS[12], "r12");
            case "sp" -> new ResolvedReg(ARM32_R_REGS[13], "sp");
            case "lr" -> new ResolvedReg(ARM32_R_REGS[14], "lr");
            case "pc" -> new ResolvedReg(ARM32_R_REGS[15], "pc");
            default -> {
                if (name.startsWith("r") && name.length() >= 2) {
                    int idx = parseIntOrDefault(name.substring(1), -1);
                    if (idx >= 0 && idx <= 15) yield new ResolvedReg(ARM32_R_REGS[idx], arm32RegName(idx));
                }
                yield null;
            }
        };
    }

    private static String arm32RegName(int rm) {
        return switch (rm) { case 13 -> "sp"; case 14 -> "lr"; case 15 -> "pc"; default -> "r" + rm; };
    }

    private static int readLittleEndian32(byte[] b) {
        return (b[0] & 0xFF) | ((b[1] & 0xFF) << 8) | ((b[2] & 0xFF) << 16) | ((b[3] & 0xFF) << 24);
    }

    private static int readLittleEndian16(byte[] b) { return (b[0] & 0xFF) | ((b[1] & 0xFF) << 8); }

    private static long getLongWithFallback(JsonObject primary, JsonObject secondary, String key, long def) {
        return hasNonNull(primary, key) ? getLong(primary, key, def) : (hasNonNull(secondary, key) ? getLong(secondary, key, def) : def);
    }

    private static List<String> extractPrintableStrings(byte[] before, byte[] after, List<JsonObject> dirtyRegions) {
        Set<String> result = new LinkedHashSet<>();
        for (JsonObject reg : dirtyRegions) {
            int start = Integer.decode(reg.get("offset").getAsString()), size = reg.get("size").getAsInt();
            scanStrings(after, start, Math.min(after.length, start + size), result);
            if (result.size() >= MAX_EXTRACTED_STRINGS) break;
        }
        if (result.size() < 20 && after.length > 0) scanStrings(after, 0, Math.min(after.length, 1024 * 1024), result);
        return new ArrayList<>(result);
    }

    private static void scanStrings(byte[] data, int start, int end, Set<String> out) {
        StringBuilder sb = new StringBuilder();
        for (int i = start; i < end && out.size() < MAX_EXTRACTED_STRINGS; i++) {
            int b = data[i] & 0xFF;
            if (b >= 0x20 && b <= 0x7E) sb.append((char) b);
            else { if (sb.length() >= 6 && sb.length() <= 256) out.add(sb.toString()); sb.setLength(0); }
        }
        if (sb.length() >= 6 && sb.length() <= 256 && out.size() < MAX_EXTRACTED_STRINGS) out.add(sb.toString());
    }

    static void writeOutboxDump(JsonObject response, Path outboxRoot, Path outboxDir, String targetName, byte[] data) throws IOException {
        if (data == null || data.length == 0) return;
        Path effectiveRoot = Files.exists(outboxRoot) ? outboxRoot.toRealPath() : outboxRoot.toAbsolutePath().normalize();
        Files.createDirectories(effectiveRoot);
        Path realRoot = effectiveRoot.toRealPath();
        Files.createDirectories(outboxDir);
        Path realOutDir = outboxDir.toRealPath();
        if (!realOutDir.startsWith(realRoot)) {
            throw new SecurityException("Path for 'outbox_dir' escapes allowed sandbox root");
        }
        String fileName = UUID.randomUUID().toString().substring(0, 8) + "_" + targetName.replaceAll("[^A-Za-z0-9._-]", "_") + ".dump.bin";
        Path dumpPath = realOutDir.resolve(fileName).normalize();
        if (!dumpPath.startsWith(realRoot) || Files.exists(dumpPath, LinkOption.NOFOLLOW_LINKS)) {
            throw new SecurityException("Dump target path invalid or escapes allowed sandbox root");
        }
        Files.write(dumpPath, data, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        Path relPath = realRoot.relativize(dumpPath);
        String relUnix = relPath.toString().replace('\\', '/');
        response.addProperty("dump_path", DEFAULT_OUTBOX_ROOT + "/" + relUnix);
        response.addProperty("dump_file", fileName);
        response.addProperty("dump_size", data.length);
        response.addProperty("dump_sha256", sha256Hex(data));
    }

    private static void attachJniTelemetry(JsonObject response, RuleJni ruleJni) {
        JsonArray missingArr = new JsonArray();
        JsonArray autoStubArr = new JsonArray();
        int hits = 0;
        if (ruleJni != null) {
            for (String sig : ruleJni.getMissingJni()) missingArr.add(sig);
            for (Map<String, Object> call : ruleJni.getAutoStubbedCalls()) {
                JsonObject obj = new JsonObject();
                obj.addProperty("callback", String.valueOf(call.get("callback")));
                obj.addProperty("signature", String.valueOf(call.get("signature")));
                obj.addProperty("fallback", String.valueOf(call.get("fallback")));
                autoStubArr.add(obj);
            }
            hits = ruleJni.getRuleHits();
        }
        response.add("missing_jni", missingArr);
        response.add("auto_stubbed_calls", autoStubArr);
        response.addProperty("rule_hits", hits);
    }

    private static Map<String, JsonElement> extractRules(JsonObject spec) {
        if (!spec.has("rules") || !spec.get("rules").isJsonObject()) return Collections.emptyMap();
        Map<String, JsonElement> map = new LinkedHashMap<>();
        for (Map.Entry<String, JsonElement> e : spec.getAsJsonObject("rules").entrySet()) map.put(e.getKey(), e.getValue());
        return map;
    }

    private static JsonObject reorderResponseHeaderFirst(JsonObject raw) {
        if (raw == null) return null;
        Map<String, JsonElement> ordered = new LinkedHashMap<>();
        ordered.put("ok", raw.has("ok") ? raw.get("ok") : new JsonPrimitive(false));
        ordered.put("status", raw.has("status") ? raw.get("status") : new JsonPrimitive("error"));
        ordered.put("error", raw.has("error") ? raw.get("error") : JsonNull.INSTANCE);
        if (raw.has("fault_detail")) ordered.put("fault_detail", raw.get("fault_detail"));
        for (Map.Entry<String, JsonElement> entry : raw.entrySet()) ordered.putIfAbsent(entry.getKey(), entry.getValue());
        JsonObject out = new JsonObject();
        ordered.forEach(out::add);
        return out;
    }

    private static boolean isJniThrowable(Throwable t) {
        Throwable cur = t;
        for (int depth = 0; cur != null && depth < 8; depth++) {
            if (cur instanceof IOException || cur.getClass().getName().startsWith("net.fornwall.jelf.")) return false;
            String msg = cur.getMessage();
            if (msg != null && (msg.contains("jmethodID") || msg.contains("jfieldID") || msg.contains("JNIEnv"))) return true;
            for (StackTraceElement frame : cur.getStackTrace()) {
                String cls = frame.getClassName();
                if (cls.startsWith("com.github.unidbg.linux.android.dvm.") || cls.startsWith("com.ghidramcp.unidbg.RuleJni")) return true;
            }
            cur = cur.getCause() == cur ? null : cur.getCause();
        }
        return false;
    }

    record PcLr(long pc, boolean hasPc, long lr, boolean hasLr) {}

    private static PcLr readCtxPcLr(Emulator<?> emulator, long pc, boolean hasPc, long lr, boolean hasLr) {
        if ((!hasPc || !hasLr) && emulator != null) {
            try {
                RegisterContext ctx = emulator.getContext();
                if (ctx != null) {
                    if (!hasPc && ctx.getPCPointer() != null) { pc = ctx.getPCPointer().peer; hasPc = true; }
                    if (!hasLr && ctx.getLRPointer() != null) { lr = ctx.getLRPointer().peer; hasLr = true; }
                }
            } catch (Throwable ignored) {}
        }
        return new PcLr(pc, hasPc, lr, hasLr);
    }

    static void addPcLrFields(JsonObject target, Module module, PcLr r, boolean nullWhenMissing) {
        long imageBase = effectiveImageBase(module);
        if (r.hasPc) {
            target.addProperty("pc", hex(r.pc));
            if (module != null && isInEffectiveModuleBounds(r.pc, module, imageBase)) target.addProperty("pc_offset", hex(r.pc - imageBase));
        } else if (nullWhenMissing) {
            target.add("pc", JsonNull.INSTANCE);
        }
        if (r.hasLr) {
            target.addProperty("lr", hex(r.lr));
            if (module != null && isInEffectiveModuleBounds(r.lr, module, imageBase)) target.addProperty("lr_offset", hex(r.lr - imageBase));
        } else if (nullWhenMissing) {
            target.add("lr", JsonNull.INSTANCE);
        }
    }

    private static JsonObject buildJniFaultDetail(Emulator<?> emulator, Module module, FaultCapture capture, String fallbackPhase) {
        JsonObject detail = new JsonObject();
        PcLr r = readCtxPcLr(emulator, capture.jniFaultPc, capture.jniFaultHasPc, capture.jniFaultLr, capture.jniFaultHasLr);
        addPcLrFields(detail, module, r, true);
        detail.addProperty("reason", capture.jniFaultReason != null ? capture.jniFaultReason : "unknown_jni_fault");
        if (capture.jniFaultExceptionClass != null) detail.addProperty("exception", capture.jniFaultExceptionClass);
        String phase = capture.jniFaultPhase != null ? capture.jniFaultPhase : fallbackPhase;
        if (phase != null) detail.addProperty("phase", phase);
        if (capture.jniFaultIntno >= 0) detail.addProperty("intno", capture.jniFaultIntno);
        if (capture.jniFaultSwi >= 0) detail.addProperty("svc_number", hex(capture.jniFaultSwi));
        return detail;
    }

    private static JsonObject buildJniFaultResponse(
            JsonObject response, Emulator<?> emulator, VM vm, Module module,
            IndirectBranchCollector indirectCollector, RuleJni ruleJni, HookRuntime hookRuntime,
            FaultCapture faultCapture, InsnBudgetTracker budgetTracker, boolean hasInsnCounting,
            String executionPhase, String errorMessage, long startNs) {
        response.addProperty("execution_phase", executionPhase);
        if (vm != null && module != null && !response.has("registered_natives")) response.add("registered_natives", extractRegisteredNatives(vm, module));
        if (indirectCollector != null && !response.has("site_resolutions")) attachIndirectBranchTelemetry(response, indirectCollector);
        JsonObject detail = buildJniFaultDetail(emulator, module, faultCapture, executionPhase);
        response.add("fault_detail", detail);
        for (String k : new String[]{"pc", "pc_offset", "lr", "lr_offset"}) {
            if (hasNonNull(detail, k)) response.addProperty(k, detail.get(k).getAsString());
        }
        response.addProperty("fault_type", "jni_fault");
        attachJniTelemetry(response, ruleJni);
        attachHookTelemetry(response, hookRuntime);
        attachInsnsExecuted(response, budgetTracker, hasInsnCounting);
        response.addProperty("duration_ms", elapsedMs(startNs));
        response.addProperty("ok", false);
        response.addProperty("status", "jni_fault");
        response.addProperty("error", errorMessage != null ? errorMessage : detail.get("reason").getAsString());
        return response;
    }

    private static JsonObject errorResponse(String status, String message, long startNs) {
        JsonObject err = new JsonObject();
        err.addProperty("ok", false);
        err.addProperty("status", status);
        err.addProperty("error", message);
        err.addProperty("duration_ms", elapsedMs(startNs));
        err.add("missing_jni", new JsonArray());
        err.add("auto_stubbed_calls", new JsonArray());
        return err;
    }

    @FunctionalInterface
    private interface CodeHookFn { void onCode(Backend b, long address, int size); }

    private static void addCodeHook(Backend backend, long begin, long end, CodeHookFn fn, AtomicReference<UnHook> refOut) {
        backend.hook_add_new(new CodeHook() {
            @Override public void hook(Backend b, long address, int size, Object user) { fn.onCode(b, address, size); }
            @Override public void onAttach(UnHook unHook) { if (refOut != null) refOut.set(unHook); }
            @Override public void detach() {}
        }, begin, end, null);
    }

    private static String hex(long v) { return "0x" + Long.toHexString(v); }
    private static JsonArray toJsonArray(List<JsonObject> items) { JsonArray a = new JsonArray(); items.forEach(a::add); return a; }
    private static JsonArray toStringArray(Iterable<String> items) { JsonArray a = new JsonArray(); items.forEach(a::add); return a; }
    private static JsonArray singleElementArray(JsonElement el) { JsonArray a = new JsonArray(); a.add(el); return a; }
    private static String getString(JsonObject obj, String key, String def) { return hasNonNull(obj, key) ? obj.get(key).getAsString() : def; }

    private static long getLong(JsonObject obj, String key, long def) {
        if (!hasNonNull(obj, key)) return def;
        try { return parseAddressOrLong(obj.get(key)); } catch (Exception ignored) { return def; }
    }

    private static int parseIntOrDefault(String value, int def) {
        if (value == null) return def;
        try { return Integer.parseInt(value.trim()); } catch (NumberFormatException ignored) { return def; }
    }

    private static long clamp(long val, long min, long max) { return Math.max(min, Math.min(max, val)); }
    private static long elapsedMs(long startNs) { return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs); }

    private static String safeMsg(Throwable t) {
        String m = t.getMessage();
        return (m != null && !m.isBlank()) ? t.getClass().getSimpleName() + ": " + m : t.getClass().getSimpleName();
    }

    private static boolean isMostlyPrintable(String s) {
        int printable = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ((c >= 0x20 && c <= 0x7E) || c == '\t' || c == '\n' || c == '\r') printable++;
        }
        return s.length() > 0 && printable * 10 >= s.length() * 8;
    }

    private static byte[] hexToBytes(String hex) {
        String clean = hex.replaceAll("\\s+", "");
        if (clean.startsWith("0x") || clean.startsWith("0X")) clean = clean.substring(2);
        int len = clean.length();
        if ((len & 1) != 0) throw new IllegalArgumentException("Invalid hex string length: " + len);
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            int hi = Character.digit(clean.charAt(i), 16), lo = Character.digit(clean.charAt(i + 1), 16);
            if (hi < 0 || lo < 0) throw new IllegalArgumentException("Invalid hex character");
            out[i / 2] = (byte) ((hi << 4) + lo);
        }
        return out;
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format("%02x", b & 0xFF));
        return sb.toString();
    }

    private static String sha256Hex(byte[] bytes) {
        try { return bytesToHex(MessageDigest.getInstance("SHA-256").digest(bytes)); }
        catch (NoSuchAlgorithmException e) { return ""; }
    }

    private static final class InsnBudgetTracker {
        final long initMaxInsns, entryMaxInsns;
        final boolean explicitInitMaxInsns, hasTargetEntry, combinedInitAndEntryTrace;
        final AtomicBoolean anyLimitHit;
        final AtomicBoolean inEntryPhase = new AtomicBoolean(false);
        final AtomicBoolean initLimitHit = new AtomicBoolean(false);
        final AtomicBoolean entryLimitHit = new AtomicBoolean(false);
        final AtomicLong insnCounter = new AtomicLong(0L);
        final AtomicLong initInsnsExecuted = new AtomicLong(0L);

        InsnBudgetTracker(long initMaxInsns, long entryMaxInsns, boolean explicitInitMaxInsns,
                          boolean hasTargetEntry, boolean combinedInitAndEntryTrace, AtomicBoolean anyLimitHit) {
            this.initMaxInsns = Math.max(0L, initMaxInsns);
            this.entryMaxInsns = Math.max(0L, entryMaxInsns);
            this.explicitInitMaxInsns = explicitInitMaxInsns;
            this.hasTargetEntry = hasTargetEntry;
            this.combinedInitAndEntryTrace = combinedInitAndEntryTrace;
            this.anyLimitHit = anyLimitHit;
        }

        void enterEntryPhase() {
            if (inEntryPhase.compareAndSet(false, true)) initInsnsExecuted.set(insnCounter.getAndSet(0L));
        }

        private boolean checkLimit(long count, long limit, AtomicBoolean flag) {
            if (limit > 0L && count >= limit) { flag.set(true); anyLimitHit.set(true); return true; }
            return false;
        }

        boolean onInstructions(long delta) {
            long count = insnCounter.addAndGet(Math.max(1L, delta));
            if (inEntryPhase.get()) return checkLimit(count, entryMaxInsns, entryLimitHit);
            if (hasTargetEntry && !combinedInitAndEntryTrace) return checkLimit(count, initMaxInsns, initLimitHit);
            if (explicitInitMaxInsns) return checkLimit(count, initMaxInsns, initLimitHit);
            if (entryMaxInsns > 0L) return checkLimit(count, entryMaxInsns, entryLimitHit);
            return checkLimit(count, initMaxInsns, initLimitHit);
        }
    }

    private static final class FaultCapture {
        volatile boolean captured, hasPc, hasLr, lastHasPc;
        volatile String faultType, lastFaultType, lastFaultReason;
        volatile long faultVaddr, pc, lr, lastFaultVaddr, lastPc;
        volatile int faultSize;
        final AtomicLong eventCount = new AtomicLong(0L);
        volatile RuleJni ruleJni;
        volatile Module module;
        volatile String currentPhase = "init";
        volatile UnsupportedOperationException missingJniException;
        final AtomicLong jniFaultCount = new AtomicLong(0L);
        volatile String jniFaultReason, jniFaultExceptionClass, jniFaultPhase;
        volatile long jniFaultPc, jniFaultLr;
        volatile boolean jniFaultHasPc, jniFaultHasLr;
        volatile int jniFaultIntno = -1, jniFaultSwi = -1;

        boolean hasJniFault() { return jniFaultCount.get() > 0L; }
        boolean shouldAbort() { return hasJniFault() || missingJniException != null; }

        void clearJniFault() {
            jniFaultReason = null; jniFaultExceptionClass = null; jniFaultPhase = null;
            jniFaultPc = 0L; jniFaultLr = 0L; jniFaultHasPc = false; jniFaultHasLr = false;
            jniFaultIntno = -1; jniFaultSwi = -1;
            jniFaultCount.set(0L);
        }

        void resetForNextRound() {
            captured = false; hasPc = false; hasLr = false; lastHasPc = false;
            faultType = null; lastFaultType = null; lastFaultReason = null;
            faultVaddr = 0L; pc = 0L; lr = 0L; lastFaultVaddr = 0L; lastPc = 0L;
            faultSize = 0;
            missingJniException = null;
            jniFaultReason = null; jniFaultExceptionClass = null; jniFaultPhase = null;
            jniFaultPc = 0L; jniFaultLr = 0L; jniFaultHasPc = false; jniFaultHasLr = false;
            jniFaultIntno = -1; jniFaultSwi = -1;
            eventCount.set(0L);
            jniFaultCount.set(0L);
        }

        void recordJniFault(Emulator<?> emulator, Throwable t, int intno, int swi) {
            PcLr r = readCtxPcLr(emulator, 0L, false, 0L, false);
            recordJniFaultWithRegs(t, r.pc, r.hasPc, r.lr, r.hasLr, intno, swi);
        }

        void recordJniFaultWithRegs(Throwable t, long regPc, boolean gotPc, long regLr, boolean gotLr, int intno, int swi) {
            if (jniFaultCount.get() == 0L) {
                jniFaultReason = safeMsg(t);
                jniFaultExceptionClass = t != null ? t.getClass().getSimpleName() : "Unknown";
                jniFaultPhase = currentPhase;
                jniFaultPc = regPc; jniFaultHasPc = gotPc;
                jniFaultLr = regLr; jniFaultHasLr = gotLr;
                jniFaultIntno = intno; jniFaultSwi = swi;
            }
            jniFaultCount.incrementAndGet();
        }

        private void recordGuestFault(String type, String reason, long regPc, boolean gotPc, long regLr, boolean gotLr) {
            long vaddr = gotPc ? regPc : 0L;
            lastFaultType = type; lastFaultReason = reason; lastFaultVaddr = vaddr; lastPc = regPc; lastHasPc = gotPc;
            if (!captured) {
                captured = true; faultType = type; faultVaddr = vaddr;
                pc = regPc; hasPc = gotPc; lr = regLr; hasLr = gotLr;
            }
            eventCount.incrementAndGet();
        }

        void recordSyscallFaultWithRegs(Throwable t, long regPc, boolean gotPc, long regLr, boolean gotLr, int intno, int swi) {
            recordGuestFault("syscall_fault", safeMsg(t) + " (intno=" + intno + ", svc=0x" + Integer.toHexString(swi) + ")",
                    regPc, gotPc, regLr, gotLr);
        }

        void recordDebuggerTrap(Emulator<?> emulator, String trapType, String reason, Long explicitPc) {
            PcLr r = readCtxPcLr(emulator, explicitPc != null ? explicitPc : 0L, explicitPc != null, 0L, false);
            recordGuestFault(trapType, reason, r.pc, r.hasPc, r.lr, r.hasLr);
        }
    }

    private static final class JniFaultException extends RuntimeException { JniFaultException(String m) { super(m); } }
    private static final class NativeFaultException extends RuntimeException { NativeFaultException(String m) { super(m); } }
    private record OutBufferSpec(int argIndex, String name, MemoryBlock block, int size) {}
    private record InvokeOutcome(JsonElement result, JsonArray outBuffers, JsonArray materializedArgs) {
        InvokeOutcome(JsonElement result, JsonArray outBuffers) { this(result, outBuffers, null); }
    }
    private record RegisteredNative(String className, String methodName, String signature, long fnAddr) {}
    private record ResolvedReg(int ucRegConst, String regName) {}
    private record EdgeKey(long brOffset, long targetVa) {}

    private static final class EdgeEntry {
        final long brOffset, brVa, targetVa;
        final String targetReg;
        final boolean inModule;
        int hitCount;
        EdgeEntry(long brOffset, long brVa, long targetVa, String targetReg, boolean inModule) {
            this.brOffset = brOffset; this.brVa = brVa; this.targetVa = targetVa; this.targetReg = targetReg; this.inModule = inModule;
        }
    }

    private static final class SiteResolution {
        final String requested, addressSpace, rejectedReason, targetReg;
        final Long resolvedVa;
        final boolean hooked;
        SiteResolution(String requested, Long resolvedVa, String addressSpace, boolean hooked, String rejectedReason, String targetReg) {
            this.requested = requested; this.resolvedVa = resolvedVa; this.addressSpace = addressSpace;
            this.hooked = hooked; this.rejectedReason = rejectedReason; this.targetReg = targetReg;
        }
        JsonObject toJson() {
            JsonObject obj = new JsonObject();
            obj.addProperty("requested", requested);
            if (resolvedVa != null) obj.addProperty("resolved_va", hex(resolvedVa)); else obj.add("resolved_va", JsonNull.INSTANCE);
            if (addressSpace != null) obj.addProperty("address_space", addressSpace); else obj.add("address_space", JsonNull.INSTANCE);
            obj.addProperty("hooked", hooked);
            if (rejectedReason != null) obj.addProperty("rejected_reason", rejectedReason); else obj.add("rejected_reason", JsonNull.INSTANCE);
            if (targetReg != null) obj.addProperty("target_reg", targetReg); else obj.add("target_reg", JsonNull.INSTANCE);
            return obj;
        }
    }

    private static final class IndirectBranchCollector {
        final long modBase, modEnd;
        final boolean isArm32;
        final int maxHitsPerSite, maxTotalHits;
        final Map<EdgeKey, EdgeEntry> edges = new LinkedHashMap<>();
        final Map<Long, Integer> siteHitCounts = new HashMap<>();
        final List<SiteResolution> siteResolutions = new ArrayList<>();
        int sitesHooked, totalHits;
        boolean truncated, stopped;

        IndirectBranchCollector(long modBase, long modEnd, boolean isArm32, int maxHitsPerSite, int maxTotalHits) {
            this.modBase = modBase; this.modEnd = modEnd; this.isArm32 = isArm32;
            this.maxHitsPerSite = maxHitsPerSite; this.maxTotalHits = maxTotalHits;
        }

        boolean isStopped() { return stopped; }

        void onSiteHit(Backend backend, long brOffset, long brVa, ResolvedReg reg) {
            if (totalHits >= maxTotalHits) { truncated = true; stopped = true; backend.emu_stop(); return; }
            int currentSiteHits = siteHitCounts.getOrDefault(brOffset, 0);
            if (currentSiteHits >= maxHitsPerSite) { truncated = true; return; }
            Number regVal;
            try { regVal = backend.reg_read(reg.ucRegConst); } catch (Throwable ignored) { return; }
            if (regVal == null) return;
            long targetVa = isArm32 ? (regVal.longValue() & 0xFFFFFFFFL) : regVal.longValue();
            long targetCheckVa = isArm32 ? (targetVa & ~1L) : targetVa;
            boolean inModule = targetCheckVa >= modBase && targetCheckVa < modEnd;
            siteHitCounts.put(brOffset, currentSiteHits + 1);
            totalHits++;
            EdgeKey key = new EdgeKey(brOffset, targetVa);
            edges.computeIfAbsent(key, k -> new EdgeEntry(brOffset, brVa, targetVa, reg.regName, inModule)).hitCount++;
            if (totalHits >= maxTotalHits) { truncated = true; stopped = true; backend.emu_stop(); }
        }

        JsonArray toSiteResolutionsJsonArray() {
            JsonArray arr = new JsonArray();
            for (SiteResolution sr : siteResolutions) arr.add(sr.toJson());
            return arr;
        }

        JsonArray toEdgesJsonArray() {
            JsonArray arr = new JsonArray();
            for (EdgeEntry e : edges.values()) {
                JsonObject obj = new JsonObject();
                obj.addProperty("br_offset", hex(e.brOffset));
                obj.addProperty("br_va", hex(e.brVa));
                if (e.inModule) obj.addProperty("target_offset", hex(e.targetVa - modBase));
                else obj.add("target_offset", JsonNull.INSTANCE);
                obj.addProperty("target_va", hex(e.targetVa));
                obj.addProperty("target_reg", e.targetReg);
                obj.addProperty("hit_count", e.hitCount);
                obj.addProperty("in_module", e.inModule);
                obj.addProperty("origin", "dynamic_trace");
                obj.addProperty("evidence", "observed");
                arr.add(obj);
            }
            return arr;
        }
    }

    // Zero-image-load micro-execution: action="snippet"
    private static final int SNIPPET_MIN_BYTES = 2, SNIPPET_MAX_BYTES = 16_384;
    private static final long SNIPPET_DEFAULT_BASE = 0x400000L, SNIPPET_DEFAULT_MAX_INSNS = 10_000L, SNIPPET_MAX_INSNS_CAP = 100_000L;
    private static final long SNIPPET_PAGE_SIZE = 0x1000L, SNIPPET_STACK_SIZE = 0x10000L, SNIPPET_HEAP_SIZE = 0x100000L;
    private static final long SNIPPET_SENTINEL_LR_64 = 0x7ffff0000L, SNIPPET_SENTINEL_LR_32 = 0x7fff0000L;

    private record SnippetOutBuf(int index, long addr, int size) {}

    private JsonObject executeSnippet(JsonObject spec, long startNs) {
        String codeHex = getString(spec, "code_hex", null);
        if (codeHex == null || codeHex.isBlank()) return errorResponse("invalid_request", "Missing required field: code_hex", startNs);
        byte[] codeBytes;
        try { codeBytes = hexToBytes(codeHex); }
        catch (IllegalArgumentException iae) { return errorResponse("invalid_request", "Invalid code_hex: " + iae.getMessage(), startNs); }
        if (codeBytes.length < SNIPPET_MIN_BYTES || codeBytes.length > SNIPPET_MAX_BYTES) {
            return errorResponse("invalid_request", "code_hex must be between " + SNIPPET_MIN_BYTES + " and " + SNIPPET_MAX_BYTES + " bytes", startNs);
        }
        String arch = getString(spec, "arch", "arm64").toLowerCase(Locale.ROOT);
        if ("arm32".equals(arch) && hasNonNull(spec, "thumb") && spec.get("thumb").getAsBoolean()) arch = "thumb";
        if (!"arm64".equals(arch) && !"arm32".equals(arch) && !"thumb".equals(arch)) {
            return errorResponse("invalid_request", "Unsupported snippet arch (expected arm64, arm32, or thumb): " + arch, startNs);
        }
        boolean isArm64 = "arm64".equals(arch), isThumb = "thumb".equals(arch);
        long baseAddress = SNIPPET_DEFAULT_BASE;
        long alignMask = isThumb ? 1L : 3L;
        if (hasNonNull(spec, "base_address")) {
            try { baseAddress = parseAddressOrLong(spec.get("base_address")); }
            catch (IllegalArgumentException iae) { return errorResponse("invalid_request", "Invalid base_address: " + iae.getMessage(), startNs); }
            if (baseAddress == 0L || (baseAddress & alignMask) != 0L) {
                return errorResponse("invalid_request",
                        "base_address must be non-zero and instruction-aligned (" + (isThumb ? "2" : "4") + "-byte aligned)",
                        startNs);
            }
        }
        JsonObject limits = spec.has("limits") && spec.get("limits").isJsonObject() ? spec.getAsJsonObject("limits") : new JsonObject();
        boolean hasSnippetMaxInstructions = hasNonNull(limits, "max_instructions");
        boolean hasSnippetMaxInsns = hasNonNull(limits, "max_insns");
        long rawSnippetMaxInsns;
        if (hasSnippetMaxInstructions && hasSnippetMaxInsns) {
            long v1 = getLong(limits, "max_instructions", SNIPPET_DEFAULT_MAX_INSNS);
            long v2 = getLong(limits, "max_insns", SNIPPET_DEFAULT_MAX_INSNS);
            if (v1 != v2) {
                return errorResponse("invalid_request", "Conflicting limits.max_instructions (" + v1 + ") and limits.max_insns (" + v2 + ")", startNs);
            }
            rawSnippetMaxInsns = v1;
        } else {
            rawSnippetMaxInsns = hasSnippetMaxInstructions
                    ? getLong(limits, "max_instructions", SNIPPET_DEFAULT_MAX_INSNS)
                    : getLong(limits, "max_insns", SNIPPET_DEFAULT_MAX_INSNS);
        }
        long maxInstructions = clamp(rawSnippetMaxInsns, 1L, SNIPPET_MAX_INSNS_CAP);
        long timeoutMs = clamp(getLong(limits, "timeout_ms", 5_000L), 500L, MAX_TIMEOUT_MS);

        com.github.unidbg.arm.backend.unicorn.Unicorn uc = null;
        try {
            new Unicorn2Factory(true);
            uc = new com.github.unidbg.arm.backend.unicorn.Unicorn(
                    isArm64 ? UnicornConst.UC_ARCH_ARM64 : UnicornConst.UC_ARCH_ARM,
                    isThumb ? UnicornConst.UC_MODE_THUMB : UnicornConst.UC_MODE_ARM);
            if (isArm64) { try { uc.reg_write(Arm64Const.UC_ARM64_REG_CPACR_EL1, 3L << 20); } catch (Throwable ignored) {} }

            Set<Long> mappedPages = new HashSet<>();
            long codePageBase = baseAddress & ~(SNIPPET_PAGE_SIZE - 1L);
            long codeSpanEnd = baseAddress + codeBytes.length;
            long codeMapEnd = (codeSpanEnd + SNIPPET_PAGE_SIZE - 1L) & -SNIPPET_PAGE_SIZE;
            if (codeMapEnd == codeSpanEnd) codeMapEnd += SNIPPET_PAGE_SIZE;
            long codeMapSize = codeMapEnd - codePageBase;
            int rx = UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC;
            int rw = UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE;
            int rwx = UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE | UnicornConst.UC_PROT_EXEC;
            snippetEnsureMapped(uc, mappedPages, codePageBase, codeMapSize, rx);
            uc.mem_write(baseAddress, codeBytes);
            long sentinelLr = isArm64 ? SNIPPET_SENTINEL_LR_64 : SNIPPET_SENTINEL_LR_32;
            snippetEnsureMapped(uc, mappedPages, sentinelLr, SNIPPET_PAGE_SIZE, rx);
            long stackBase = snippetChooseNonOverlapping(0x70000000L, 0x60000000L, codePageBase, codeMapSize, SNIPPET_STACK_SIZE);
            snippetEnsureMapped(uc, mappedPages, stackBase, SNIPPET_STACK_SIZE, rw);
            long sp = stackBase + SNIPPET_STACK_SIZE - 0x100L;
            long heapBase = snippetChooseNonOverlapping(0x50000000L, 0x58000000L, codePageBase, codeMapSize, SNIPPET_HEAP_SIZE);
            snippetEnsureMapped(uc, mappedPages, heapBase, SNIPPET_HEAP_SIZE, rw);
            if (isArm64) {
                long tlsBase = snippetChooseNonOverlapping(0x78000000L, 0x68000000L, codePageBase, codeMapSize, SNIPPET_PAGE_SIZE);
                snippetEnsureMapped(uc, mappedPages, tlsBase, SNIPPET_PAGE_SIZE, rw);
                byte[] canary = new byte[]{(byte) 0x00, (byte) 0xca, (byte) 0x9a, (byte) 0x3b, (byte) 0x55, (byte) 0xaa, (byte) 0x77, (byte) 0xde};
                uc.mem_write(tlsBase + 0x28L, canary);
                uc.reg_write(Arm64Const.UC_ARM64_REG_TPIDR_EL0, tlsBase);
            }

            uc.reg_write(isArm64 ? Arm64Const.UC_ARM64_REG_SP : ArmConst.UC_ARM_REG_SP, sp);
            uc.reg_write(isArm64 ? Arm64Const.UC_ARM64_REG_X30 : ArmConst.UC_ARM_REG_LR, sentinelLr);

            JsonArray memWrites = collectMemoryWrites(spec);
            for (int i = 0; i < memWrites.size(); i++) {
                JsonElement el = memWrites.get(i);
                if (el == null || !el.isJsonObject()) throw new IllegalArgumentException("memory_writes[" + i + "] must be a JSON object");
                JsonObject obj = el.getAsJsonObject();
                if (!hasNonNull(obj, "address")) throw new IllegalArgumentException("memory_writes[" + i + "] missing required field: address");
                long va = parseAddressOrLong(obj.get("address"));
                byte[] data = extractByteArg(obj);
                if (data.length == 0) throw new IllegalArgumentException("memory_writes[" + i + "] has no data");
                snippetEnsureMapped(uc, mappedPages, va, data.length, rwx);
                uc.mem_write(va, data);
            }

            JsonArray rawCallArgs = hasNonNull(spec, "call_args") && spec.get("call_args").isJsonArray()
                    ? spec.getAsJsonArray("call_args")
                    : (hasNonNull(spec, "args") && spec.get("args").isJsonArray() ? spec.getAsJsonArray("args") : null);
            List<SnippetOutBuf> outBufSpecs = new ArrayList<>();
            JsonArray materializedArgs = new JsonArray();
            if (rawCallArgs != null) {
                long[] heapCursor = {heapBase};
                long heapEnd = heapBase + SNIPPET_HEAP_SIZE;
                int regArgCount = isArm64 ? 8 : 4, wordSize = isArm64 ? 8 : 4;
                for (int i = 0; i < rawCallArgs.size(); i++) {
                    long argVal = snippetMaterializeArg(uc, rawCallArgs.get(i), i, isArm64, heapCursor, heapEnd, outBufSpecs, materializedArgs);
                    if (i < regArgCount) {
                        uc.reg_write(isArm64 ? ARM64_X_REGS[i] : ARM32_R_REGS[i], isArm64 ? argVal : (argVal & 0xFFFFFFFFL));
                    } else {
                        byte[] word = new byte[wordSize];
                        for (int b = 0; b < wordSize; b++) word[b] = (byte) ((argVal >>> (b * 8)) & 0xFFL);
                        uc.mem_write(sp + (long) (i - regArgCount) * wordSize, word);
                    }
                }
            }

            JsonObject preRegs = getPreStateRegisters(spec);
            if (preRegs != null) {
                for (Map.Entry<ResolvedReg, Long> w : resolveRegisterWrites(preRegs, !isArm64)) {
                    int rc = w.getKey().ucRegConst();
                    long rv = w.getValue();
                    if (isArm64 && (rc == Arm64Const.UC_ARM64_REG_TPIDR_EL0 || rc == Arm64Const.UC_ARM64_REG_TPIDRRO_EL0) && rv != 0L) {
                        snippetEnsureMapped(uc, mappedPages, rv, 0x100L, rw);
                    }
                    uc.reg_write(rc, rv);
                }
            }

            long codeEnd = baseAddress + codeBytes.length;
            AtomicLong insnsExecuted = new AtomicLong(0L);
            uc.hook_add_new((com.github.unidbg.arm.backend.unicorn.CodeHook) (u, address, size, user) -> {
                if (address == sentinelLr || address == codeEnd) { u.emu_stop(); return; }
                insnsExecuted.incrementAndGet();
            }, 1L, 0L, null);
            uc.emu_start(isThumb ? (baseAddress | 1L) : baseAddress, sentinelLr, timeoutMs * 1000L, maxInstructions);

            JsonObject regsOut = new JsonObject();
            long mask = isArm64 ? -1L : 0xFFFFFFFFL;
            int regCnt = isArm64 ? 8 : 4;
            for (int i = 0; i < regCnt; i++) {
                regsOut.addProperty((isArm64 ? "x" : "r") + i, hex(uc.reg_read(isArm64 ? ARM64_X_REGS[i] : ARM32_R_REGS[i]) & mask));
            }
            regsOut.addProperty("sp", hex(uc.reg_read(isArm64 ? Arm64Const.UC_ARM64_REG_SP : ArmConst.UC_ARM_REG_SP) & mask));
            regsOut.addProperty("lr", hex(uc.reg_read(isArm64 ? Arm64Const.UC_ARM64_REG_X30 : ArmConst.UC_ARM_REG_LR) & mask));
            regsOut.addProperty("pc", hex(uc.reg_read(isArm64 ? Arm64Const.UC_ARM64_REG_PC : ArmConst.UC_ARM_REG_PC) & mask));
            long retVal = uc.reg_read(isArm64 ? Arm64Const.UC_ARM64_REG_X0 : ArmConst.UC_ARM_REG_R0) & mask;

            JsonArray outBuffersJson = new JsonArray();
            for (SnippetOutBuf ob : outBufSpecs) {
                JsonObject obObj = new JsonObject();
                obObj.addProperty("index", ob.index());
                obObj.addProperty("addr", hex(ob.addr()));
                obObj.addProperty("size", ob.size());
                obObj.addProperty("hex", bytesToHex(uc.mem_read(ob.addr(), ob.size())));
                outBuffersJson.add(obObj);
            }

            JsonArray readMemJson = new JsonArray();
            if (hasNonNull(spec, "read_memory") && spec.get("read_memory").isJsonArray()) {
                JsonArray reqArr = spec.getAsJsonArray("read_memory");
                for (int i = 0; i < Math.min(reqArr.size(), MAX_READ_MEMORY_ENTRIES); i++) {
                    JsonElement el = reqArr.get(i);
                    JsonObject item = new JsonObject();
                    if (el == null || !el.isJsonObject()) {
                        item.addProperty("status", "error");
                        item.addProperty("error", "read_memory[" + i + "] must be a JSON object");
                    } else {
                        JsonObject req = el.getAsJsonObject();
                        try {
                            long va = parseAddressOrLong(req.get("address"));
                            int sz = (int) clamp(parseAddressOrLong(hasNonNull(req, "size") ? req.get("size") : req.get("length")), 1L, MAX_READ_MEMORY_BYTES);
                            item.addProperty("address", hex(va));
                            item.addProperty("size", sz);
                            byte[] data = uc.mem_read(va, sz);
                            item.addProperty("status", "ok");
                            item.addProperty("data_hex", bytesToHex(data));
                            item.addProperty("data_b64", Base64.getEncoder().encodeToString(data));
                        } catch (Throwable rmErr) {
                            item.addProperty("status", "error");
                            item.addProperty("error", safeMsg(rmErr));
                        }
                    }
                    readMemJson.add(item);
                }
            }

            JsonObject resp = new JsonObject();
            resp.addProperty("ok", true);
            resp.addProperty("status", "ok");
            resp.addProperty("action", "snippet");
            resp.addProperty("arch", arch);
            resp.addProperty("base_address", hex(baseAddress));
            resp.addProperty("instructions_executed", insnsExecuted.get());
            resp.addProperty("ret_hex", hex(retVal));
            resp.add("registers_out", regsOut);
            resp.add("out_buffers", outBuffersJson);
            resp.add("read_memory", readMemJson);
            resp.add("materialized_args", materializedArgs);
            resp.addProperty("duration_ms", elapsedMs(startNs));
            return resp;
        } catch (IllegalArgumentException iae) {
            return errorResponse("invalid_request", safeMsg(iae), startNs);
        } catch (IllegalStateException ise) {
            JsonObject err = errorResponse("infra_fault", "Internal platform error: " + safeMsg(ise), startNs);
            err.addProperty("infra_fault", true);
            return err;
        } catch (Throwable t) {
            return errorResponse("sample_fault", "Snippet execution failed: " + safeMsg(t), startNs);
        } finally {
            if (uc != null) { try { uc.closeAll(); } catch (Throwable ignored) {} }
        }
    }

    private static long snippetChooseNonOverlapping(long preferred, long fallback, long otherBase, long otherSize, long thisSize) {
        return (Long.compareUnsigned(preferred, otherBase + otherSize) < 0
                && Long.compareUnsigned(otherBase, preferred + thisSize) < 0) ? fallback : preferred;
    }

    private static void snippetEnsureMapped(com.github.unidbg.arm.backend.unicorn.Unicorn uc, Set<Long> mappedPages, long startVa, long length, int perms) {
        if (length <= 0L) return;
        long startPage = startVa & -SNIPPET_PAGE_SIZE;
        long endPage = (startVa + length + SNIPPET_PAGE_SIZE - 1L) & -SNIPPET_PAGE_SIZE;
        for (long page = startPage; Long.compareUnsigned(page, endPage) < 0; page += SNIPPET_PAGE_SIZE) {
            if (mappedPages.add(page)) {
                uc.mem_map(page, SNIPPET_PAGE_SIZE, perms);
            } else if ((perms & (UnicornConst.UC_PROT_WRITE | UnicornConst.UC_PROT_EXEC)) != 0) {
                try { uc.mem_protect(page, SNIPPET_PAGE_SIZE, perms | UnicornConst.UC_PROT_READ); } catch (Throwable ignored) {}
            }
        }
    }

    private static long snippetHeapAlloc(long[] cursor, long heapEnd, int size) {
        int aligned = Math.max(16, (size + 15) & ~15);
        long ptr = cursor[0];
        if (ptr + aligned > heapEnd) throw new IllegalArgumentException("Snippet call_args scratch heap exhausted (max 1MB)");
        cursor[0] = ptr + aligned;
        return ptr;
    }

    private static long snippetAllocCstr(com.github.unidbg.arm.backend.unicorn.Unicorn uc, long[] cursor, long heapEnd, String s, String type, JsonObject mat) {
        byte[] raw = s.getBytes(StandardCharsets.UTF_8);
        byte[] cstr = Arrays.copyOf(raw, raw.length + 1);
        long ptr = snippetHeapAlloc(cursor, heapEnd, cstr.length);
        uc.mem_write(ptr, cstr);
        mat.addProperty("type", type);
        mat.addProperty("addr", hex(ptr));
        mat.addProperty("size", cstr.length);
        return ptr;
    }

    private static long snippetMaterializeArg(
            com.github.unidbg.arm.backend.unicorn.Unicorn uc, JsonElement el, int index, boolean isArm64,
            long[] heapCursor, long heapEnd, List<SnippetOutBuf> outBufSpecs, JsonArray materialized) {
        JsonObject mat = new JsonObject();
        mat.addProperty("index", index);
        long result;
        if (el == null || el.isJsonNull()) {
            mat.addProperty("type", "null"); mat.addProperty("value", "0x0");
            result = 0L;
        } else if (el.isJsonPrimitive()) {
            JsonPrimitive prim = el.getAsJsonPrimitive();
            if (prim.isBoolean()) {
                result = prim.getAsBoolean() ? 1L : 0L;
                mat.addProperty("type", "int"); mat.addProperty("value", hex(result));
            } else if (prim.isNumber()) {
                result = parseJsonIntegral(prim);
                mat.addProperty("type", isArm64 ? "long" : "int"); mat.addProperty("value", hex(result));
            } else {
                result = snippetAllocCstr(uc, heapCursor, heapEnd, prim.getAsString(), "cstr", mat);
            }
        } else if (el.isJsonObject()) {
            JsonObject obj = el.getAsJsonObject();
            String type = getString(obj, "type", "").toLowerCase(Locale.ROOT);
            result = switch (type) {
                case "null" -> { mat.addProperty("type", "null"); mat.addProperty("value", "0x0"); yield 0L; }
                case "int", "int32", "long", "int64", "ptr" -> {
                    long v = hasNonNull(obj, "value") ? parseAddressOrLong(obj.get("value")) : 0L;
                    mat.addProperty("type", type); mat.addProperty("value", hex(v));
                    yield v;
                }
                case "str", "cstr", "cstring" -> snippetAllocCstr(uc, heapCursor, heapEnd, getString(obj, "value", ""), type, mat);
                case "buffer", "bytes", "hex", "base64" -> {
                    byte[] data = extractByteArg(obj);
                    long ptr = snippetHeapAlloc(heapCursor, heapEnd, Math.max(1, data.length));
                    if (data.length > 0) uc.mem_write(ptr, data);
                    mat.addProperty("type", type); mat.addProperty("addr", hex(ptr)); mat.addProperty("size", data.length);
                    yield ptr;
                }
                case "out_buf" -> {
                    byte[] prefill = extractByteArg(obj);
                    int size = hasNonNull(obj, "size") ? (int) parseAddressOrLong(obj.get("size")) : prefill.length;
                    if (size <= 0 || size > MAX_OUT_BUF_BYTES) throw new IllegalArgumentException("out_buf.size must be 1.." + MAX_OUT_BUF_BYTES);
                    if (prefill.length > size) size = prefill.length;
                    long ptr = snippetHeapAlloc(heapCursor, heapEnd, size);
                    byte[] init = new byte[size];
                    if (prefill.length > 0) System.arraycopy(prefill, 0, init, 0, prefill.length);
                    uc.mem_write(ptr, init);
                    outBufSpecs.add(new SnippetOutBuf(index, ptr, size));
                    mat.addProperty("type", "out_buf"); mat.addProperty("addr", hex(ptr)); mat.addProperty("size", size);
                    yield ptr;
                }
                default -> throw new IllegalArgumentException("Unsupported snippet arg type: " + type);
            };
        } else {
            throw new IllegalArgumentException("Unsupported snippet call_args element at index " + index);
        }
        materialized.add(mat);
        return result;
    }
}
