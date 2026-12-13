package com.ghidramcp.unidbg;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.LongJumpException;
import com.github.unidbg.Module;
import com.github.unidbg.StopEmulatorException;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.ArmSvc;
import com.github.unidbg.debugger.DebugRunnable;
import com.github.unidbg.debugger.Debugger;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.hook.HookListener;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.BlockHook;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.EventMemHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.ios.DarwinARM64Emulator;
import com.github.unidbg.ios.DarwinARMEmulator;
import com.github.unidbg.ios.DarwinEmulatorBuilder;
import com.github.unidbg.ios.DarwinResolver;
import com.github.unidbg.ios.MachOModule;
import com.github.unidbg.linux.ARM32SyscallHandler;
import com.github.unidbg.linux.ARM64SyscallHandler;
import com.github.unidbg.linux.LinuxModule;
import com.github.unidbg.linux.android.AndroidARM64Emulator;
import com.github.unidbg.linux.android.AndroidARMEmulator;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.unix.UnixSyscallHandler;
import com.github.unidbg.linux.android.dvm.BaseVM;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.linux.android.dvm.array.IntArray;
import com.github.unidbg.linux.android.dvm.jni.ProxyDvmObject;
import com.github.unidbg.memory.MemRegion;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.InitFunction;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;
import unicorn.Arm64Const;
import unicorn.ArmConst;
import unicorn.UnicornConst;

import java.io.File;
import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Universal data-driven unidbg execution harness supporting Android (.so) and iOS (Mach-O)
 * targets without per-sample Java code generation.
 */
public class UniversalHarness {

    private static final long DEFAULT_TIMEOUT_MS = 25_000L;
    private static final long MAX_TIMEOUT_MS = 120_000L;
    private static final long DEFAULT_INIT_MAX_INSNS = 15_000_000L;
    private static final long HALT_GRACE_MS = 2_500L;
    private static final int DEFAULT_MAX_DUMP_MB = 32;
    private static final int MAX_DUMP_MB_CAP = 128;
    private static final int DEFAULT_MAX_TRACE_ENTRIES = 2_048;
    private static final int MAX_TRACE_ENTRIES_CAP = 16_384;
    private static final int MAX_READ_MEMORY_ENTRIES = 16;
    private static final int MAX_READ_MEMORY_BYTES = 64 * 1024;
    private static final int MAX_EXTRACTED_STRINGS = 200;
    private static final int MAX_DIRTY_REGIONS = 128;
    private static final int DIRTY_PAGE_SIZE = 4096;
    private static final int HALT_EXIT_CODE = 70;
    private static final int MAX_OUT_BUF_BYTES = 1024 * 1024;
    private static final int MAX_TOTAL_NATIVE_ARG_BYTES = 4 * 1024 * 1024;
    private static final int MAX_BATCH_ARGS = 256;
    private static final int MAX_SETUP_CALLS = 64;
    private static final int MAX_ARRAY_NESTING_DEPTH = 16;
    private static final int MAX_INDIRECT_BRANCH_SITES = 256;
    private static final int DEFAULT_MAX_HITS_PER_SITE = 64;
    private static final int MAX_HITS_PER_SITE_CAP = 256;
    private static final int DEFAULT_MAX_TOTAL_HITS = 4_096;
    private static final int MAX_TOTAL_HITS_CAP = 65_536;
    private static final int MAX_INLINE_DIRTY_BYTES_DEFAULT = 64 * 1024;
    private static final int MAX_INLINE_DIRTY_BYTES_HARD_CAP = 256 * 1024;
    private static final int MAX_DUMP_HEX_BYTES = 4096;
    private static final String DEFAULT_FILES_ROOT = "/files";

    private static final int[] ARM64_X_REGS = {
            Arm64Const.UC_ARM64_REG_X0, Arm64Const.UC_ARM64_REG_X1, Arm64Const.UC_ARM64_REG_X2,
            Arm64Const.UC_ARM64_REG_X3, Arm64Const.UC_ARM64_REG_X4, Arm64Const.UC_ARM64_REG_X5,
            Arm64Const.UC_ARM64_REG_X6, Arm64Const.UC_ARM64_REG_X7, Arm64Const.UC_ARM64_REG_X8,
            Arm64Const.UC_ARM64_REG_X9, Arm64Const.UC_ARM64_REG_X10, Arm64Const.UC_ARM64_REG_X11,
            Arm64Const.UC_ARM64_REG_X12, Arm64Const.UC_ARM64_REG_X13, Arm64Const.UC_ARM64_REG_X14,
            Arm64Const.UC_ARM64_REG_X15, Arm64Const.UC_ARM64_REG_X16, Arm64Const.UC_ARM64_REG_X17,
            Arm64Const.UC_ARM64_REG_X18, Arm64Const.UC_ARM64_REG_X19, Arm64Const.UC_ARM64_REG_X20,
            Arm64Const.UC_ARM64_REG_X21, Arm64Const.UC_ARM64_REG_X22, Arm64Const.UC_ARM64_REG_X23,
            Arm64Const.UC_ARM64_REG_X24, Arm64Const.UC_ARM64_REG_X25, Arm64Const.UC_ARM64_REG_X26,
            Arm64Const.UC_ARM64_REG_X27, Arm64Const.UC_ARM64_REG_X28, Arm64Const.UC_ARM64_REG_X29,
            Arm64Const.UC_ARM64_REG_X30
    };

    private static final int[] ARM32_R_REGS = {
            ArmConst.UC_ARM_REG_R0, ArmConst.UC_ARM_REG_R1, ArmConst.UC_ARM_REG_R2,
            ArmConst.UC_ARM_REG_R3, ArmConst.UC_ARM_REG_R4, ArmConst.UC_ARM_REG_R5,
            ArmConst.UC_ARM_REG_R6, ArmConst.UC_ARM_REG_R7, ArmConst.UC_ARM_REG_R8,
            ArmConst.UC_ARM_REG_R9, ArmConst.UC_ARM_REG_R10, ArmConst.UC_ARM_REG_R11,
            ArmConst.UC_ARM_REG_R12, ArmConst.UC_ARM_REG_SP, ArmConst.UC_ARM_REG_LR,
            ArmConst.UC_ARM_REG_PC
    };

    private static final Map<String, Map<String, String>> DEVICE_PROFILES = buildDeviceProfiles();

    private final ScheduledExecutorService watchdogExecutor = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "unidbg-watchdog");
        t.setDaemon(true);
        return t;
    });

    private static Map<String, Map<String, String>> buildDeviceProfiles() {
        Map<String, Map<String, String>> profiles = new HashMap<>();

        Map<String, String> pixel7 = new LinkedHashMap<>();
        pixel7.put("profile", "pixel7_a13");
        pixel7.put("platform", "android");
        pixel7.put("model", "Pixel 7");
        pixel7.put("brand", "google");
        pixel7.put("manufacturer", "Google");
        pixel7.put("device", "panther");
        pixel7.put("product", "panther");
        pixel7.put("board", "panther");
        pixel7.put("hardware", "panther");
        pixel7.put("sdk_int", "33");
        pixel7.put("release", "13");
        pixel7.put("abi", "arm64-v8a");
        pixel7.put("fingerprint", "google/panther/panther:13/TQ3A.230901.001/10750268:user/release-keys");
        pixel7.put("android_id", "9774d56d682e549c");
        pixel7.put("process_name", "com.ghidramcp.target");
        profiles.put("pixel7_a13", Collections.unmodifiableMap(pixel7));

        Map<String, String> generic10 = new LinkedHashMap<>();
        generic10.put("profile", "generic_a10");
        generic10.put("platform", "android");
        generic10.put("model", "AOSP on ARM64");
        generic10.put("brand", "Android");
        generic10.put("manufacturer", "Google");
        generic10.put("device", "generic_arm64");
        generic10.put("product", "aosp_arm64");
        generic10.put("board", "goldfish_arm64");
        generic10.put("hardware", "ranchu");
        generic10.put("sdk_int", "29");
        generic10.put("release", "10");
        generic10.put("abi", "arm64-v8a");
        generic10.put("fingerprint", "Android/aosp_arm64/generic_arm64:10/QP1A.190711.020/eng:userdebug/test-keys");
        generic10.put("android_id", "0123456789abcdef");
        generic10.put("process_name", "com.ghidramcp.target");
        profiles.put("generic_a10", Collections.unmodifiableMap(generic10));

        Map<String, String> iosDefault = new LinkedHashMap<>();
        iosDefault.put("profile", "ios_default");
        iosDefault.put("platform", "ios");
        iosDefault.put("model", "iPhone15,2");
        iosDefault.put("brand", "Apple");
        iosDefault.put("manufacturer", "Apple");
        iosDefault.put("device", "D73AP");
        iosDefault.put("os_version", "17.0");
        iosDefault.put("abi", "arm64");
        iosDefault.put("process_name", "com.ghidramcp.target");
        profiles.put("ios_default", Collections.unmodifiableMap(iosDefault));

        return Collections.unmodifiableMap(profiles);
    }

    public void shutdown() {
        watchdogExecutor.shutdownNow();
    }

    public JsonObject execute(JsonObject spec) {
        return reorderResponseHeaderFirst(executeInternal(spec));
    }

    private JsonObject executeInternal(JsonObject spec) {
        long startNs = System.nanoTime();

        String preAction = getString(spec, "action", "unpack").toLowerCase(Locale.ROOT);
        if ("snippet".equals(preAction)) {
            return executeSnippet(spec, startNs);
        }

        String target = getString(spec, "target", null);
        if (target == null || target.isBlank()) {
            return errorResponse("invalid_request", "Missing required field: target", startNs);
        }

        Path filesRoot = resolveCanonicalRoot();
        File targetFile;
        try {
            Path canonicalTarget = validatePathWithinRoot(target, filesRoot, "target");
            targetFile = canonicalTarget.toFile();
        } catch (SecurityException se) {
            return errorResponse("sample_fault", se.getMessage(), startNs);
        } catch (IllegalArgumentException iae) {
            return errorResponse("invalid_request", iae.getMessage(), startNs);
        }

        if (!targetFile.isFile() || !targetFile.canRead()) {
            return errorResponse("invalid_request", "Target binary not found or unreadable: " + target, startNs);
        }

        String apkPath = getString(spec, "apk_path", null);
        File apkFile = null;
        if (apkPath != null && !apkPath.isBlank()) {
            try {
                Path canonicalApk = validatePathWithinRoot(apkPath, filesRoot, "apk_path");
                apkFile = canonicalApk.toFile();
            } catch (SecurityException se) {
                return errorResponse("sample_fault", se.getMessage(), startNs);
            } catch (IllegalArgumentException iae) {
                return errorResponse("invalid_request", iae.getMessage(), startNs);
            }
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
        String requestedProfile = getString(spec, "profile", null);
        String profileName;
        if (requestedProfile == null || requestedProfile.isBlank()) {
            profileName = defaultProfile;
        } else if (DEVICE_PROFILES.containsKey(requestedProfile)) {
            Map<String, String> candidate = DEVICE_PROFILES.get(requestedProfile);
            // Do not silently apply an Android profile to iOS if default fallback was passed
            if ("ios".equals(platform) && "android".equals(candidate.get("platform"))
                    && "pixel7_a13".equals(requestedProfile)) {
                profileName = "ios_default";
            } else {
                profileName = requestedProfile;
            }
        } else {
            profileName = defaultProfile;
        }
        Map<String, String> profileVars = DEVICE_PROFILES.get(profileName);

        String action = getString(spec, "action", "unpack").toLowerCase(Locale.ROOT);
        String entry = getString(spec, "entry", null);
        boolean autoStub = !spec.has("auto_stub") || spec.get("auto_stub").getAsBoolean();
        String outboxDir = getString(spec, "outbox_dir",
                System.getenv().getOrDefault("UNIDBG_OUTBOX_DIR", "/outbox"));

        JsonObject limits = spec.has("limits") && spec.get("limits").isJsonObject()
                ? spec.getAsJsonObject("limits")
                : new JsonObject();
        long timeoutMs = clamp(getLong(limits, "timeout_ms", DEFAULT_TIMEOUT_MS), 500L, MAX_TIMEOUT_MS);
        long maxInsns = Math.max(0L, getLong(limits, "max_insns", 0L));
        boolean explicitInitMaxInsns = hasNonNull(limits, "init_max_insns");
        long initMaxInsns = explicitInitMaxInsns
                ? Math.max(0L, getLong(limits, "init_max_insns", DEFAULT_INIT_MAX_INSNS))
                : DEFAULT_INIT_MAX_INSNS;
        int maxDumpMb = (int) clamp(getLong(limits, "max_dump_mb", DEFAULT_MAX_DUMP_MB), 1L, MAX_DUMP_MB_CAP);

        Map<String, JsonElement> rules = extractRules(spec);

        String requestedBackend = getString(spec, "backend", "auto").toLowerCase(Locale.ROOT);
        if (!"auto".equals(requestedBackend) && !"dynarmic".equals(requestedBackend)
                && !"unicorn2".equals(requestedBackend)) {
            return errorResponse("invalid_request",
                    "Unsupported backend (expected auto, dynarmic, or unicorn2): " + requestedBackend, startNs);
        }

        boolean needsCodeHooks = hasNativeHooks(spec);
        try {
            needsCodeHooks = needsCodeHooks || getPreStateRegisters(spec) != null;
        } catch (IllegalArgumentException iae) {
            return errorResponse("invalid_request", iae.getMessage(), startNs);
        }
        boolean needsUnicorn = "unicorn2".equals(requestedBackend)
                || "trace".equals(action)
                || "resolve_indirect".equals(action)
                || maxInsns > 0
                || (explicitInitMaxInsns && initMaxInsns > 0)
                || needsCodeHooks;
        if (needsCodeHooks && "dynarmic".equals(requestedBackend)) {
            return errorResponse("invalid_request",
                    "native_hooks / pre_state.registers require code hooks; use backend=auto or unicorn2", startNs);
        }
        String backendChoice = needsUnicorn ? "unicorn2" : "dynarmic";
        boolean allowAutoFallback = "auto".equals(requestedBackend) && !needsUnicorn;

        try {
            return runWithBackend(
                    spec, targetFile, arch, platform, profileName, profileVars, apkFile, action,
                    entry, rules, autoStub, outboxDir, timeoutMs, maxInsns, initMaxInsns,
                    explicitInitMaxInsns, maxDumpMb, backendChoice, startNs
            );
        } catch (UnsatisfiedLinkError | NoClassDefFoundError | BackendException e) {
            // If Dynarmic fails to initialize or execute under backend="auto", retry once on Unicorn2
            if (allowAutoFallback && "dynarmic".equals(backendChoice)) {
                JsonObject fallbackResp = runWithBackend(
                        spec, targetFile, arch, platform, profileName, profileVars, apkFile, action,
                        entry, rules, autoStub, outboxDir, timeoutMs, maxInsns, initMaxInsns,
                        explicitInitMaxInsns, maxDumpMb, "unicorn2", startNs
                );
                fallbackResp.addProperty("degraded", true);
                fallbackResp.addProperty("degraded_reason", "backend_fallback_dynarmic_to_unicorn2");
                JsonObject fb = new JsonObject();
                fb.addProperty("from", "dynarmic");
                fb.addProperty("to", "unicorn2");
                fb.addProperty("reason", e.getClass().getSimpleName());
                fallbackResp.add("backend_fallback", fb);
                return fallbackResp;
            }
            return errorResponse("sample_fault", "Backend execution failed: " + safeMsg(e), startNs);
        } catch (Throwable t) {
            return errorResponse("sample_fault", "Unhandled emulation error: " + safeMsg(t), startNs);
        }
    }

    private JsonObject runWithBackend(
            JsonObject spec,
            File targetFile,
            String arch,
            String platform,
            String profileName,
            Map<String, String> profileVars,
            File apkFile,
            String action,
            String entry,
            Map<String, JsonElement> rules,
            boolean autoStub,
            String outboxDir,
            long timeoutMs,
            long maxInsns,
            long initMaxInsns,
            boolean explicitInitMaxInsns,
            int maxDumpMb,
            String backendChoice,
            long startNs
    ) {
        JsonObject response = new JsonObject();
        response.addProperty("action", action);
        response.addProperty("arch", arch);
        response.addProperty("platform", platform);
        response.addProperty("profile", profileName);
        response.addProperty("backend", backendChoice);

        AtomicBoolean finished = new AtomicBoolean(false);
        AtomicBoolean timedOut = new AtomicBoolean(false);
        AtomicBoolean insnLimitHit = new AtomicBoolean(false);
        AtomicBoolean standardTraceTruncated = new AtomicBoolean(false);
        boolean hasInsnCounting = false;
        List<JsonObject> traceEntries = new ArrayList<>();
        String traceMode = getString(spec, "trace_mode", "instructions").toLowerCase(Locale.ROOT);
        boolean isIndirectBranchMode = "resolve_indirect".equals(action)
                || ("trace".equals(action) && "indirect_branches".equals(traceMode));
        boolean isStandardTrace = "trace".equals(action) && !isIndirectBranchMode;
        JsonObject limitsObj = spec.has("limits") && spec.get("limits").isJsonObject()
                ? spec.getAsJsonObject("limits")
                : null;
        int maxTraceEntries = (int) clamp(
                getLongWithFallback(limitsObj, spec, "max_trace_entries", DEFAULT_MAX_TRACE_ENTRIES),
                1L,
                MAX_TRACE_ENTRIES_CAP
        );
        boolean traceIncludeInit = hasNonNull(spec, "trace_include_init")
                && spec.get("trace_include_init").getAsBoolean();
        boolean hasTargetEntry = "call".equals(action)
                || "batch_oracle".equals(action)
                || isStandardTrace
                || (entry != null && !entry.isBlank());
        boolean resetCounterAtEntry = hasTargetEntry && !(isStandardTrace && traceIncludeInit);
        InsnBudgetTracker budgetTracker = new InsnBudgetTracker(
                initMaxInsns, maxInsns, explicitInitMaxInsns, hasTargetEntry,
                isStandardTrace && traceIncludeInit, insnLimitHit
        );
        AtomicLong insnCounter = budgetTracker.insnCounter;
        boolean captureDirty = hasNonNull(spec, "capture_dirty")
                && spec.get("capture_dirty").getAsBoolean();
        boolean captureDirtyForAction = captureDirty
                && ("call".equals(action) || "batch_oracle".equals(action) || "trace".equals(action));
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
            BackendFactory factory = "unicorn2".equals(backendChoice)
                    ? new Unicorn2Factory(true)
                    : new DynarmicFactory(true);

            emulator = buildEmulator(platform, arch, profileVars, factory, faultCapture);
            final Emulator<?> emuRef = emulator;
            String actualBackend = detectActualBackend(emulator.getBackend());
            response.addProperty("actual_backend", actualBackend);

            // Install fault hook for structured fault telemetry AND per-call fault detection on every backend
            // (unidbg swallows faults into a silent -1 return otherwise).
            installFaultHook(emulator, faultCapture);

            // Watchdog timer: emu_stop() at timeout_ms, Runtime.halt(70) after grace period
            watchdogFuture = watchdogExecutor.schedule(() -> {
                if (finished.get()) {
                    return;
                }
                timedOut.set(true);
                try {
                    emuRef.getBackend().emu_stop();
                } catch (Throwable ignored) {
                }
                ScheduledFuture<?> hf = watchdogExecutor.schedule(() -> {
                    if (!finished.get()) {
                        Runtime.getRuntime().halt(HALT_EXIT_CODE);
                    }
                }, HALT_GRACE_MS, TimeUnit.MILLISECONDS);
                haltFutureRef.set(hf);
                if (finished.get()) {
                    hf.cancel(false);
                }
            }, timeoutMs, TimeUnit.MILLISECONDS);

            Memory memory = emulator.getMemory();
            DalvikModule dm = null;

            // Disable automatic init function execution so pre_init baseline snapshot is exact
            memory.setCallInitFunction(false);

            // deterministic_env: redirect entropy / wall-clock imports at symbol-resolution time (all backends)
            detEnv = parseDeterministicEnv(spec);
            if (detEnv != null) {
                detEnv.installImportListener(emulator, memory);
            }

            List<Module> siblingModules = new ArrayList<>();
            JsonArray siblingStatus = null;

            if ("android".equals(platform)) {
                AndroidEmulator androidEmu = (AndroidEmulator) emulator;
                int sdkInt = parseIntOrDefault(profileVars.get("sdk_int"), 33);
                memory.setLibraryResolver(new AndroidResolver(sdkInt >= 23 ? 23 : 19));

                if (apkFile != null && apkFile.isFile()) {
                    vm = androidEmu.createDalvikVM(apkFile);
                } else {
                    vm = androidEmu.createDalvikVM();
                }
                vm.setVerbose(false);

                Map<String, String> apkFields = extractApkFields(vm, apkFile);
                ruleJni = new RuleJni(rules, profileVars, apkFields, autoStub);
                faultCapture.ruleJni = ruleJni;
                vm.setJni(ruleJni);

                siblingStatus = loadSiblingLibs(spec, emulator, siblingModules);
                dm = vm.loadLibrary(targetFile, false);
                module = dm.getModule();
            } else {
                memory.setLibraryResolver(new DarwinResolver());
                siblingStatus = loadSiblingLibs(spec, emulator, siblingModules);
                module = emulator.loadLibrary(targetFile, false);
            }
            faultCapture.module = module;
            if (siblingStatus != null) {
                response.add("sibling_libs", siblingStatus);
            }

            if (detEnv != null) {
                // Patch exported definitions in every loaded module before any guest code (init) runs
                detEnv.patchExports(emulator, memory.getLoadedModules(),
                        "unicorn2".equals(actualBackend) || "unicorn".equals(actualBackend));
                response.add("deterministic_env_applied", detEnv.toJson());
            }

            executionPhase = "pre_init";
            response.addProperty("module_base", String.format("0x%x", module.base));
            response.add("segments", extractSegments(module));

            boolean needsModuleSnapshot = "unpack".equals(action) || "dump".equals(action);
            int maxDumpBytes = maxDumpMb * 1024 * 1024;
            int snapshotLen = needsModuleSnapshot ? (int) Math.min(Math.max(0L, module.size), maxDumpBytes) : 0;
            byte[] beforeSnapshot = needsModuleSnapshot
                    ? safeReadMemoryPages(emulator.getBackend(), module, module.base, snapshotLen)
                    : new byte[0];

            // Install Unicorn2 code/block hooks:
            // - For resolve_indirect / trace_mode="indirect_branches", NEVER register a module-wide
            //   UC_HOOK_CODE; instead install single-instruction CodeHook(va, va) strictly at requested br_offsets,
            //   plus a lightweight BlockHook for honest insns_executed counting.
            // - For standard trace, defer CodeHook installation until AFTER init + JNI_OnLoad + setup_calls
            //   unless trace_include_init=true, so init instructions do not exhaust the trace buffer.
            // - For other actions on unicorn2 without max_insns, attach a lightweight BlockHook for insns_executed.
            String jobAddressSpace = getAddressSpace(spec);
            long jobGhidraImageBase = getGhidraImageBase(spec);
            boolean isUnicorn = "unicorn2".equals(actualBackend) || "unicorn".equals(actualBackend);
            AtomicReference<UnHook> preInitInsnHookRef = new AtomicReference<>(null);
            if (isIndirectBranchMode) {
                indirectCollector = installIndirectBranchHooks(
                        spec, limitsObj, emulator.getBackend(), module, arch, platform
                );
                if ("resolve_indirect".equals(action) && indirectCollector.sitesHooked == 0) {
                    executionPhase = "pre_init_aborted";
                    response.addProperty("execution_phase", executionPhase);
                    attachIndirectBranchTelemetry(response, indirectCollector);
                    response.addProperty("insns_executed", 0L);
                    response.addProperty("duration_ms", elapsedMs(startNs));
                    response.addProperty("ok", false);
                    response.addProperty("status", "no_sites_hooked");
                    response.addProperty(
                            "error",
                            "No indirect branch sites could be hooked; aborted before init/entry. Inspect site_resolutions."
                    );
                    return response;
                }
                if (isUnicorn) {
                    installBlockInsnCounterHook(
                            emulator.getBackend(), module, arch, budgetTracker, null
                    );
                    hasInsnCounting = true;
                }
            } else if (isUnicorn && isStandardTrace && traceIncludeInit) {
                installStandardTraceHook(
                        emulator, module, budgetTracker, traceEntries, maxTraceEntries,
                        standardTraceTruncated, true, null
                );
                hasInsnCounting = true;
            } else if (isUnicorn && isStandardTrace) {
                installBlockInsnCounterHook(
                        emulator.getBackend(), module, arch, budgetTracker, preInitInsnHookRef
                );
                hasInsnCounting = true;
            } else if (isUnicorn) {
                installBlockInsnCounterHook(
                        emulator.getBackend(), module, arch, budgetTracker, null
                );
                hasInsnCounting = true;
            }

            // Run initializers and JNI_OnLoad (for Android) or __mod_init_func (for iOS)
            if ("android".equals(platform) && dm != null) {
                executionPhase = "init_array";
                faultCapture.currentPhase = executionPhase;
                runAndroidInitFunctions(emulator, module, siblingModules, timedOut, insnLimitHit, faultCapture);
                if (faultCapture.missingJniException != null) {
                    throw faultCapture.missingJniException;
                }
                if (faultCapture.hasJniFault()) {
                    return buildJniFaultResponse(
                            response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime,
                            faultCapture, budgetTracker, hasInsnCounting, executionPhase,
                            "JNI fault during .init_array: " + faultCapture.jniFaultReason, startNs
                    );
                }
                executionPhase = "post_init";
                faultCapture.currentPhase = executionPhase;

                if (!timedOut.get() && !insnLimitHit.get()
                        && (indirectCollector == null || !indirectCollector.isStopped())) {
                    Symbol jniOnLoadSym = module.findSymbolByName("JNI_OnLoad", false);
                    if (jniOnLoadSym == null) {
                        response.addProperty("jni_onload_status", "not_exported");
                    } else {
                        executionPhase = "jni_onload";
                        faultCapture.currentPhase = executionPhase;
                        try {
                            dm.callJNI_OnLoad(emulator);
                            if (faultCapture.missingJniException != null) {
                                throw faultCapture.missingJniException;
                            }
                            if (timedOut.get() || insnLimitHit.get()) {
                                response.addProperty("jni_onload_status",
                                        timedOut.get() ? "timeout" : "init_insn_limit");
                            } else if (faultCapture.hasJniFault()) {
                                response.addProperty("jni_onload_status", "jni_fault");
                                response.addProperty("jni_onload_error", faultCapture.jniFaultReason);
                                return buildJniFaultResponse(
                                        response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime,
                                        faultCapture, budgetTracker, hasInsnCounting, executionPhase,
                                        "JNI fault during JNI_OnLoad: " + faultCapture.jniFaultReason, startNs
                                );
                            } else {
                                response.addProperty("jni_onload_status", "ok");
                                executionPhase = "post_jni_onload";
                                faultCapture.currentPhase = executionPhase;
                            }
                        } catch (UnsupportedOperationException e) {
                            // Propagate missing JNI cleanly when autoStub=false
                            throw e;
                        } catch (BackendException be) {
                            if (timedOut.get() || insnLimitHit.get()) {
                                response.addProperty("jni_onload_status",
                                        timedOut.get() ? "timeout" : "init_insn_limit");
                            } else if (faultCapture.hasJniFault() || isJniThrowable(be)) {
                                if (!faultCapture.hasJniFault()) {
                                    faultCapture.recordJniFault(emulator, be, 2, 0);
                                }
                                response.addProperty("jni_onload_status", "jni_fault");
                                response.addProperty("jni_onload_error", faultCapture.jniFaultReason);
                                return buildJniFaultResponse(
                                        response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime,
                                        faultCapture, budgetTracker, hasInsnCounting, executionPhase,
                                        "JNI fault during JNI_OnLoad: " + faultCapture.jniFaultReason, startNs
                                );
                            } else {
                                response.addProperty("jni_onload_status", "error");
                                response.addProperty("jni_onload_error", safeMsg(be));
                                if ("unicorn2".equals(actualBackend) || "unicorn".equals(actualBackend)) {
                                    throw be;
                                }
                            }
                        } catch (Throwable jniErr) {
                            if (timedOut.get() || insnLimitHit.get()) {
                                response.addProperty("jni_onload_status",
                                        timedOut.get() ? "timeout" : "init_insn_limit");
                            } else if (faultCapture.hasJniFault() || isJniThrowable(jniErr)) {
                                if (!faultCapture.hasJniFault()) {
                                    faultCapture.recordJniFault(emulator, jniErr, 2, 0);
                                }
                                response.addProperty("jni_onload_status", "jni_fault");
                                response.addProperty("jni_onload_error", faultCapture.jniFaultReason);
                                return buildJniFaultResponse(
                                        response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime,
                                        faultCapture, budgetTracker, hasInsnCounting, executionPhase,
                                        "JNI fault during JNI_OnLoad: " + faultCapture.jniFaultReason, startNs
                                );
                            } else {
                                response.addProperty("jni_onload_status", "error");
                                response.addProperty("jni_onload_error", safeMsg(jniErr));
                            }
                        }
                    }
                }
            } else if ("ios".equals(platform)) {
                executionPhase = "mod_init";
                faultCapture.currentPhase = executionPhase;
                for (Module sib : siblingModules) {
                    try {
                        runIosInitializers(emulator, sib, timedOut, insnLimitHit);
                    } catch (Throwable sibErr) {
                        response.addProperty("sibling_init_error", safeMsg(sibErr));
                    }
                }
                runIosInitializers(emulator, module, timedOut, insnLimitHit);
                executionPhase = "post_mod_init";
                faultCapture.currentPhase = executionPhase;
            }

            // Capture registered natives right after JNI_OnLoad for smart JNI shorthand matching
            List<RegisteredNative> registeredNatives = vm != null
                    ? collectRegisteredNatives(vm, module)
                    : Collections.emptyList();

            // Optional stateful init-chain (setup_calls): executes sequentially in the SAME emulator
            // right after JNI_OnLoad / __mod_init_func and before the main action.
            JsonArray setupCalls = null;
            if (spec.has("setup_calls") && !spec.get("setup_calls").isJsonNull()) {
                if (!spec.get("setup_calls").isJsonArray()) {
                    throw new IllegalArgumentException("setup_calls must be a JSON array");
                }
                setupCalls = spec.getAsJsonArray("setup_calls");
                if (setupCalls.size() > MAX_SETUP_CALLS) {
                    throw new IllegalArgumentException(
                            "setup_calls exceeds maximum allowed calls (" + MAX_SETUP_CALLS + "): " + setupCalls.size()
                    );
                }
            }
            boolean stopOnSetupError = !spec.has("stop_on_setup_error")
                    || spec.get("stop_on_setup_error").isJsonNull()
                    || spec.get("stop_on_setup_error").getAsBoolean();

            if (setupCalls != null) {
                JsonArray setupResults = new JsonArray();
                boolean setupFailed = false;
                int failedSetupIndex = -1;
                String failedSetupError = null;
                Throwable failedSetupThrowable = null;

                for (int i = 0; i < setupCalls.size(); i++) {
                    if (timedOut.get() || insnLimitHit.get()
                            || (indirectCollector != null && indirectCollector.isStopped())) {
                        break;
                    }
                    JsonElement itemEl = setupCalls.get(i);
                    JsonObject stepOut = new JsonObject();
                    stepOut.addProperty("index", i);
                    if (itemEl == null || !itemEl.isJsonObject()) {
                        String msg = "setup_calls[" + i + "] must be a JSON object";
                        stepOut.addProperty("entry", "");
                        stepOut.addProperty("ok", false);
                        stepOut.add("return_value", JsonNull.INSTANCE);
                        stepOut.addProperty("error", msg);
                        setupResults.add(stepOut);
                        if (stopOnSetupError) {
                            setupFailed = true;
                            failedSetupIndex = i;
                            failedSetupError = msg;
                            break;
                        }
                        continue;
                    }
                    JsonObject callObj = itemEl.getAsJsonObject();
                    String setupEntry = getString(callObj, "entry", null);
                    stepOut.addProperty("entry", setupEntry != null ? setupEntry : "");
                    if (setupEntry == null || setupEntry.isBlank()) {
                        String msg = "setup_calls[" + i + "] missing required field: entry";
                        stepOut.addProperty("ok", false);
                        stepOut.add("return_value", JsonNull.INSTANCE);
                        stepOut.addProperty("error", msg);
                        setupResults.add(stepOut);
                        if (stopOnSetupError) {
                            setupFailed = true;
                            failedSetupIndex = i;
                            failedSetupError = msg;
                            break;
                        }
                        continue;
                    }
                    JsonArray setupArgs;
                    if (callObj.has("call_args") && callObj.get("call_args").isJsonArray()) {
                        setupArgs = callObj.getAsJsonArray("call_args");
                    } else if (callObj.has("args") && callObj.get("args").isJsonArray()) {
                        setupArgs = callObj.getAsJsonArray("args");
                    } else {
                        setupArgs = new JsonArray();
                    }
                    boolean setupIsStatic = !callObj.has("is_static")
                            || callObj.get("is_static").isJsonNull()
                            || callObj.get("is_static").getAsBoolean();
                    boolean setupThumb = hasNonNull(callObj, "thumb")
                            ? callObj.get("thumb").getAsBoolean()
                            : thumbEntry;

                    try {
                        InvokeOutcome setupOutcome = invokeEntry(
                                emulator, vm, module, platform, setupEntry, setupArgs,
                                setupIsStatic, registeredNatives, jobAddressSpace, jobGhidraImageBase,
                                new CallOptions(faultCapture, setupThumb, null, null)
                        );
                        stepOut.addProperty("ok", true);
                        stepOut.add("return_value",
                                setupOutcome.result != null ? setupOutcome.result : JsonNull.INSTANCE);
                        if (setupOutcome.outBuffers != null && !setupOutcome.outBuffers.isEmpty()) {
                            stepOut.add("out_buffers", setupOutcome.outBuffers);
                        }
                        stepOut.add("error", JsonNull.INSTANCE);
                        setupResults.add(stepOut);
                        if (vm != null) {
                            registeredNatives = collectRegisteredNatives(vm, module);
                        }
                    } catch (Throwable setupErr) {
                        if (setupErr instanceof UnsupportedOperationException && faultCapture.missingJniException != null) {
                            response.add("setup_results", setupResults);
                            throw (UnsupportedOperationException) setupErr;
                        }
                        String errMsg = safeMsg(setupErr);
                        stepOut.addProperty("ok", false);
                        stepOut.add("return_value", JsonNull.INSTANCE);
                        stepOut.addProperty("error", errMsg);
                        if (setupErr instanceof JniFaultException || faultCapture.hasJniFault()) {
                            stepOut.addProperty("status", "jni_fault");
                            setupResults.add(stepOut);
                            response.add("setup_results", setupResults);
                            response.addProperty("failed_setup_index", i);
                            return buildJniFaultResponse(
                                    response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime,
                                    faultCapture, budgetTracker, hasInsnCounting, "setup_calls[" + i + "]",
                                    errMsg, startNs
                            );
                        }
                        setupResults.add(stepOut);
                        if (stopOnSetupError) {
                            setupFailed = true;
                            failedSetupIndex = i;
                            failedSetupError = errMsg;
                            failedSetupThrowable = setupErr;
                            break;
                        }
                    }
                }

                response.add("setup_results", setupResults);
                if (setupFailed) {
                    executionPhase = "setup_fault";
                    response.addProperty("execution_phase", executionPhase);
                    if (vm != null) {
                        response.add("registered_natives", extractRegisteredNatives(vm, module));
                    }
                    if (isIndirectBranchMode) {
                        attachIndirectBranchTelemetry(response, indirectCollector);
                    }
                    if (faultCapture.captured || "unicorn2".equals(backendChoice)) {
                        attachFaultTelemetry(response, emulator, module, faultCapture, failedSetupThrowable);
                    }
                    attachJniTelemetry(response, ruleJni);
                    attachHookTelemetry(response, hookRuntime);
                    response.add("dirty_regions", new JsonArray());
                    response.addProperty("dirty_regions_truncated", false);
                    response.add("extracted_strings", new JsonArray());
                    attachInsnsExecuted(response, budgetTracker, hasInsnCounting);
                    response.addProperty("duration_ms", elapsedMs(startNs));
                    response.addProperty("ok", false);
                    response.addProperty("status", "setup_fault");
                    response.addProperty("failed_setup_index", failedSetupIndex);
                    response.addProperty("error", failedSetupError);
                    return response;
                }
                if (!setupCalls.isEmpty()) {
                    executionPhase = "post_setup";
                    faultCapture.currentPhase = executionPhase;
                }
            }

            // Reset entry instruction counter before entering target entry so heavy .init_array / JNI_OnLoad
            // never starves max_insns or fold_trace.
            if (resetCounterAtEntry
                    && !timedOut.get() && !insnLimitHit.get() && !faultCapture.hasJniFault()
                    && (indirectCollector == null || !indirectCollector.isStopped())) {
                budgetTracker.enterEntryPhase();
            }

            // Install post-init standard trace hook right before invoking user's entry
            if (isUnicorn && isStandardTrace && !traceIncludeInit
                    && !timedOut.get() && !insnLimitHit.get()
                    && (indirectCollector == null || !indirectCollector.isStopped())) {
                UnHook prevHook = preInitInsnHookRef.getAndSet(null);
                if (prevHook != null) {
                    try {
                        prevHook.unhook();
                    } catch (Throwable ignored) {
                    }
                }
                installStandardTraceHook(
                        emulator, module, budgetTracker, traceEntries, maxTraceEntries,
                        standardTraceTruncated, true, null
                );
                hasInsnCounting = true;
            }

            // pre_state / memory_writes: applied once, after init + setup_calls and before the entry (and before the
            // batch_oracle isolation snapshot, so every row starts from the same caller-defined state).
            JsonObject preRegisters = getPreStateRegisters(spec);
            JsonArray memoryWrites = collectMemoryWrites(spec);
            if (!memoryWrites.isEmpty() && !timedOut.get() && !insnLimitHit.get()) {
                response.add("memory_writes_applied", applyMemoryWrites(
                        memoryWrites, emulator, module, platform, jobAddressSpace, jobGhidraImageBase
                ));
            }
            // Declarative native_hooks are installed after init/setup so they only observe the main action
            hookRuntime = installNativeHooks(spec, emulator, module, platform, jobAddressSpace, jobGhidraImageBase);
            CallOptions mainCallOpts = new CallOptions(faultCapture, thumbEntry, deferredBlocks, preRegisters);

            // Optional pre-entry snapshot of writable loaded module regions for capture_dirty on call / batch_oracle / trace
            List<RegionSnapshot> preEntryWritableSnapshots = null;
            if (captureDirtyForAction
                    && !timedOut.get() && !insnLimitHit.get()
                    && (indirectCollector == null || !indirectCollector.isStopped())) {
                preEntryWritableSnapshots = snapshotWritableModuleRegions(
                        emulator.getBackend(), module, maxDumpBytes
                );
            }

            // Dispatch action
            if (!timedOut.get() && !insnLimitHit.get() && !faultCapture.hasJniFault()
                    && (indirectCollector == null || !indirectCollector.isStopped())) {
                faultCapture.currentPhase = "entry";
                boolean isStatic = !spec.has("is_static") || spec.get("is_static").isJsonNull()
                        || spec.get("is_static").getAsBoolean();
                switch (action) {
                    case "unpack":
                    case "dump":
                    case "resolve_indirect":
                        if (entry != null && !entry.isBlank()) {
                            JsonArray entryArgs = spec.has("args") && spec.get("args").isJsonArray()
                                    ? spec.getAsJsonArray("args") : new JsonArray();
                            InvokeOutcome outcome = invokeEntry(
                                    emulator, vm, module, platform, entry, entryArgs, isStatic, registeredNatives,
                                    jobAddressSpace, jobGhidraImageBase, mainCallOpts
                            );
                            response.add("result", outcome.result);
                            if (outcome.outBuffers != null && !outcome.outBuffers.isEmpty()) {
                                response.add("out_buffers", outcome.outBuffers);
                            }
                            if (outcome.materializedArgs() != null) {
                                response.add("materialized_args", outcome.materializedArgs());
                            }
                            executionPhase = "post_call";
                        }
                        break;
                    case "call":
                    case "trace": {
                        if (entry == null || entry.isBlank()) {
                            if (isIndirectBranchMode) {
                                break;
                            }
                            throw new IllegalArgumentException("Action '" + action + "' requires 'entry'");
                        }
                        JsonArray callArgs = spec.has("args") && spec.get("args").isJsonArray()
                                ? spec.getAsJsonArray("args")
                                : new JsonArray();
                        InvokeOutcome outcome = invokeEntry(
                                emulator, vm, module, platform, entry, callArgs, isStatic, registeredNatives,
                                jobAddressSpace, jobGhidraImageBase, mainCallOpts
                        );
                        response.add("result", outcome.result);
                        if (outcome.outBuffers != null && !outcome.outBuffers.isEmpty()) {
                            response.add("out_buffers", outcome.outBuffers);
                        }
                        if (outcome.materializedArgs() != null) {
                            response.add("materialized_args", outcome.materializedArgs());
                        }
                        executionPhase = "post_call";
                        break;
                    }
                    case "batch_oracle": {
                        if (entry == null || entry.isBlank()) {
                            throw new IllegalArgumentException("Action 'batch_oracle' requires 'entry'");
                        }
                        JsonArray batchArgs = spec.has("batch_args") && spec.get("batch_args").isJsonArray()
                                ? spec.getAsJsonArray("batch_args")
                                : new JsonArray();
                        if (batchArgs.size() > MAX_BATCH_ARGS) {
                            throw new IllegalArgumentException(
                                    "batch_args exceeds maximum allowed rows (" + MAX_BATCH_ARGS + "): " + batchArgs.size()
                            );
                        }
                        JsonArray batchResults = new JsonArray();
                        String isolation = getString(spec, "batch_isolation", "snapshot").trim().toLowerCase(Locale.ROOT);
                        if (!"snapshot".equals(isolation) && !"none".equals(isolation)) {
                            throw new IllegalArgumentException(
                                    "Unsupported batch_isolation '" + isolation + "' (expected snapshot or none)"
                            );
                        }
                        List<MemSnapshot> batchSnapshot = null;
                        boolean[] snapTruncated = new boolean[1];
                        int restoreFailures = 0;
                        if ("snapshot".equals(isolation) && batchArgs.size() > 1) {
                            long capMb = clamp(
                                    getLongWithFallback(limitsObj, spec, "batch_snapshot_mb", DEFAULT_BATCH_SNAPSHOT_MB),
                                    1L, MAX_BATCH_SNAPSHOT_MB
                            );
                            batchSnapshot = snapshotWritableMemory(emulator, module, capMb * 1024L * 1024L, snapTruncated);
                        }
                        JsonElement row0Result = null;
                        Map<Integer, byte[]> row0Bufs = new LinkedHashMap<>();
                        boolean row0Ok = false;
                        int rowIndex = 0;
                        for (JsonElement item : batchArgs) {
                            if (timedOut.get() || insnLimitHit.get()) {
                                break;
                            }
                            if (batchSnapshot != null && rowIndex > 0) {
                                restoreFailures += restoreWritableMemory(emulator.getBackend(), batchSnapshot);
                            }
                            if (hookRuntime != null) {
                                hookRuntime.currentRow = rowIndex;
                            }
                            JsonArray rowArgs = item.isJsonArray() ? item.getAsJsonArray() : singleElementArray(item);
                            JsonObject rowOut = new JsonObject();
                            rowOut.addProperty("row", rowIndex);
                            try {
                                InvokeOutcome outcome = invokeEntry(
                                        emulator, vm, module, platform, entry, rowArgs, isStatic, registeredNatives,
                                        jobAddressSpace, jobGhidraImageBase,
                                        new CallOptions(faultCapture, thumbEntry, null, preRegisters)
                                );
                                rowOut.addProperty("ok", true);
                                rowOut.add("result", outcome.result);
                                if (outcome.outBuffers != null && !outcome.outBuffers.isEmpty()) {
                                    rowOut.add("out_buffers", outcome.outBuffers);
                                }
                                if (outcome.materializedArgs() != null) {
                                    rowOut.add("materialized_args", outcome.materializedArgs());
                                }
                                Map<Integer, byte[]> rowBufs = outBufferBytes(outcome.outBuffers);
                                if (rowIndex == 0) {
                                    row0Result = outcome.result;
                                    row0Bufs = rowBufs;
                                    row0Ok = true;
                                    JsonObject baseline = new JsonObject();
                                    baseline.addProperty("baseline", true);
                                    rowOut.add("diff_from_row0", baseline);
                                } else {
                                    // Always attach (even when row 0 faulted or produced no out buffers)
                                    JsonObject d = diffFromRow0(row0Result, row0Bufs, outcome.result, rowBufs);
                                    if (!row0Ok) {
                                        d.addProperty("baseline_ok", false);
                                    }
                                    rowOut.add("diff_from_row0", d);
                                }
                            } catch (Throwable rowErr) {
                                if (rowErr instanceof UnsupportedOperationException && faultCapture.missingJniException != null) {
                                    throw (UnsupportedOperationException) rowErr;
                                }
                                rowOut.addProperty("ok", false);
                                rowOut.addProperty("error", safeMsg(rowErr));
                                if (rowErr instanceof JniFaultException || faultCapture.hasJniFault()) {
                                    rowOut.addProperty("status", "jni_fault");
                                    batchResults.add(rowOut);
                                    response.add("batch_results", batchResults);
                                    throw (rowErr instanceof JniFaultException jfe)
                                            ? jfe
                                            : new JniFaultException("JNI fault in batch_oracle row " + rowIndex
                                                    + ": " + faultCapture.jniFaultReason);
                                }
                                if (rowErr instanceof NativeFaultException) {
                                    rowOut.addProperty("status", "sample_fault");
                                }
                            }
                            batchResults.add(rowOut);
                            rowIndex++;
                        }
                        if (hookRuntime != null) {
                            hookRuntime.currentRow = -1;
                        }
                        response.add("batch_results", batchResults);
                        JsonObject iso = new JsonObject();
                        iso.addProperty("mode", isolation);
                        if (batchSnapshot != null) {
                            long snapBytes = 0L;
                            for (MemSnapshot s : batchSnapshot) {
                                snapBytes += s.data().length;
                            }
                            iso.addProperty("regions", batchSnapshot.size());
                            iso.addProperty("bytes", snapBytes);
                            iso.addProperty("truncated", snapTruncated[0]);
                            iso.addProperty("restore_failures", restoreFailures);
                            iso.addProperty("note", "writable guest memory restored before each row; "
                                    + "Java-side DVM objects and mappings created by earlier rows persist");
                        }
                        response.add("batch_isolation", iso);
                        executionPhase = "post_call";
                        break;
                    }
                    default:
                        throw new IllegalArgumentException("Unknown action: " + action);
                }
            }

            response.addProperty("execution_phase", executionPhase);

            // Capture RegisterNatives for Android targets
            if (vm != null) {
                response.add("registered_natives", extractRegisteredNatives(vm, module));
            }

            // Capture post-execution memory snapshot for unpack / dump, or post-entry diff when capture_dirty=true
            boolean dumpFailed = false;
            if (needsModuleSnapshot) {
                byte[] afterSnapshot = safeReadMemoryPages(emulator.getBackend(), module, module.base, snapshotLen);
                boolean[] dirtyTruncated = new boolean[1];
                List<JsonObject> dirtyRegions = computeDirtyRegions(
                        beforeSnapshot, afterSnapshot, module.base, dirtyTruncated
                );
                if ("unpack".equals(action) && !dirtyRegions.isEmpty()) {
                    attachInlineDirtyBytesIfEligible(spec, dirtyRegions, afterSnapshot);
                }
                response.add("dirty_regions", toJsonArray(dirtyRegions));
                response.addProperty("dirty_regions_truncated", dirtyTruncated[0]);

                List<String> extractedStrings = extractPrintableStrings(beforeSnapshot, afterSnapshot, dirtyRegions);
                JsonArray stringsArr = new JsonArray();
                for (String s : extractedStrings) {
                    stringsArr.add(s);
                }
                response.add("extracted_strings", stringsArr);

                if ("dump".equals(action) && hasDumpAddressOrSize(spec)) {
                    long dumpAddr = resolveDumpAddress(spec, module, platform);
                    int dumpSize = resolveDumpSize(spec, module, dumpAddr, maxDumpBytes);
                    byte[] dumpBytes = safeReadMemoryPages(emulator.getBackend(), module, dumpAddr, dumpSize);
                    response.addProperty("dump_address", String.format("0x%x", dumpAddr));
                    if (dumpBytes.length == 0) {
                        dumpFailed = true;
                    } else {
                        writeOutboxDump(response, outboxDir, targetFile.getName(), dumpBytes);
                    }
                } else {
                    response.addProperty("dump_address", String.format("0x%x", module.base));
                    if ("dump".equals(action) && afterSnapshot.length == 0) {
                        dumpFailed = true;
                    } else {
                        writeOutboxDump(response, outboxDir, targetFile.getName(), afterSnapshot);
                    }
                }
            } else if (captureDirtyForAction
                    && preEntryWritableSnapshots != null && !preEntryWritableSnapshots.isEmpty()) {
                boolean[] dirtyTruncated = new boolean[1];
                List<String> extractedStrings = new ArrayList<>();
                List<JsonObject> dirtyRegions = diffWritableRegionSnapshots(
                        spec, emulator.getBackend(), module, preEntryWritableSnapshots,
                        dirtyTruncated, extractedStrings
                );
                response.add("dirty_regions", toJsonArray(dirtyRegions));
                response.addProperty("dirty_regions_truncated", dirtyTruncated[0]);

                JsonArray stringsArr = new JsonArray();
                for (String s : extractedStrings) {
                    stringsArr.add(s);
                }
                response.add("extracted_strings", stringsArr);
            } else {
                response.add("dirty_regions", new JsonArray());
                response.addProperty("dirty_regions_truncated", false);
                response.add("extracted_strings", new JsonArray());
            }

            // Optional post-call memory dump when dump_address (and optional dump_size) is specified on call
            if ("call".equals(action)
                    && (hasNonNull(spec, "dump_address") || hasNonNull(spec, "address"))
                    && !timedOut.get() && !insnLimitHit.get()) {
                long dumpAddr = resolveDumpAddress(spec, module, platform);
                int dumpSize = resolveDumpSize(spec, module, dumpAddr, maxDumpBytes);
                byte[] dumpBytes = safeReadMemoryPages(emulator.getBackend(), module, dumpAddr, dumpSize);
                response.addProperty("dump_address", String.format("0x%x", dumpAddr));
                if (dumpBytes.length == 0) {
                    response.addProperty("dump_status", "empty_or_unmapped");
                    response.addProperty("dump_size", 0);
                } else {
                    writeOutboxDump(response, outboxDir, targetFile.getName(), dumpBytes);
                    int hexLen = Math.min(dumpBytes.length, MAX_DUMP_HEX_BYTES);
                    byte[] hexSlice = (hexLen == dumpBytes.length)
                            ? dumpBytes
                            : Arrays.copyOf(dumpBytes, hexLen);
                    response.addProperty("dump_hex", bytesToHex(hexSlice));
                    if (dumpBytes.length > MAX_DUMP_HEX_BYTES) {
                        response.addProperty("dump_hex_truncated", true);
                    }
                    response.addProperty("dump_status", "ok");
                }
            }

            if (hasNonNull(spec, "dump_relocated_data") && spec.get("dump_relocated_data").isJsonPrimitive()
                    && spec.get("dump_relocated_data").getAsBoolean()) {
                response.add("relocation_overlay", dumpRelocationOverlay(
                        emulator, module, memory.getLoadedModules(), jobGhidraImageBase
                ));
            }
            if (hasNonNull(spec, "read_memory")) {
                response.add("memory_reads", executeReadMemory(spec, emulator.getBackend(), module, platform));
            }
            // Temp arg blocks of the main call stay alive until read_memory has observed them
            freeBlocks(deferredBlocks);
            attachHookTelemetry(response, hookRuntime);

            if (isIndirectBranchMode) {
                attachIndirectBranchTelemetry(response, indirectCollector);
            } else if ("trace".equals(action)) {
                response.add("trace", toJsonArray(traceEntries));
                response.addProperty(
                        "trace_truncated",
                        standardTraceTruncated.get() || traceEntries.size() >= maxTraceEntries
                );
            }

            attachJniTelemetry(response, ruleJni);
            attachHookTelemetry(response, hookRuntime);
            attachInsnsExecuted(response, budgetTracker, hasInsnCounting);
            if (detEnv != null) {
                response.add("deterministic_env_applied", detEnv.toJson());
            }
            response.addProperty("duration_ms", elapsedMs(startNs));

            if (faultCapture.missingJniException != null) {
                throw faultCapture.missingJniException;
            }
            if (faultCapture.hasJniFault()) {
                return buildJniFaultResponse(
                        response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime,
                        faultCapture, budgetTracker, hasInsnCounting, executionPhase,
                        "JNI fault during " + executionPhase + ": " + faultCapture.jniFaultReason, startNs
                );
            }
            if (timedOut.get()) {
                response.addProperty("ok", false);
                response.addProperty("status", "timeout");
                response.addProperty("error", "Emulation timed out after " + timeoutMs + " ms");
            } else if (budgetTracker.initLimitHit.get()) {
                response.addProperty("ok", false);
                response.addProperty("status", "init_insn_limit");
                String targetNote = (entry != null && !entry.isBlank())
                        ? "; target entry '" + entry + "' was not reached"
                        : "; target entry was not reached";
                response.addProperty(
                        "error",
                        "Init instruction limit reached (" + initMaxInsns + ") during " + executionPhase + targetNote
                );
            } else if (insnLimitHit.get()) {
                response.addProperty("ok", false);
                response.addProperty("status", "insn_limit");
                response.addProperty("error", "Instruction limit reached: " + maxInsns);
            } else if (dumpFailed) {
                response.addProperty("ok", false);
                response.addProperty("status", "sample_fault");
                response.addProperty("error", "dump_read_empty_or_unmapped");
            } else {
                response.addProperty("ok", true);
                response.addProperty("status", "ok");
            }
            return response;

        } catch (JniFaultException jfe) {
            return buildJniFaultResponse(
                    response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime,
                    faultCapture, budgetTracker, hasInsnCounting, executionPhase,
                    jfe.getMessage(), startNs
            );
        } catch (UnsupportedOperationException e) {
            response.addProperty("execution_phase", executionPhase);
            if (vm != null && module != null) {
                response.add("registered_natives", extractRegisteredNatives(vm, module));
            }
            if (indirectCollector != null) {
                attachIndirectBranchTelemetry(response, indirectCollector);
            }
            attachJniTelemetry(response, ruleJni);
            attachHookTelemetry(response, hookRuntime);
            response.addProperty("ok", false);
            response.addProperty("status", "missing_jni");
            response.addProperty("error", safeMsg(e));
            attachInsnsExecuted(response, budgetTracker, hasInsnCounting);
            response.addProperty("duration_ms", elapsedMs(startNs));
            return response;
        } catch (IllegalArgumentException e) {
            response.addProperty("execution_phase", executionPhase);
            attachJniTelemetry(response, ruleJni);
            attachHookTelemetry(response, hookRuntime);
            response.addProperty("ok", false);
            response.addProperty("status", "invalid_request");
            response.addProperty("error", safeMsg(e));
            response.addProperty("duration_ms", elapsedMs(startNs));
            return response;
        } catch (BackendException be) {
            if (faultCapture.hasJniFault()) {
                return buildJniFaultResponse(
                        response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime,
                        faultCapture, budgetTracker, hasInsnCounting, executionPhase,
                        "JNI fault during " + executionPhase + ": " + faultCapture.jniFaultReason, startNs
                );
            }
            // Re-throw under dynarmic so execute() can auto-fallback to unicorn2 when backend="auto"
            if ("dynarmic".equals(backendChoice)) {
                throw be;
            }
            response.addProperty("execution_phase", executionPhase);
            if (vm != null && module != null) {
                response.add("registered_natives", extractRegisteredNatives(vm, module));
            }
            if (indirectCollector != null) {
                attachIndirectBranchTelemetry(response, indirectCollector);
            }
            attachFaultTelemetry(response, emulator, module, faultCapture, be);
            attachJniTelemetry(response, ruleJni);
            attachHookTelemetry(response, hookRuntime);
            response.addProperty("ok", false);
            response.addProperty("status", timedOut.get() ? "timeout" : "sample_fault");
            response.addProperty("error", safeMsg(be));
            attachInsnsExecuted(response, budgetTracker, hasInsnCounting);
            response.addProperty("duration_ms", elapsedMs(startNs));
            return response;
        } catch (Throwable t) {
            if (faultCapture.hasJniFault() || (module != null && isJniThrowable(t))) {
                if (!faultCapture.hasJniFault()) {
                    faultCapture.recordJniFault(emulator, t, 2, 0);
                }
                return buildJniFaultResponse(
                        response, emulator, vm, module, indirectCollector, ruleJni, hookRuntime,
                        faultCapture, budgetTracker, hasInsnCounting, executionPhase,
                        "JNI fault during " + executionPhase + ": " + faultCapture.jniFaultReason, startNs
                );
            }
            response.addProperty("execution_phase", executionPhase);
            if (vm != null && module != null) {
                response.add("registered_natives", extractRegisteredNatives(vm, module));
            }
            if (indirectCollector != null) {
                attachIndirectBranchTelemetry(response, indirectCollector);
            }
            if (faultCapture.captured || "unicorn2".equals(backendChoice)) {
                attachFaultTelemetry(response, emulator, module, faultCapture, t);
            }
            attachJniTelemetry(response, ruleJni);
            attachHookTelemetry(response, hookRuntime);
            response.addProperty("ok", false);
            response.addProperty("status", timedOut.get() ? "timeout" : "sample_fault");
            response.addProperty("error", safeMsg(t));
            attachInsnsExecuted(response, budgetTracker, hasInsnCounting);
            response.addProperty("duration_ms", elapsedMs(startNs));
            return response;
        } finally {
            finished.set(true);
            if (watchdogFuture != null) {
                watchdogFuture.cancel(false);
            }
            ScheduledFuture<?> haltFuture = haltFutureRef.getAndSet(null);
            if (haltFuture != null) {
                haltFuture.cancel(false);
            }
            if (emulator != null) {
                try {
                    emulator.close();
                } catch (IOException ignored) {
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------------------
    // deterministic_env: generic entropy / wall-clock interception
    // ---------------------------------------------------------------------------------------------

    private static final long DEFAULT_DET_SEED = 0x5eed1234L;
    private static final long DEFAULT_DET_EPOCH_SEC = 1_700_000_000L;
    private static final int MAX_DET_FILL_BYTES = 1024 * 1024;
    private static final int MAX_RELOC_SLOTS = 4096;
    private static final long MAX_RELOC_SCAN_BYTES = 64L * 1024L * 1024L;
    private static final List<String> DET_SYMBOLS = List.of(
            "arc4random", "arc4random_buf", "arc4random_uniform", "SecRandomCopyBytes",
            "getrandom", "getentropy", "rand", "random", "rand_r", "lrand48", "mrand48",
            "time", "gettimeofday", "clock_gettime", "mach_absolute_time"
    );

    static DeterministicEnv parseDeterministicEnv(JsonObject spec) {
        if (!hasNonNull(spec, "deterministic_env")) {
            return null;
        }
        JsonElement el = spec.get("deterministic_env");
        long seed = DEFAULT_DET_SEED;
        long epoch = DEFAULT_DET_EPOCH_SEC;
        if (el.isJsonPrimitive() && el.getAsJsonPrimitive().isBoolean()) {
            if (!el.getAsBoolean()) {
                return null;
            }
        } else if (el.isJsonObject()) {
            JsonObject o = el.getAsJsonObject();
            if (hasNonNull(o, "enabled") && !o.get("enabled").getAsBoolean()) {
                return null;
            }
            if (hasNonNull(o, "seed")) {
                seed = parseAddressOrLong(o.get("seed"));
            }
            if (hasNonNull(o, "epoch_sec")) {
                epoch = parseAddressOrLong(o.get("epoch_sec"));
            }
        } else {
            throw new IllegalArgumentException("deterministic_env must be a boolean or an object {seed, epoch_sec}");
        }
        return new DeterministicEnv(seed, epoch);
    }

    /**
     * Replaces well-known entropy and wall-clock functions with deterministic SVC-backed stubs:
     * (1) imports are redirected at symbol-resolution time via a {@link HookListener} (works on every backend
     * and for symbols with no definition in the emulated environment, e.g. SecRandomCopyBytes), and
     * (2) exported definitions in already-loaded modules are patched with an absolute-jump trampoline
     * (or, when the function is too small to patch, a unicorn code hook), catching direct / intra-library calls.
     * Every step is best-effort: absent symbols are simply skipped.
     */
    static final class DeterministicEnv {
        final long seed;
        final long epochSec;
        private long state;
        private final Map<String, UnidbgPointer> stubs = new HashMap<>();
        private final Set<String> hooked = new LinkedHashSet<>();
        private final List<String> skipped = new ArrayList<>();
        private final Map<String, AtomicLong> hits = new LinkedHashMap<>();
        private final Set<Long> patchedAddrs = new HashSet<>();

        DeterministicEnv(long seed, long epochSec) {
            this.seed = seed;
            this.epochSec = epochSec;
            this.state = seed;
        }

        /** SplitMix64. */
        synchronized long next() {
            state += 0x9E3779B97F4A7C15L;
            long z = state;
            z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
            z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
            return z ^ (z >>> 31);
        }

        byte[] bytes(int n) {
            byte[] out = new byte[n];
            int i = 0;
            while (i < n) {
                long v = next();
                for (int k = 0; k < 8 && i < n; k++, i++) {
                    out[i] = (byte) (v >>> (8 * k));
                }
            }
            return out;
        }

        private static String normalize(String symbolName) {
            if (symbolName == null) {
                return null;
            }
            String n = symbolName;
            int at = n.indexOf('@');
            if (at > 0) {
                n = n.substring(0, at);
            }
            if (!DET_SYMBOLS.contains(n) && n.startsWith("_") && DET_SYMBOLS.contains(n.substring(1))) {
                n = n.substring(1);
            }
            return DET_SYMBOLS.contains(n) ? n : null;
        }

        synchronized UnidbgPointer stubFor(Emulator<?> emulator, String name) {
            UnidbgPointer p = stubs.get(name);
            if (p != null) {
                return p;
            }
            final DeterministicEnv self = this;
            if (emulator.is64Bit()) {
                p = emulator.getSvcMemory().registerSvc(new Arm64Svc("det_" + name) {
                    @Override
                    public long handle(Emulator<?> e) {
                        return self.onCall(e, name);
                    }
                });
            } else {
                p = emulator.getSvcMemory().registerSvc(new ArmSvc("det_" + name) {
                    @Override
                    public long handle(Emulator<?> e) {
                        return self.onCall(e, name);
                    }
                });
            }
            stubs.put(name, p);
            return p;
        }

        void installImportListener(Emulator<?> emulator, Memory memory) {
            try {
                memory.addHookListener(new HookListener() {
                    @Override
                    public long hook(SvcMemory svcMemory, String libraryName, String symbolName, long old) {
                        try {
                            String n = normalize(symbolName);
                            if (n == null) {
                                return 0L;
                            }
                            UnidbgPointer p = stubFor(emulator, n);
                            synchronized (DeterministicEnv.this) {
                                hooked.add(n + "@import");
                            }
                            return p.peer;
                        } catch (Throwable t) {
                            return 0L;
                        }
                    }
                });
            } catch (Throwable t) {
                skipped.add("import_listener: " + safeMsg(t));
            }
        }

        void patchExports(Emulator<?> emulator, Collection<Module> modules, boolean codeHooksAvailable) {
            if (modules == null) {
                return;
            }
            for (Module m : new ArrayList<>(modules)) {
                for (String name : DET_SYMBOLS) {
                    try {
                        Symbol s = m.findSymbolByName(name, false);
                        if (s == null) {
                            s = m.findSymbolByName("_" + name, false);
                        }
                        if (s == null || s.isUndef()) {
                            continue;
                        }
                        long addr = s.getAddress();
                        long clean = emulator.is64Bit() ? addr : (addr & ~1L);
                        if (addr == 0L || clean < m.base || clean >= m.base + m.size) {
                            continue;
                        }
                        if (!patchedAddrs.add(clean)) {
                            continue;
                        }
                        String label = m.name + "!" + name;
                        if (patchInline(emulator, addr, symbolSize(s), name)) {
                            hooked.add(label);
                        } else if (codeHooksAvailable && installCodeHook(emulator, clean, name)) {
                            hooked.add(label + "@code_hook");
                        } else {
                            skipped.add(label);
                        }
                    } catch (Throwable t) {
                        skipped.add(m.name + "!" + name + ": " + safeMsg(t));
                    }
                }
            }
        }

        private static long symbolSize(Symbol s) {
            try {
                Field f = s.getClass().getDeclaredField("elfSymbol");
                f.setAccessible(true);
                Object es = f.get(s);
                return es == null ? -1L : es.getClass().getField("size").getLong(es);
            } catch (Throwable t) {
                return -1L;
            }
        }

        private boolean patchInline(Emulator<?> emulator, long addr, long symSize, String name) {
            if (symSize <= 0L) {
                return false;
            }
            long stub = stubFor(emulator, name).peer;
            java.nio.ByteBuffer bb;
            long at;
            if (emulator.is64Bit()) {
                if (symSize < 16L || (addr & 3L) != 0L) {
                    return false;
                }
                bb = java.nio.ByteBuffer.allocate(16).order(java.nio.ByteOrder.LITTLE_ENDIAN);
                bb.putInt(0x58000051);              // ldr x17, #8
                bb.putInt(0xD61F0220);              // br  x17
                bb.putLong(stub);
                at = addr;
            } else if ((addr & 1L) == 0L) {
                if (symSize < 8L || (addr & 3L) != 0L) {
                    return false;
                }
                bb = java.nio.ByteBuffer.allocate(8).order(java.nio.ByteOrder.LITTLE_ENDIAN);
                bb.putInt(0xE51FF004);              // ldr pc, [pc, #-4]
                bb.putInt((int) stub);
                at = addr;
            } else {
                at = addr & ~1L;
                boolean aligned = (at & 3L) == 0L;
                int len = aligned ? 8 : 10;
                if (symSize < len) {
                    return false;
                }
                bb = java.nio.ByteBuffer.allocate(len).order(java.nio.ByteOrder.LITTLE_ENDIAN);
                if (!aligned) {
                    bb.putShort((short) 0xBF00);    // nop (align literal)
                }
                bb.putShort((short) 0xF8DF);        // ldr.w pc, [pc, #0]
                bb.putShort((short) 0xF000);
                bb.putInt((int) stub);              // ARM-mode stub (bit0 = 0 -> interworking to ARM)
            }
            emulator.getBackend().mem_write(at, bb.array());
            return true;
        }

        private boolean installCodeHook(Emulator<?> emulator, long va, String name) {
            final boolean isArm32 = !emulator.is64Bit();
            try {
                emulator.getBackend().hook_add_new(new CodeHook() {
                    @Override
                    public void hook(Backend b, long address, int size, Object user) {
                        long ret = onCall(emulator, name);
                        if (isArm32) {
                            b.reg_write(ArmConst.UC_ARM_REG_R0, ret & 0xFFFFFFFFL);
                            writePc(b, b.reg_read(ArmConst.UC_ARM_REG_LR).longValue() & 0xFFFFFFFFL, true);
                        } else {
                            b.reg_write(Arm64Const.UC_ARM64_REG_X0, ret);
                            writePc(b, b.reg_read(Arm64Const.UC_ARM64_REG_X30).longValue(), false);
                        }
                    }

                    @Override
                    public void onAttach(UnHook unHook) {
                    }

                    @Override
                    public void detach() {
                    }
                }, va, va, null);
                return true;
            } catch (Throwable t) {
                return false;
            }
        }

        private void fill(Backend b, long ptr, long n) {
            if (ptr == 0L || n <= 0L) {
                return;
            }
            b.mem_write(ptr, bytes((int) Math.min(n, MAX_DET_FILL_BYTES)));
        }

        private static void writeWord(Backend b, long ptr, long v, int ws) {
            byte[] out = new byte[ws];
            for (int k = 0; k < ws; k++) {
                out[k] = (byte) (v >>> (8 * k));
            }
            b.mem_write(ptr, out);
        }

        long onCall(Emulator<?> e, String name) {
            synchronized (this) {
                hits.computeIfAbsent(name, k -> new AtomicLong()).incrementAndGet();
            }
            Backend b = e.getBackend();
            boolean isArm32 = !e.is64Bit();
            int ws = isArm32 ? 4 : 8;
            try {
                switch (name) {
                    case "arc4random":
                        return next() & 0xFFFFFFFFL;
                    case "arc4random_uniform": {
                        long n = readArgValue(b, 0, isArm32) & 0xFFFFFFFFL;
                        return n == 0L ? 0L : Long.remainderUnsigned(next() >>> 1, n);
                    }
                    case "arc4random_buf":
                        fill(b, readArgValue(b, 0, isArm32), readArgValue(b, 1, isArm32));
                        return 0L;
                    case "SecRandomCopyBytes":
                        fill(b, readArgValue(b, 2, isArm32), readArgValue(b, 1, isArm32));
                        return 0L;
                    case "getrandom": {
                        long n = Math.min(readArgValue(b, 1, isArm32), MAX_DET_FILL_BYTES);
                        fill(b, readArgValue(b, 0, isArm32), n);
                        return n;
                    }
                    case "getentropy":
                        fill(b, readArgValue(b, 0, isArm32), readArgValue(b, 1, isArm32));
                        return 0L;
                    case "rand":
                    case "random":
                    case "rand_r":
                    case "lrand48":
                        return (next() >>> 33) & 0x7FFFFFFFL;
                    case "mrand48":
                        return (long) (int) (next() >>> 32);
                    case "time": {
                        long t = readArgValue(b, 0, isArm32);
                        if (t != 0L) {
                            writeWord(b, t, epochSec, ws);
                        }
                        return epochSec;
                    }
                    case "gettimeofday": {
                        long tv = readArgValue(b, 0, isArm32);
                        if (tv != 0L) {
                            writeWord(b, tv, epochSec, ws);
                            writeWord(b, tv + ws, 0L, ws);
                        }
                        return 0L;
                    }
                    case "clock_gettime": {
                        long ts = readArgValue(b, 1, isArm32);
                        if (ts != 0L) {
                            writeWord(b, ts, epochSec, ws);
                            writeWord(b, ts + ws, 0L, ws);
                        }
                        return 0L;
                    }
                    case "mach_absolute_time":
                        return epochSec * 1_000_000_000L;
                    default:
                        return 0L;
                }
            } catch (Throwable t) {
                return -1L;
            }
        }

        synchronized JsonObject toJson() {
            JsonObject o = new JsonObject();
            o.addProperty("enabled", true);
            o.addProperty("seed", String.format("0x%x", seed));
            o.addProperty("epoch_sec", epochSec);
            JsonArray hs = new JsonArray();
            for (String h : hooked) {
                hs.add(h);
            }
            o.add("hooked_symbols", hs);
            if (!skipped.isEmpty()) {
                JsonArray sk = new JsonArray();
                for (String s : skipped) {
                    sk.add(s);
                }
                o.add("skipped", sk);
            }
            JsonObject ho = new JsonObject();
            for (Map.Entry<String, AtomicLong> en : hits.entrySet()) {
                ho.addProperty(en.getKey(), en.getValue().get());
            }
            o.add("hits", ho);
            return o;
        }
    }

    // ---------------------------------------------------------------------------------------------
    // dump_relocated_data: runtime-resolved pointer slots of the target module
    // ---------------------------------------------------------------------------------------------

    private static JsonObject dumpRelocationOverlay(
            Emulator<?> emulator,
            Module module,
            Collection<Module> loaded,
            long ghidraImageBase
    ) {
        JsonObject out = new JsonObject();
        JsonArray slots = new JsonArray();
        boolean truncated = false;
        int ps = emulator.is64Bit() ? 8 : 4;
        Backend b = emulator.getBackend();

        List<Module> targets = new ArrayList<>(loaded != null ? loaded : Collections.singletonList(module));
        long svcBase = 0L;
        long svcEnd = 0L;
        try {
            svcBase = emulator.getSvcMemory().getBase();
            svcEnd = svcBase + emulator.getSvcMemory().getSize();
        } catch (Throwable ignored) {
        }

        List<long[]> scanRanges = new ArrayList<>();
        List<MemRegion> regions = module.getRegions();
        if (regions != null) {
            for (MemRegion reg : regions) {
                if (reg == null || (reg.perms & UnicornConst.UC_PROT_READ) == 0
                        || (reg.perms & UnicornConst.UC_PROT_EXEC) != 0) {
                    continue;
                }
                if (Long.compareUnsigned(reg.end, reg.begin) <= 0) {
                    continue;
                }
                scanRanges.add(new long[]{reg.begin, reg.end, reg.perms});
            }
        }
        JsonArray scanned = new JsonArray();
        long scannedBytes = 0L;
        int count = 0;
        outer:
        for (long[] r : scanRanges) {
            JsonObject ro = new JsonObject();
            ro.addProperty("begin", String.format("0x%x", r[0]));
            ro.addProperty("end", String.format("0x%x", r[1]));
            ro.addProperty("perms", formatPerms((int) r[2]));
            scanned.add(ro);
            long start = (r[0] + ps - 1) & ~((long) ps - 1);
            for (long chunk = start; chunk < r[1]; chunk += 0x10000L) {
                if (scannedBytes >= MAX_RELOC_SCAN_BYTES) {
                    truncated = true;
                    break outer;
                }
                int len = (int) Math.min(0x10000L, r[1] - chunk);
                byte[] data;
                try {
                    data = b.mem_read(chunk, len);
                } catch (Throwable t) {
                    data = safeReadMemoryPages(b, module, chunk, len);
                    if (data == null || data.length == 0) {
                        continue;
                    }
                }
                scannedBytes += data.length;
                for (int off = 0; off + ps <= data.length; off += ps) {
                    long v = 0L;
                    for (int k = ps - 1; k >= 0; k--) {
                        v = (v << 8) | (data[off + k] & 0xFFL);
                    }
                    if (v == 0L) {
                        continue;
                    }
                    long clean = ps == 4 ? (v & ~1L) : v;
                    Module tm = null;
                    for (Module m : targets) {
                        if (Long.compareUnsigned(clean, m.base) >= 0
                                && Long.compareUnsigned(clean, m.base + m.size) < 0) {
                            tm = m;
                            break;
                        }
                    }
                    boolean inSvc = tm == null && svcEnd > svcBase
                            && Long.compareUnsigned(clean, svcBase) >= 0 && Long.compareUnsigned(clean, svcEnd) < 0;
                    if (tm == null && !inSvc) {
                        continue;
                    }
                    if (count >= MAX_RELOC_SLOTS) {
                        truncated = true;
                        break outer;
                    }
                    long va = chunk + off;
                    JsonObject s = new JsonObject();
                    s.addProperty("va", String.format("0x%x", va));
                    s.addProperty("target_va", String.format("0x%x", v));
                    s.addProperty("offset", String.format("0x%x", va - module.base));
                    if (ghidraImageBase != 0L) {
                        s.addProperty("ghidra_va", String.format("0x%x", va - module.base + ghidraImageBase));
                    }
                    if (tm != null) {
                        s.addProperty("target_module", tm.name);
                        s.addProperty("target_offset", String.format("0x%x", v - tm.base));
                    } else {
                        s.addProperty("target_module", "[svc]");
                    }
                    slots.add(s);
                    count++;
                }
            }
        }
        out.add("slots", slots);
        out.addProperty("count", count);
        out.addProperty("truncated", truncated);
        out.addProperty("pointer_size", ps);
        out.addProperty("module_base", String.format("0x%x", module.base));
        out.add("regions_scanned", scanned);
        return out;
    }

    private static Path resolveCanonicalRoot() {
        String rootEnv = System.getenv().getOrDefault("UNIDBG_FILES_ROOT", DEFAULT_FILES_ROOT);
        if (rootEnv == null || rootEnv.isBlank()) {
            rootEnv = DEFAULT_FILES_ROOT;
        }
        Path root = Paths.get(rootEnv).toAbsolutePath().normalize();
        if (Files.exists(root)) {
            try {
                return root.toRealPath();
            } catch (IOException ignored) {
                return root;
            }
        }
        return root;
    }

    private static Path validatePathWithinRoot(String rawPath, Path canonicalRoot, String fieldName) {
        Path normalized;
        try {
            normalized = Paths.get(rawPath).toAbsolutePath().normalize();
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid path for " + fieldName + ": " + rawPath, e);
        }
        Path resolved = normalized;
        if (Files.exists(normalized)) {
            try {
                resolved = normalized.toRealPath();
            } catch (IOException e) {
                throw new SecurityException("Cannot canonicalize " + fieldName + " path: " + e.getMessage());
            }
        }
        if (!resolved.startsWith(canonicalRoot)) {
            throw new SecurityException(
                    "Path for '" + fieldName + "' escapes allowed files root (" + canonicalRoot + ")"
            );
        }
        return resolved;
    }

    private static String detectActualBackend(Backend backend) {
        if (backend == null) {
            return "unknown";
        }
        String name = backend.getClass().getSimpleName().toLowerCase(Locale.ROOT);
        if (name.contains("dynarmic")) {
            return "dynarmic";
        }
        if (name.contains("unicorn2")) {
            return "unicorn2";
        }
        if (name.contains("unicorn")) {
            return "unicorn";
        }
        return name;
    }

    private static void installFaultHook(Emulator<?> emulator, FaultCapture capture) {
        try {
            emulator.getBackend().hook_add_new(new EventMemHook() {
                @Override
                public boolean hook(Backend backend, long address, int size, long value,
                                    Object user, UnmappedType unmappedType) {
                    String evType = unmappedType != null
                            ? "unmapped_" + unmappedType.name().toLowerCase(Locale.ROOT)
                            : "invalid_memory_access";
                    capture.lastFaultType = evType;
                    capture.lastFaultVaddr = address;
                    capture.lastHasPc = false;
                    try {
                        RegisterContext lctx = emulator.getContext();
                        if (lctx != null && lctx.getPCPointer() != null) {
                            capture.lastPc = lctx.getPCPointer().peer;
                            capture.lastHasPc = true;
                        }
                    } catch (Throwable ignored) {
                    }
                    capture.eventCount.incrementAndGet();
                    if (!capture.captured) {
                        capture.captured = true;
                        capture.faultVaddr = address;
                        capture.faultSize = size;
                        capture.faultType = unmappedType != null
                                ? "unmapped_" + unmappedType.name().toLowerCase(Locale.ROOT)
                                : "invalid_memory_access";
                        try {
                            RegisterContext ctx = emulator.getContext();
                            if (ctx != null) {
                                UnidbgPointer pcPtr = ctx.getPCPointer();
                                UnidbgPointer lrPtr = ctx.getLRPointer();
                                if (pcPtr != null) {
                                    capture.pc = pcPtr.peer;
                                    capture.hasPc = true;
                                }
                                if (lrPtr != null) {
                                    capture.lr = lrPtr.peer;
                                    capture.hasLr = true;
                                }
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                    return false;
                }

                @Override
                public void onAttach(UnHook unHook) {
                }

                @Override
                public void detach() {
                }
            }, UnicornConst.UC_HOOK_MEM_INVALID, null);
        } catch (Throwable ignored) {
        }
    }

    private static void attachFaultTelemetry(
            JsonObject response,
            Emulator<?> emulator,
            Module module,
            FaultCapture capture,
            Throwable err
    ) {
        long pc = capture.lastHasPc ? capture.lastPc : capture.pc;
        boolean hasPc = capture.lastHasPc || capture.hasPc;
        long lr = capture.lr;
        boolean hasLr = capture.hasLr;

        if ((!hasPc || !hasLr) && emulator != null) {
            try {
                RegisterContext ctx = emulator.getContext();
                if (ctx != null) {
                    if (!hasPc && ctx.getPCPointer() != null) {
                        pc = ctx.getPCPointer().peer;
                        hasPc = true;
                    }
                    if (!hasLr && ctx.getLRPointer() != null) {
                        lr = ctx.getLRPointer().peer;
                        hasLr = true;
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        if (capture.captured) {
            // Report the most recent fault (the one that aborted the entry), plus the first one if different
            String lastType = capture.lastFaultType != null ? capture.lastFaultType : capture.faultType;
            response.addProperty("fault_type", lastType);
            response.addProperty("fault_vaddr", String.format("0x%x", capture.lastFaultType != null
                    ? capture.lastFaultVaddr : capture.faultVaddr));
            response.addProperty("fault_events", capture.eventCount.get());
            if (capture.eventCount.get() > 1) {
                response.addProperty("first_fault_type", capture.faultType);
                response.addProperty("first_fault_vaddr", String.format("0x%x", capture.faultVaddr));
            }
        } else if (err != null) {
            response.addProperty("fault_type", err.getClass().getSimpleName());
        }

        if (hasPc) {
            response.addProperty("pc", String.format("0x%x", pc));
            if (module != null && pc >= module.base && pc < module.base + module.size) {
                response.addProperty("pc_offset", String.format("0x%x", pc - module.base));
            }
        }
        if (hasLr) {
            response.addProperty("lr", String.format("0x%x", lr));
            if (module != null && lr >= module.base && lr < module.base + module.size) {
                response.addProperty("lr_offset", String.format("0x%x", lr - module.base));
            }
        }
    }

    private static void runAndroidInitFunctions(
            Emulator<?> emulator,
            Module targetModule,
            List<Module> siblingModules,
            AtomicBoolean timedOut,
            AtomicBoolean insnLimitHit,
            FaultCapture faultCapture
    ) {
        Set<Module> visited = Collections.newSetFromMap(new IdentityHashMap<>());
        if (siblingModules != null) {
            // Sibling libs first (dependency-style post-order), then the target module
            for (Module sib : siblingModules) {
                runAndroidModuleInitPostOrder(emulator, sib, visited, timedOut, insnLimitHit, faultCapture);
            }
        }
        runAndroidModuleInitPostOrder(emulator, targetModule, visited, timedOut, insnLimitHit, faultCapture);
    }

    private static final int MAX_SIBLING_LIBS = 16;

    /**
     * Best-effort ordered pre-load of sibling libraries (e.g. DT_NEEDED companions shipped next to the target)
     * so the main module's dependency resolution binds to them instead of failing or stubbing.
     */
    private static JsonArray loadSiblingLibs(JsonObject spec, Emulator<?> emulator, List<Module> out) {
        if (!hasNonNull(spec, "sibling_libs")) {
            return null;
        }
        if (!spec.get("sibling_libs").isJsonArray()) {
            throw new IllegalArgumentException("sibling_libs must be a JSON array of paths");
        }
        JsonArray libs = spec.getAsJsonArray("sibling_libs");
        if (libs.size() > MAX_SIBLING_LIBS) {
            throw new IllegalArgumentException(
                    "sibling_libs exceeds maximum (" + MAX_SIBLING_LIBS + "): " + libs.size()
            );
        }
        Path root = resolveCanonicalRoot();
        JsonArray status = new JsonArray();
        for (int i = 0; i < libs.size(); i++) {
            JsonElement el = libs.get(i);
            JsonObject st = new JsonObject();
            st.addProperty("index", i);
            String rawPath = null;
            if (el != null && el.isJsonPrimitive()) {
                rawPath = el.getAsString();
            } else if (el != null && el.isJsonObject()) {
                rawPath = getString(el.getAsJsonObject(), "path", null);
            }
            st.addProperty("path", rawPath != null ? rawPath : "");
            if (rawPath == null || rawPath.isBlank()) {
                st.addProperty("status", "error");
                st.addProperty("error", "missing path");
                status.add(st);
                continue;
            }
            try {
                File f = validatePathWithinRoot(rawPath, root, "sibling_libs[" + i + "]").toFile();
                if (!f.isFile() || !f.canRead()) {
                    throw new IllegalArgumentException("not found or unreadable");
                }
                Module m = emulator.loadLibrary(f, false);
                out.add(m);
                st.addProperty("status", "loaded");
                st.addProperty("name", m.name);
                st.addProperty("base", String.format("0x%x", m.base));
                st.addProperty("size", m.size);
            } catch (SecurityException se) {
                throw se;
            } catch (Throwable t) {
                st.addProperty("status", "error");
                st.addProperty("error", safeMsg(t));
            }
            status.add(st);
        }
        return status;
    }

    private static void runAndroidModuleInitPostOrder(
            Emulator<?> emulator,
            Module mod,
            Set<Module> visited,
            AtomicBoolean timedOut,
            AtomicBoolean insnLimitHit,
            FaultCapture faultCapture
    ) {
        if (mod == null || !visited.add(mod) || timedOut.get() || insnLimitHit.get()
                || (faultCapture != null && faultCapture.shouldAbort())) {
            return;
        }
        Collection<Module> needed = mod.getNeededLibraries();
        if (needed != null) {
            for (Module dep : needed) {
                runAndroidModuleInitPostOrder(emulator, dep, visited, timedOut, insnLimitHit, faultCapture);
                if (timedOut.get() || insnLimitHit.get()
                        || (faultCapture != null && faultCapture.shouldAbort())) {
                    return;
                }
            }
        }
        if (mod instanceof LinuxModule linuxModule && linuxModule.initFunctionList != null) {
            for (InitFunction initFn : linuxModule.initFunctionList) {
                if (timedOut.get() || insnLimitHit.get()
                        || (faultCapture != null && faultCapture.shouldAbort())) {
                    return;
                }
                initFn.call(emulator);
            }
        }
    }

    private static void runIosInitializers(
            Emulator<?> emulator,
            Module module,
            AtomicBoolean timedOut,
            AtomicBoolean insnLimitHit
    ) {
        if (module == null || timedOut.get() || insnLimitHit.get()) {
            return;
        }
        if (module instanceof MachOModule machOModule) {
            try {
                Method doInit = MachOModule.class.getDeclaredMethod("doInitialization", Emulator.class);
                doInit.setAccessible(true);
                doInit.invoke(machOModule, emulator);
                return;
            } catch (java.lang.reflect.InvocationTargetException ite) {
                Throwable cause = ite.getCause();
                if (cause instanceof RuntimeException re) {
                    throw re;
                }
                throw new RuntimeException("iOS initializer failed: " + safeMsg(cause != null ? cause : ite), cause);
            } catch (ReflectiveOperationException ignored) {
                // Fallback to direct initFunctionList traversal below
            }
            try {
                Field listField = MachOModule.class.getDeclaredField("initFunctionList");
                listField.setAccessible(true);
                Object val = listField.get(machOModule);
                if (val instanceof List<?> list) {
                    for (Object item : list) {
                        if (timedOut.get() || insnLimitHit.get()) {
                            return;
                        }
                        if (item instanceof InitFunction fn) {
                            fn.call(emulator);
                        }
                    }
                }
            } catch (ReflectiveOperationException ignored) {
            }
        }
    }

    private static JsonArray extractSegments(Module module) {
        JsonArray arr = new JsonArray();
        if (module == null) {
            return arr;
        }
        List<MemRegion> regions = module.getRegions();
        if (regions == null) {
            return arr;
        }
        for (MemRegion reg : regions) {
            if (reg == null) {
                continue;
            }
            JsonObject obj = new JsonObject();
            obj.addProperty("name", reg.getName() != null ? reg.getName() : "");
            obj.addProperty("vaddr", String.format("0x%x", reg.begin));
            obj.addProperty("file_offset", String.format("0x%x", reg.offset));
            obj.addProperty("size", Math.max(0L, reg.end - reg.begin));
            obj.addProperty("perms", formatPerms(reg.perms));
            arr.add(obj);
        }
        return arr;
    }

    private static String formatPerms(int perms) {
        char r = (perms & UnicornConst.UC_PROT_READ) != 0 ? 'r' : '-';
        char w = (perms & UnicornConst.UC_PROT_WRITE) != 0 ? 'w' : '-';
        char x = (perms & UnicornConst.UC_PROT_EXEC) != 0 ? 'x' : '-';
        return "" + r + w + x;
    }

    private static List<RegisteredNative> collectRegisteredNatives(VM vm, Module module) {
        List<RegisteredNative> list = new ArrayList<>();
        if (!(vm instanceof BaseVM baseVm)) {
            return list;
        }
        try {
            Field classMapField = BaseVM.class.getDeclaredField("classMap");
            classMapField.setAccessible(true);
            Object classMapObj = classMapField.get(baseVm);
            if (!(classMapObj instanceof Map<?, ?> classMap)) {
                return list;
            }
            Field nativesMapField = DvmClass.class.getDeclaredField("nativesMap");
            nativesMapField.setAccessible(true);

            for (Object clsObj : classMap.values()) {
                if (!(clsObj instanceof DvmClass dvmClass)) {
                    continue;
                }
                Object nativesObj = nativesMapField.get(dvmClass);
                if (!(nativesObj instanceof Map<?, ?> nativesMap) || nativesMap.isEmpty()) {
                    continue;
                }
                String className = dvmClass.getClassName();
                for (Map.Entry<?, ?> entry : nativesMap.entrySet()) {
                    String key = String.valueOf(entry.getKey());
                    Object val = entry.getValue();
                    if (!(val instanceof UnidbgPointer ptr)) {
                        continue;
                    }
                    int paren = key.indexOf('(');
                    String methodName = paren >= 0 ? key.substring(0, paren) : key;
                    String methodSig = paren >= 0 ? key.substring(paren) : "";
                    list.add(new RegisteredNative(className, methodName, methodSig, ptr.peer));
                }
            }
        } catch (Throwable ignored) {
        }
        return list;
    }

    private static JsonArray extractRegisteredNatives(VM vm, Module module) {
        JsonArray arr = new JsonArray();
        for (RegisteredNative rn : collectRegisteredNatives(vm, module)) {
            JsonObject item = new JsonObject();
            item.addProperty("class", rn.className);
            item.addProperty("method", rn.methodName);
            item.addProperty("signature", rn.signature);
            item.addProperty("fn_addr", String.format("0x%x", rn.fnAddr));
            if (module != null && rn.fnAddr >= module.base && rn.fnAddr < module.base + module.size) {
                item.addProperty("fn_offset", String.format("0x%x", rn.fnAddr - module.base));
            } else {
                item.add("fn_offset", JsonNull.INSTANCE);
            }
            arr.add(item);
        }
        return arr;
    }

    private static boolean hasDumpAddressOrSize(JsonObject spec) {
        return hasNonNull(spec, "address")
                || hasNonNull(spec, "dump_address")
                || hasNonNull(spec, "size")
                || hasNonNull(spec, "dump_size");
    }

    private static long resolveDumpAddress(JsonObject spec, Module module, String platform) {
        JsonElement addrEl = hasNonNull(spec, "address")
                ? spec.get("address")
                : (hasNonNull(spec, "dump_address") ? spec.get("dump_address") : null);
        if (addrEl == null) {
            return effectiveModuleBase(module);
        }
        long raw = parseAddressOrLong(addrEl);
        AddressResolution res = resolveTargetAddress(
                raw, module, platform, getAddressSpace(spec), getGhidraImageBase(spec)
        );
        if (res.error != null) {
            throw new IllegalArgumentException(res.error);
        }
        return res.va;
    }

    private static int resolveDumpSize(JsonObject spec, Module module, long dumpAddr, int maxDumpBytes) {
        long requested;
        JsonElement sizeEl = hasNonNull(spec, "size")
                ? spec.get("size")
                : (hasNonNull(spec, "dump_size") ? spec.get("dump_size") : null);
        if (sizeEl != null) {
            requested = parseAddressOrLong(sizeEl);
        } else {
            long modEnd = module.base + module.size;
            requested = (Long.compareUnsigned(dumpAddr, module.base) >= 0
                    && Long.compareUnsigned(dumpAddr, modEnd) < 0)
                    ? (modEnd - dumpAddr)
                    : module.size;
        }
        if (requested <= 0) {
            throw new IllegalArgumentException("Dump size must be positive: " + requested);
        }
        return (int) Math.min(requested, maxDumpBytes);
    }

    private static void installStandardTraceHook(
            Emulator<?> emulator,
            Module module,
            InsnBudgetTracker budgetTracker,
            List<JsonObject> traceEntries,
            int maxTraceEntries,
            AtomicBoolean standardTraceTruncated,
            boolean recordTrace,
            AtomicReference<UnHook> hookRefOut
    ) {
        final Backend backend = emulator.getBackend();
        final boolean isArm32 = !emulator.is64Bit();
        final long modBase = module.base;
        final long modEnd = module.base + module.size;
        backend.hook_add_new(new CodeHook() {
            @Override
            public void hook(Backend b, long address, int size, Object user) {
                boolean exceeded = budgetTracker.onInstructions(1L);
                if (recordTrace) {
                    if (traceEntries.size() < maxTraceEntries) {
                        traceEntries.add(buildTraceStep(emulator, b, address, size, modBase, modEnd, isArm32));
                    } else {
                        standardTraceTruncated.set(true);
                    }
                }
                if (exceeded) {
                    b.emu_stop();
                }
            }

            @Override
            public void onAttach(UnHook unHook) {
                if (hookRefOut != null) {
                    hookRefOut.set(unHook);
                }
            }

            @Override
            public void detach() {
            }
        }, modBase, modEnd, null);
    }

    /**
     * Normalized trace step consumable by sym_analyze(action='slice_trace'):
     * {@code address}, {@code pc} (alias), {@code offset}, {@code size}, {@code bytes_hex}, {@code mnemonic},
     * {@code op_str} (+ {@code thumb} on ARM32).
     */
    private static JsonObject buildTraceStep(
            Emulator<?> emulator,
            Backend b,
            long address,
            int size,
            long modBase,
            long modEnd,
            boolean isArm32
    ) {
        JsonObject step = new JsonObject();
        String addrHex = String.format("0x%x", address);
        step.addProperty("address", addrHex);
        step.addProperty("pc", addrHex);
        if (address >= modBase && address < modEnd) {
            step.addProperty("offset", String.format("0x%x", address - modBase));
        }
        step.addProperty("size", size);
        boolean thumb = isArm32 && isThumbState(b);
        if (isArm32) {
            step.addProperty("thumb", thumb);
        }
        byte[] code = null;
        if (size > 0 && size <= 16) {
            try {
                code = b.mem_read(address, size);
                step.addProperty("bytes_hex", bytesToHex(code));
            } catch (Throwable ignored) {
            }
        }
        if (code != null) {
            try {
                capstone.api.Instruction[] insns = emulator.disassemble(address, code, thumb, 1);
                if (insns != null && insns.length > 0 && insns[0] != null) {
                    step.addProperty("mnemonic", insns[0].getMnemonic());
                    step.addProperty("op_str", insns[0].getOpStr());
                }
            } catch (Throwable ignored) {
            }
        }
        if (!step.has("mnemonic")) {
            step.add("mnemonic", JsonNull.INSTANCE);
            step.add("op_str", JsonNull.INSTANCE);
        }
        return step;
    }

    private static void installBlockInsnCounterHook(
            Backend backend,
            Module module,
            String arch,
            InsnBudgetTracker budgetTracker,
            AtomicReference<UnHook> hookRefOut
    ) {
        final long modBase = module.base;
        final long modEnd = module.base + module.size;
        final boolean isArm32 = "arm32".equals(arch);
        backend.hook_add_new(new BlockHook() {
            @Override
            public void hookBlock(Backend b, long address, int size, Object user) {
                if (size <= 0) {
                    return;
                }
                boolean thumb = false;
                if (isArm32) {
                    if ((address & 1L) != 0L) {
                        thumb = true;
                    } else {
                        try {
                            Number cpsr = b.reg_read(ArmConst.UC_ARM_REG_CPSR);
                            if (cpsr != null && (cpsr.longValue() & 0x20L) != 0L) {
                                thumb = true;
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }
                int divisor = thumb ? 2 : 4;
                long delta = Math.max(1L, size / divisor);
                if (budgetTracker.onInstructions(delta)) {
                    b.emu_stop();
                }
            }

            @Override
            public void onAttach(UnHook unHook) {
                if (hookRefOut != null) {
                    hookRefOut.set(unHook);
                }
            }

            @Override
            public void detach() {
            }
        }, modBase, modEnd, null);
    }

    private static void attachInsnsExecuted(JsonObject response, InsnBudgetTracker budgetTracker, boolean counted) {
        if (counted && budgetTracker != null) {
            response.addProperty("insns_executed", budgetTracker.insnCounter.get());
            if (budgetTracker.inEntryPhase.get()) {
                response.addProperty("init_insns_executed", budgetTracker.initInsnsExecuted.get());
            }
        } else {
            response.add("insns_executed", JsonNull.INSTANCE);
        }
    }

    private static JsonArray executeReadMemory(
            JsonObject spec,
            Backend backend,
            Module module,
            String platform
    ) {
        JsonElement raw = spec.get("read_memory");
        if (!raw.isJsonArray()) {
            throw new IllegalArgumentException("read_memory must be a JSON array");
        }
        JsonArray reqArr = raw.getAsJsonArray();
        JsonArray results = new JsonArray();
        int count = Math.min(reqArr.size(), MAX_READ_MEMORY_ENTRIES);
        String defaultAddressSpace = getAddressSpace(spec);
        long ghidraImageBase = getGhidraImageBase(spec);
        for (int i = 0; i < count; i++) {
            JsonElement el = reqArr.get(i);
            JsonObject item = new JsonObject();
            if (el == null || !el.isJsonObject()) {
                item.add("address", JsonNull.INSTANCE);
                item.add("resolved_va", JsonNull.INSTANCE);
                item.addProperty("status", "error");
                item.addProperty("size", 0);
                item.addProperty("bytes_read", 0);
                item.addProperty("bytes_requested", 0);
                item.add("data_b64", JsonNull.INSTANCE);
                item.add("data_hex", JsonNull.INSTANCE);
                item.add("unmapped_ranges", new JsonArray());
                item.addProperty("error", "read_memory[" + i + "] must be a JSON object");
                results.add(item);
                continue;
            }
            JsonObject obj = el.getAsJsonObject();
            if (!hasNonNull(obj, "address")) {
                item.add("address", JsonNull.INSTANCE);
                item.add("resolved_va", JsonNull.INSTANCE);
                item.addProperty("status", "error");
                item.addProperty("size", 0);
                item.addProperty("bytes_read", 0);
                item.addProperty("bytes_requested", 0);
                item.add("data_b64", JsonNull.INSTANCE);
                item.add("data_hex", JsonNull.INSTANCE);
                item.add("unmapped_ranges", new JsonArray());
                item.addProperty("error", "Missing required field: address");
                results.add(item);
                continue;
            }
            JsonElement addrEl = obj.get("address");
            long rawAddr;
            try {
                rawAddr = parseAddressOrLong(addrEl);
            } catch (Exception e) {
                item.addProperty("address", addrEl.toString());
                item.add("resolved_va", JsonNull.INSTANCE);
                item.addProperty("status", "error");
                item.addProperty("size", 0);
                item.addProperty("bytes_read", 0);
                item.addProperty("bytes_requested", 0);
                item.add("data_b64", JsonNull.INSTANCE);
                item.add("data_hex", JsonNull.INSTANCE);
                item.add("unmapped_ranges", new JsonArray());
                item.addProperty("error", "Invalid address: " + safeMsg(e));
                results.add(item);
                continue;
            }
            String addrLabel = addrEl.isJsonPrimitive() && addrEl.getAsJsonPrimitive().isString()
                    ? addrEl.getAsString()
                    : String.format("0x%x", rawAddr);
            String itemAddressSpace = hasNonNull(obj, "address_space")
                    ? getAddressSpace(obj)
                    : defaultAddressSpace;
            AddressResolution addrRes = resolveTargetAddress(
                    rawAddr, module, platform, itemAddressSpace, ghidraImageBase
            );
            item.addProperty("address", addrLabel);
            item.addProperty("address_space", addrRes.resolvedSpace);
            if (addrRes.error != null) {
                item.add("resolved_va", JsonNull.INSTANCE);
                item.addProperty("status", "error");
                item.addProperty("size", 0);
                item.addProperty("bytes_read", 0);
                item.addProperty("bytes_requested", 0);
                item.add("data_b64", JsonNull.INSTANCE);
                item.add("data_hex", JsonNull.INSTANCE);
                item.add("unmapped_ranges", new JsonArray());
                item.addProperty("error", addrRes.error);
                results.add(item);
                continue;
            }
            long resolvedVa = addrRes.va;
            item.addProperty("resolved_va", String.format("0x%x", resolvedVa));
            if (addrRes.ambiguous) {
                item.addProperty("ambiguous", true);
                item.addProperty("alternate_va", String.format("0x%x", addrRes.alternateVa));
            }

            JsonElement sizeField = hasNonNull(obj, "size")
                    ? obj.get("size")
                    : (hasNonNull(obj, "length") ? obj.get("length") : null);
            if (sizeField == null) {
                item.addProperty("status", "error");
                item.addProperty("size", 0);
                item.addProperty("bytes_read", 0);
                item.addProperty("bytes_requested", 0);
                item.add("data_b64", JsonNull.INSTANCE);
                item.add("data_hex", JsonNull.INSTANCE);
                item.add("unmapped_ranges", new JsonArray());
                item.addProperty("error", "Missing required field: size");
                results.add(item);
                continue;
            }
            long reqSize;
            try {
                reqSize = parseAddressOrLong(sizeField);
            } catch (Exception e) {
                item.addProperty("status", "error");
                item.addProperty("size", 0);
                item.addProperty("bytes_read", 0);
                item.addProperty("bytes_requested", 0);
                item.add("data_b64", JsonNull.INSTANCE);
                item.add("data_hex", JsonNull.INSTANCE);
                item.add("unmapped_ranges", new JsonArray());
                item.addProperty("error", "Invalid size: " + safeMsg(e));
                results.add(item);
                continue;
            }
            if (reqSize <= 0L) {
                item.addProperty("status", "error");
                item.addProperty("size", 0);
                item.addProperty("bytes_read", 0);
                item.addProperty("bytes_requested", 0);
                item.add("data_b64", JsonNull.INSTANCE);
                item.add("data_hex", JsonNull.INSTANCE);
                item.add("unmapped_ranges", new JsonArray());
                item.addProperty("error", "Size must be positive: " + reqSize);
                results.add(item);
                continue;
            }
            int readSize = (int) Math.min(reqSize, MAX_READ_MEMORY_BYTES);
            MemoryReadResult mr = safeReadMemoryDetailed(backend, module, resolvedVa, readSize);
            item.addProperty("bytes_read", mr.bytesRead);
            item.addProperty("bytes_requested", mr.bytesRequested);
            item.add("unmapped_ranges", formatUnmappedRanges(mr.unmappedRanges));
            if (mr.bytesRead == 0) {
                item.addProperty("status", "unmapped");
                item.addProperty("partial", false);
                item.addProperty("size", 0);
                item.add("data_b64", JsonNull.INSTANCE);
                item.add("data_hex", JsonNull.INSTANCE);
                item.addProperty("error", "unmapped_or_unreadable");
            } else if (mr.isPartial()) {
                item.addProperty("status", "partial");
                item.addProperty("partial", true);
                item.addProperty("size", mr.data.length);
                item.addProperty("data_b64", Base64.getEncoder().encodeToString(mr.data));
                item.addProperty("data_hex", bytesToHex(mr.data));
                item.addProperty(
                        "warning",
                        "Partial read: unmapped holes were zero-filled; inspect unmapped_ranges"
                );
            } else {
                item.addProperty("status", "ok");
                item.addProperty("partial", false);
                item.addProperty("size", mr.data.length);
                item.addProperty("data_b64", Base64.getEncoder().encodeToString(mr.data));
                item.addProperty("data_hex", bytesToHex(mr.data));
            }
            results.add(item);
        }
        return results;
    }

    private static long parseAddressOrLong(JsonElement el) {
        if (el == null || el.isJsonNull()) {
            throw new IllegalArgumentException("Expected numeric or hex address");
        }
        if (el.isJsonPrimitive() && el.getAsJsonPrimitive().isNumber()) {
            return parseJsonIntegral(el.getAsJsonPrimitive());
        }
        return parseIntegerText(el.getAsString());
    }

    private static boolean hasNonNull(JsonObject obj, String key) {
        return obj != null && obj.has(key) && !obj.get(key).isJsonNull();
    }

    private Emulator<?> buildEmulator(
            String platform,
            String arch,
            Map<String, String> profileVars,
            BackendFactory factory,
            FaultCapture faultCapture
    ) {
        String processName = profileVars.getOrDefault("process_name", "com.ghidramcp.target");
        boolean is64 = "arm64".equals(arch);
        if ("ios".equals(platform)) {
            DarwinEmulatorBuilder builder = new DarwinEmulatorBuilder(is64) {
                @Override
                public ARMEmulator<DarwinFileIO> build() {
                    String[] envs = envList.toArray(new String[0]);
                    return is64
                            ? new HarnessDarwinARM64Emulator(processName, rootDir, backendFactories, faultCapture, envs)
                            : new HarnessDarwinARMEmulator(processName, rootDir, backendFactories, faultCapture, envs);
                }
            };
            builder.setProcessName(processName);
            builder.addBackendFactory(factory);
            return builder.build();
        }
        AndroidEmulatorBuilder builder = new AndroidEmulatorBuilder(is64) {
            @Override
            public AndroidEmulator build() {
                return is64
                        ? new HarnessAndroidARM64Emulator(processName, rootDir, backendFactories, faultCapture)
                        : new HarnessAndroidARMEmulator(processName, rootDir, backendFactories, faultCapture);
            }
        };
        builder.setProcessName(processName);
        builder.addBackendFactory(factory);
        return builder.build();
    }

    private static Debugger createHeadlessDebugger(Emulator<?> emulator, FaultCapture faultCapture) {
        return (Debugger) Proxy.newProxyInstance(
                Debugger.class.getClassLoader(),
                new Class<?>[]{Debugger.class},
                (proxy, method, args) -> {
                    String name = method.getName();
                    switch (name) {
                        case "debug" -> {
                            String reason = (args != null && args.length > 0 && args[0] != null)
                                    ? String.valueOf(args[0])
                                    : "debugger_break";
                            if (faultCapture != null && !faultCapture.captured && !faultCapture.hasJniFault()) {
                                faultCapture.recordDebuggerTrap(emulator, "debugger_break", reason, null);
                            }
                            try {
                                emulator.getBackend().emu_stop();
                            } catch (Throwable ignored) {
                            }
                            return null;
                        }
                        case "brk" -> {
                            UnidbgPointer pcPtr = (args != null && args.length > 0 && args[0] instanceof UnidbgPointer p)
                                    ? p : null;
                            int code = (args != null && args.length > 1 && args[1] instanceof Number n)
                                    ? n.intValue() : 0;
                            if (faultCapture != null && !faultCapture.hasJniFault()) {
                                faultCapture.recordDebuggerTrap(
                                        emulator, "trap_brk", "brk #" + code, pcPtr != null ? pcPtr.peer : null
                                );
                            }
                            try {
                                emulator.getBackend().emu_stop();
                            } catch (Throwable ignored) {
                            }
                            return null;
                        }
                        case "onBreak" -> {
                            Long addr = (args != null && args.length > 1 && args[1] instanceof Number n)
                                    ? n.longValue() : null;
                            if (faultCapture != null && !faultCapture.captured && !faultCapture.hasJniFault()) {
                                faultCapture.recordDebuggerTrap(emulator, "breakpoint", "onBreak", addr);
                            }
                            try {
                                emulator.getBackend().emu_stop();
                            } catch (Throwable ignored) {
                            }
                            return null;
                        }
                        case "isDebugging", "hasRunnable", "removeBreakPoint" -> {
                            return Boolean.FALSE;
                        }
                        case "getBreakPoints" -> {
                            return Collections.emptyMap();
                        }
                        case "run" -> {
                            if (args != null && args.length == 1 && args[0] instanceof DebugRunnable<?> dr) {
                                return dr.runWithArgs(new String[0]);
                            }
                            return null;
                        }
                        case "equals" -> {
                            return proxy == (args != null && args.length > 0 ? args[0] : null);
                        }
                        case "hashCode" -> {
                            return System.identityHashCode(proxy);
                        }
                        case "toString" -> {
                            return "HeadlessDebugger";
                        }
                        default -> {
                            Class<?> rt = method.getReturnType();
                            if (rt == boolean.class) {
                                return Boolean.FALSE;
                            }
                            if (rt == int.class) {
                                return 0;
                            }
                            if (rt == long.class) {
                                return 0L;
                            }
                            return null;
                        }
                    }
                }
        );
    }

    private static void handleInterceptedSyscallThrowable(
            Emulator<?> emulator,
            Backend backend,
            FaultCapture faultCapture,
            int intno,
            int swi,
            long prePc,
            boolean hasPrePc,
            long preLr,
            boolean hasPreLr,
            Throwable t
    ) {
        if (faultCapture != null) {
            if (t instanceof UnsupportedOperationException uoe
                    && faultCapture.ruleJni != null
                    && !faultCapture.ruleJni.getMissingJni().isEmpty()) {
                faultCapture.missingJniException = uoe;
            } else if (isJniThrowable(t)) {
                faultCapture.recordJniFaultWithRegs(t, prePc, hasPrePc, preLr, hasPreLr, intno, swi);
            } else {
                faultCapture.recordSyscallFaultWithRegs(t, prePc, hasPrePc, preLr, hasPreLr, intno, swi);
            }
        }
        try {
            backend.emu_stop();
        } catch (Throwable ignored) {
        }
    }

    private static long readRegSafe(Backend backend, int regConst, long mask, boolean[] okOut) {
        try {
            Number n = backend.reg_read(regConst);
            if (n != null) {
                okOut[0] = true;
                return n.longValue() & mask;
            }
        } catch (Throwable ignored) {
        }
        okOut[0] = false;
        return 0L;
    }

    private static final class HarnessAndroidARM64Emulator extends AndroidARM64Emulator {
        private final FaultCapture faultCapture;
        private Debugger headlessDebugger;

        HarnessAndroidARM64Emulator(
                String processName,
                File rootDir,
                Collection<BackendFactory> backendFactories,
                FaultCapture faultCapture
        ) {
            super(processName, rootDir, backendFactories);
            this.faultCapture = faultCapture;
        }

        @Override
        protected Debugger createConsoleDebugger() {
            if (headlessDebugger == null) {
                headlessDebugger = createHeadlessDebugger(this, faultCapture);
            }
            return headlessDebugger;
        }

        @Override
        protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svcMemory) {
            final Emulator<?> self = this;
            ARM64SyscallHandler handler = new ARM64SyscallHandler(svcMemory) {
                @Override
                public void hook(Backend backend, int intno, int swi, Object user) {
                    boolean[] hasPc = new boolean[1];
                    boolean[] hasLr = new boolean[1];
                    long prePc = readRegSafe(backend, Arm64Const.UC_ARM64_REG_PC, -1L, hasPc);
                    long preLr = readRegSafe(backend, Arm64Const.UC_ARM64_REG_LR, -1L, hasLr);
                    try {
                        super.hook(backend, intno, swi, user);
                    } catch (LongJumpException | StopEmulatorException e) {
                        throw e;
                    } catch (Throwable t) {
                        handleInterceptedSyscallThrowable(
                                self, backend, faultCapture, intno, swi, prePc, hasPc[0], preLr, hasLr[0], t
                        );
                    }
                }
            };
            handler.setBreaker(createConsoleDebugger());
            return handler;
        }
    }

    private static final class HarnessAndroidARMEmulator extends AndroidARMEmulator {
        private final FaultCapture faultCapture;
        private Debugger headlessDebugger;

        HarnessAndroidARMEmulator(
                String processName,
                File rootDir,
                Collection<BackendFactory> backendFactories,
                FaultCapture faultCapture
        ) {
            super(processName, rootDir, backendFactories);
            this.faultCapture = faultCapture;
        }

        @Override
        protected Debugger createConsoleDebugger() {
            if (headlessDebugger == null) {
                headlessDebugger = createHeadlessDebugger(this, faultCapture);
            }
            return headlessDebugger;
        }

        @Override
        protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svcMemory) {
            final Emulator<?> self = this;
            ARM32SyscallHandler handler = new ARM32SyscallHandler(svcMemory) {
                @Override
                public void hook(Backend backend, int intno, int swi, Object user) {
                    boolean[] hasPc = new boolean[1];
                    boolean[] hasLr = new boolean[1];
                    long prePc = readRegSafe(backend, ArmConst.UC_ARM_REG_PC, 0xFFFFFFFFL, hasPc);
                    long preLr = readRegSafe(backend, ArmConst.UC_ARM_REG_LR, 0xFFFFFFFFL, hasLr);
                    try {
                        super.hook(backend, intno, swi, user);
                    } catch (LongJumpException | StopEmulatorException e) {
                        throw e;
                    } catch (Throwable t) {
                        handleInterceptedSyscallThrowable(
                                self, backend, faultCapture, intno, swi, prePc, hasPc[0], preLr, hasLr[0], t
                        );
                    }
                }
            };
            handler.setBreaker(createConsoleDebugger());
            return handler;
        }
    }

    private static final class HarnessDarwinARM64Emulator extends DarwinARM64Emulator {
        private final FaultCapture faultCapture;
        private Debugger headlessDebugger;

        HarnessDarwinARM64Emulator(
                String processName,
                File rootDir,
                Collection<BackendFactory> backendFactories,
                FaultCapture faultCapture,
                String... envs
        ) {
            super(processName, rootDir, backendFactories, envs);
            this.faultCapture = faultCapture;
        }

        @Override
        protected Debugger createConsoleDebugger() {
            if (headlessDebugger == null) {
                headlessDebugger = createHeadlessDebugger(this, faultCapture);
            }
            return headlessDebugger;
        }

        @Override
        protected UnixSyscallHandler<DarwinFileIO> createSyscallHandler(SvcMemory svcMemory) {
            final Emulator<?> self = this;
            com.github.unidbg.ios.ARM64SyscallHandler handler = new com.github.unidbg.ios.ARM64SyscallHandler(svcMemory) {
                @Override
                public void hook(Backend backend, int intno, int swi, Object user) {
                    boolean[] hasPc = new boolean[1];
                    boolean[] hasLr = new boolean[1];
                    long prePc = readRegSafe(backend, Arm64Const.UC_ARM64_REG_PC, -1L, hasPc);
                    long preLr = readRegSafe(backend, Arm64Const.UC_ARM64_REG_LR, -1L, hasLr);
                    try {
                        super.hook(backend, intno, swi, user);
                    } catch (LongJumpException | StopEmulatorException e) {
                        throw e;
                    } catch (Throwable t) {
                        handleInterceptedSyscallThrowable(
                                self, backend, faultCapture, intno, swi, prePc, hasPc[0], preLr, hasLr[0], t
                        );
                    }
                }
            };
            handler.setBreaker(createConsoleDebugger());
            return handler;
        }
    }

    private static final class HarnessDarwinARMEmulator extends DarwinARMEmulator {
        private final FaultCapture faultCapture;
        private Debugger headlessDebugger;

        HarnessDarwinARMEmulator(
                String processName,
                File rootDir,
                Collection<BackendFactory> backendFactories,
                FaultCapture faultCapture,
                String... envs
        ) {
            super(processName, rootDir, backendFactories, envs);
            this.faultCapture = faultCapture;
        }

        @Override
        protected Debugger createConsoleDebugger() {
            if (headlessDebugger == null) {
                headlessDebugger = createHeadlessDebugger(this, faultCapture);
            }
            return headlessDebugger;
        }

        @Override
        protected UnixSyscallHandler<DarwinFileIO> createSyscallHandler(SvcMemory svcMemory) {
            final Emulator<?> self = this;
            com.github.unidbg.ios.ARM32SyscallHandler handler = new com.github.unidbg.ios.ARM32SyscallHandler(svcMemory) {
                @Override
                public void hook(Backend backend, int intno, int swi, Object user) {
                    boolean[] hasPc = new boolean[1];
                    boolean[] hasLr = new boolean[1];
                    long prePc = readRegSafe(backend, ArmConst.UC_ARM_REG_PC, 0xFFFFFFFFL, hasPc);
                    long preLr = readRegSafe(backend, ArmConst.UC_ARM_REG_LR, 0xFFFFFFFFL, hasLr);
                    try {
                        super.hook(backend, intno, swi, user);
                    } catch (LongJumpException | StopEmulatorException e) {
                        throw e;
                    } catch (Throwable t) {
                        handleInterceptedSyscallThrowable(
                                self, backend, faultCapture, intno, swi, prePc, hasPc[0], preLr, hasLr[0], t
                        );
                    }
                }
            };
            handler.setBreaker(createConsoleDebugger());
            return handler;
        }
    }

    /** Per-invocation options (fault detection, Thumb entry, deferred temp-block free, pre_state registers). */
    private record CallOptions(
            FaultCapture faultCapture,
            boolean thumb,
            List<MemoryBlock> deferredFree,
            JsonObject preRegisters
    ) {
    }

    private InvokeOutcome invokeEntry(
            Emulator<?> emulator,
            VM vm,
            Module module,
            String platform,
            String entry,
            JsonArray rawArgs,
            boolean isStaticDefault,
            List<RegisteredNative> registeredNatives,
            String addressSpace,
            long ghidraImageBase,
            CallOptions opts
    ) {
        FaultCapture fc = opts != null ? opts.faultCapture() : null;
        long faultsBefore = fc != null ? fc.eventCount.get() : 0L;
        long jniFaultsBefore = fc != null ? fc.jniFaultCount.get() : 0L;
        InvokeOutcome outcome;
        try {
            outcome = invokeEntryInner(
                    emulator, vm, module, platform, entry, rawArgs, isStaticDefault, registeredNatives,
                    addressSpace, ghidraImageBase, opts
            );
        } catch (UnsupportedOperationException | IllegalArgumentException | JniFaultException | NativeFaultException e) {
            throw e;
        } catch (Throwable t) {
            if (fc != null && fc.missingJniException != null) {
                throw fc.missingJniException;
            }
            if ((fc != null && fc.jniFaultCount.get() > jniFaultsBefore) || isJniThrowable(t)) {
                if (fc != null && fc.jniFaultCount.get() == jniFaultsBefore) {
                    fc.recordJniFault(emulator, t, 2, 0);
                }
                String reason = fc != null && fc.jniFaultReason != null ? fc.jniFaultReason : safeMsg(t);
                throw new JniFaultException("JNI fault during entry '" + entry + "': " + reason);
            }
            throw t;
        }
        if (fc != null && fc.missingJniException != null) {
            throw fc.missingJniException;
        }
        if (fc != null && fc.jniFaultCount.get() > jniFaultsBefore) {
            throw new JniFaultException("JNI fault during entry '" + entry + "': " + fc.jniFaultReason);
        }
        if (fc != null && fc.eventCount.get() > faultsBefore) {
            // unidbg swallows CPU/memory faults inside emulate() and returns -1; never report that as success.
            StringBuilder sb = new StringBuilder("Guest fault during entry '").append(entry).append("': ");
            sb.append(fc.lastFaultType != null ? fc.lastFaultType : "invalid_memory_access");
            if (fc.lastFaultReason != null && !fc.lastFaultReason.isBlank()) {
                sb.append(" (").append(fc.lastFaultReason).append(")");
            } else {
                sb.append(String.format(" at vaddr 0x%x", fc.lastFaultVaddr));
            }
            if (fc.lastHasPc) {
                sb.append(String.format(", pc=0x%x", fc.lastPc));
                if (module != null && fc.lastPc >= module.base && fc.lastPc < module.base + module.size) {
                    sb.append(String.format(" (offset 0x%x)", fc.lastPc - module.base));
                }
            }
            sb.append(" (").append(fc.eventCount.get() - faultsBefore).append(" fault event(s))");
            throw new NativeFaultException(sb.toString());
        }
        return outcome;
    }

    private InvokeOutcome invokeEntryInner(
            Emulator<?> emulator,
            VM vm,
            Module module,
            String platform,
            String entry,
            JsonArray rawArgs,
            boolean isStaticDefault,
            List<RegisteredNative> registeredNatives,
            String addressSpace,
            long ghidraImageBase,
            CallOptions opts
    ) {
        boolean thumb = opts != null && opts.thumb();
        List<MemoryBlock> deferredFree = opts != null ? opts.deferredFree() : null;
        JsonObject preRegisters = opts != null ? opts.preRegisters() : null;
        // JNI signature invocation: "com/example/Foo->bar(Ljava/lang/String;)Ljava/lang/String;"
        // Optional prefix: "instance:com/example/Foo->bar(...)..." or "static:..."
        String effectiveEntry = entry.trim();
        boolean isStatic = isStaticDefault;
        if (effectiveEntry.startsWith("instance:")) {
            isStatic = false;
            effectiveEntry = effectiveEntry.substring("instance:".length()).trim();
        } else if (effectiveEntry.startsWith("static:")) {
            isStatic = true;
            effectiveEntry = effectiveEntry.substring("static:".length()).trim();
        }

        // 1. Explicit JNI arrow syntax: "class->method(sig)" or shorthand "class->method"
        if (vm != null && effectiveEntry.contains("->")) {
            int arrow = effectiveEntry.indexOf("->");
            String className = effectiveEntry.substring(0, arrow).trim().replace('.', '/');
            String methodPart = effectiveEntry.substring(arrow + 2).trim();
            if (!methodPart.contains("(")) {
                RegisteredNative matched = resolveRegisteredNative(
                        registeredNatives, className, methodPart, effectiveEntry
                );
                if (matched == null) {
                    throw new IllegalArgumentException(
                            "No registered native matches JNI shorthand '" + effectiveEntry
                                    + "' (registered count: " + registeredNatives.size() + ")"
                    );
                }
                className = matched.className.replace('.', '/');
                methodPart = matched.methodName + matched.signature;
            }
            DvmClass dvmClass = vm.resolveClass(className);
            Object[] jniArgs = convertJniArgs(vm, rawArgs);
            applyRegistersDirect(emulator, preRegisters);
            JsonElement ret = dispatchJniCall(emulator, dvmClass, methodPart, jniArgs, isStatic);
            return new InvokeOutcome(ret, null);
        }

        // 2. Single-point hex address resolution via module.getRegions()
        if (effectiveEntry.startsWith("0x") || effectiveEntry.startsWith("0X")) {
            long addr = Long.parseUnsignedLong(effectiveEntry.substring(2), 16);
            AddressResolution addrRes = resolveTargetAddress(addr, module, platform, addressSpace, ghidraImageBase);
            if (addrRes.error != null) {
                throw new IllegalArgumentException(addrRes.error);
            }
            long targetVa = addrRes.va;
            if (!emulator.is64Bit() && (thumb || (addr & 1L) != 0L)) {
                // ARM32 Thumb entry: preserve bit 0 so the backend starts in Thumb state
                targetVa |= 1L;
            }
            final long callVa = targetVa;
            return callNative(emulator, vm, rawArgs, deferredFree, preRegisters, callVa,
                    nativeArgs -> module.callFunction(emulator, callVa - module.base, nativeArgs));
        }

        // 3. Exported native symbol lookup
        Symbol sym = module.findSymbolByName(effectiveEntry, false);
        if (sym != null) {
            return callNative(emulator, vm, rawArgs, deferredFree, preRegisters, sym.getAddress(),
                    nativeArgs -> sym.call(emulator, nativeArgs));
        }

        // 4. Smart JNI dot-notation / shorthand auto-matching against registered_natives
        if (vm != null) {
            int paren = effectiveEntry.indexOf('(');
            if (paren > 0) {
                String beforeParen = effectiveEntry.substring(0, paren).trim();
                String sigPart = effectiveEntry.substring(paren).trim();
                int lastDot = beforeParen.lastIndexOf('.');
                if (lastDot > 0) {
                    String className = beforeParen.substring(0, lastDot).trim().replace('.', '/');
                    String methodName = beforeParen.substring(lastDot + 1).trim();
                    DvmClass dvmClass = vm.resolveClass(className);
                    Object[] jniArgs = convertJniArgs(vm, rawArgs);
                    applyRegistersDirect(emulator, preRegisters);
                    JsonElement ret = dispatchJniCall(emulator, dvmClass, methodName + sigPart, jniArgs, isStatic);
                    return new InvokeOutcome(ret, null);
                }
            } else {
                String classQuery = null;
                String methodQuery = effectiveEntry;
                int lastDot = effectiveEntry.lastIndexOf('.');
                if (lastDot > 0 && lastDot + 1 < effectiveEntry.length()) {
                    classQuery = effectiveEntry.substring(0, lastDot).trim().replace('.', '/');
                    methodQuery = effectiveEntry.substring(lastDot + 1).trim();
                }
                RegisteredNative matched = resolveRegisteredNative(
                        registeredNatives, classQuery, methodQuery, effectiveEntry
                );
                if (matched != null) {
                    DvmClass dvmClass = vm.resolveClass(matched.className.replace('.', '/'));
                    Object[] jniArgs = convertJniArgs(vm, rawArgs);
                    applyRegistersDirect(emulator, preRegisters);
                    JsonElement ret = dispatchJniCall(
                            emulator, dvmClass, matched.methodName + matched.signature, jniArgs, isStatic
                    );
                    return new InvokeOutcome(ret, null);
                }
            }
        }

        throw new IllegalArgumentException(
                "Symbol not found in target module"
                        + (vm != null ? " and no registered native matches" : "")
                        + ": " + effectiveEntry
        );
    }

    @FunctionalInterface
    private interface NativeInvoker {
        Number invoke(Object[] nativeArgs);
    }

    private InvokeOutcome callNative(
            Emulator<?> emulator,
            VM vm,
            JsonArray rawArgs,
            List<MemoryBlock> deferredFree,
            JsonObject preRegisters,
            long entryVa,
            NativeInvoker invoker
    ) {
        List<MemoryBlock> tempBlocks = new ArrayList<>();
        List<OutBufferSpec> outBufSpecs = new ArrayList<>();
        JsonArray materialized = new JsonArray();
        UnHook preHook = null;
        try {
            Object[] nativeArgs = convertNativeArgs(emulator, vm, rawArgs, tempBlocks, outBufSpecs, materialized);
            preHook = installPreRegisterHook(emulator, entryVa, preRegisters);
            Number retVal = invoker.invoke(nativeArgs);
            JsonElement retJson = serializeNativeReturn(emulator, retVal);
            JsonArray outBuffersJson = readOutBuffers(outBufSpecs);
            return new InvokeOutcome(retJson, outBuffersJson, materialized);
        } finally {
            if (preHook != null) {
                try {
                    preHook.unhook();
                } catch (Throwable ignored) {
                }
            }
            if (deferredFree != null) {
                // Keep temp blocks alive until read_memory / post-call inspection has run
                deferredFree.addAll(tempBlocks);
            } else {
                freeBlocks(tempBlocks);
            }
        }
    }

    private static void freeBlocks(List<MemoryBlock> blocks) {
        if (blocks == null) {
            return;
        }
        for (MemoryBlock block : blocks) {
            try {
                block.free();
            } catch (Throwable ignored) {
            }
        }
        blocks.clear();
    }

    /**
     * pre_state.registers: applied exactly at the first instruction of the entry via a one-shot code hook, so
     * values override unidbg's own argument marshaling (x0..x7 / r0..r3) when the caller explicitly asks.
     * Falls back to direct register writes when code hooks are unavailable.
     */
    private static UnHook installPreRegisterHook(Emulator<?> emulator, long entryVa, JsonObject regs) {
        if (regs == null || regs.size() == 0) {
            return null;
        }
        final boolean isArm32 = !emulator.is64Bit();
        final List<Map.Entry<ResolvedReg, Long>> writes = resolveRegisterWrites(regs, isArm32);
        final long hookVa = isArm32 ? (entryVa & ~1L) : entryVa;
        final AtomicBoolean fired = new AtomicBoolean(false);
        final AtomicReference<UnHook> ref = new AtomicReference<>(null);
        try {
            emulator.getBackend().hook_add_new(new CodeHook() {
                @Override
                public void hook(Backend b, long address, int size, Object user) {
                    if (fired.compareAndSet(false, true)) {
                        for (Map.Entry<ResolvedReg, Long> w : writes) {
                            b.reg_write(w.getKey().ucRegConst(), w.getValue());
                        }
                    }
                }

                @Override
                public void onAttach(UnHook unHook) {
                    ref.set(unHook);
                }

                @Override
                public void detach() {
                }
            }, hookVa, hookVa, null);
            return ref.get();
        } catch (Throwable t) {
            applyRegistersDirect(emulator, regs);
            return null;
        }
    }

    private static void applyRegistersDirect(Emulator<?> emulator, JsonObject regs) {
        if (regs == null || regs.size() == 0) {
            return;
        }
        boolean isArm32 = !emulator.is64Bit();
        Backend b = emulator.getBackend();
        for (Map.Entry<ResolvedReg, Long> w : resolveRegisterWrites(regs, isArm32)) {
            b.reg_write(w.getKey().ucRegConst(), w.getValue());
        }
    }

    private static List<Map.Entry<ResolvedReg, Long>> resolveRegisterWrites(JsonObject regs, boolean isArm32) {
        List<Map.Entry<ResolvedReg, Long>> out = new ArrayList<>();
        for (Map.Entry<String, JsonElement> e : regs.entrySet()) {
            ResolvedReg reg = resolveRegForWrite(e.getKey(), isArm32);
            if (reg == null) {
                throw new IllegalArgumentException("Unsupported register name: " + e.getKey());
            }
            long v = parseAddressOrLong(e.getValue());
            if (isArm32) {
                v &= 0xFFFFFFFFL;
            }
            out.add(Map.entry(reg, v));
        }
        return out;
    }

    private static ResolvedReg resolveRegForWrite(String rawName, boolean isArm32) {
        if (rawName == null) {
            return null;
        }
        String name = rawName.trim().toLowerCase(Locale.ROOT);
        if (!isArm32) {
            if ("pc".equals(name)) {
                return new ResolvedReg(Arm64Const.UC_ARM64_REG_PC, "pc");
            }
            if ("x30".equals(name) || "w30".equals(name)) {
                return new ResolvedReg(Arm64Const.UC_ARM64_REG_X30, "x30");
            }
        } else if ("cpsr".equals(name)) {
            return new ResolvedReg(ArmConst.UC_ARM_REG_CPSR, "cpsr");
        }
        return parseRegisterOverride(name, isArm32);
    }

    // ------------------------------------------------------------------------------------------------
    // pre_state / memory_writes
    // ------------------------------------------------------------------------------------------------

    private static final int MAX_MEMORY_WRITES = 256;
    private static final int MAX_NATIVE_HOOKS = 64;
    private static final int MAX_HOOK_EVENTS = 256;
    private static final int MAX_HOOK_DEREF_BYTES = 64;
    private static final int MAX_HOOK_WRITE_BYTES = 64 * 1024;
    private static final long DEFAULT_BATCH_SNAPSHOT_MB = 64L;
    private static final long MAX_BATCH_SNAPSHOT_MB = 256L;

    /** Collects memory_writes from top-level spec and pre_state.memory_writes (in that order). */
    private static JsonArray collectMemoryWrites(JsonObject spec) {
        JsonArray all = new JsonArray();
        if (hasNonNull(spec, "memory_writes")) {
            if (!spec.get("memory_writes").isJsonArray()) {
                throw new IllegalArgumentException("memory_writes must be a JSON array");
            }
            all.addAll(spec.getAsJsonArray("memory_writes"));
        }
        JsonObject pre = getPreState(spec);
        if (pre != null && hasNonNull(pre, "memory_writes")) {
            if (!pre.get("memory_writes").isJsonArray()) {
                throw new IllegalArgumentException("pre_state.memory_writes must be a JSON array");
            }
            all.addAll(pre.getAsJsonArray("memory_writes"));
        }
        if (all.size() > MAX_MEMORY_WRITES) {
            throw new IllegalArgumentException(
                    "memory_writes exceeds maximum entries (" + MAX_MEMORY_WRITES + "): " + all.size()
            );
        }
        return all;
    }

    private static JsonObject getPreState(JsonObject spec) {
        if (!hasNonNull(spec, "pre_state")) {
            return null;
        }
        if (!spec.get("pre_state").isJsonObject()) {
            throw new IllegalArgumentException("pre_state must be a JSON object");
        }
        return spec.getAsJsonObject("pre_state");
    }

    private static JsonObject getPreStateRegisters(JsonObject spec) {
        JsonObject pre = getPreState(spec);
        if (pre == null || !hasNonNull(pre, "registers")) {
            return null;
        }
        if (!pre.get("registers").isJsonObject()) {
            throw new IllegalArgumentException("pre_state.registers must be a JSON object");
        }
        JsonObject regs = pre.getAsJsonObject("registers");
        return regs.size() == 0 ? null : regs;
    }

    private static boolean isPageMapped(Backend backend, long page) {
        try {
            byte[] b = backend.mem_read(page, 1);
            return b != null && b.length == 1;
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * Writes caller-provided bytes into guest memory before the entry runs. Unmapped pages fail explicitly
     * unless {@code auto_map: true}, in which case they are mapped RW (anonymous, fixed) under a global cap.
     */
    private static JsonArray applyMemoryWrites(
            JsonArray writes,
            Emulator<?> emulator,
            Module module,
            String platform,
            String defaultAddressSpace,
            long ghidraImageBase
    ) {
        JsonArray results = new JsonArray();
        if (writes == null || writes.isEmpty()) {
            return results;
        }
        Backend backend = emulator.getBackend();
        Memory memory = emulator.getMemory();
        long pageSize = Math.max(0x1000L, emulator.getPageAlign());
        long totalBytes = 0L;
        long totalMapped = 0L;
        for (int i = 0; i < writes.size(); i++) {
            JsonElement el = writes.get(i);
            if (el == null || !el.isJsonObject()) {
                throw new IllegalArgumentException("memory_writes[" + i + "] must be a JSON object");
            }
            JsonObject obj = el.getAsJsonObject();
            if (!hasNonNull(obj, "address")) {
                throw new IllegalArgumentException("memory_writes[" + i + "] missing required field: address");
            }
            long raw = parseAddressOrLong(obj.get("address"));
            String space = hasNonNull(obj, "address_space") ? getAddressSpace(obj) : defaultAddressSpace;
            AddressResolution res = resolveTargetAddress(raw, module, platform, space, ghidraImageBase);
            if (res.error != null) {
                throw new IllegalArgumentException("memory_writes[" + i + "]: " + res.error);
            }
            byte[] data = extractByteArg(obj);
            if (data.length == 0) {
                throw new IllegalArgumentException("memory_writes[" + i + "] has no data (value_hex/value_b64/value)");
            }
            totalBytes = checkNativeAllocCap(totalBytes, data.length);
            boolean autoMap = hasNonNull(obj, "auto_map") && obj.get("auto_map").getAsBoolean();
            long va = res.va;
            long start = va & -pageSize;
            long end = (va + data.length + pageSize - 1) & -pageSize;
            long mappedHere = 0L;
            long runStart = -1L;
            for (long page = start; Long.compareUnsigned(page, end) < 0; page += pageSize) {
                boolean mapped = isPageMapped(backend, page);
                if (!mapped && runStart == -1L) {
                    runStart = page;
                }
                boolean last = Long.compareUnsigned(page + pageSize, end) >= 0;
                if (runStart != -1L && (mapped || last)) {
                    long runEnd = mapped ? page : page + pageSize;
                    long runLen = runEnd - runStart;
                    if (!autoMap) {
                        throw new IllegalArgumentException(String.format(
                                "memory_writes[%d]: target range 0x%x..0x%x is unmapped (set auto_map=true to map RW)",
                                i, runStart, runEnd));
                    }
                    totalMapped = checkNativeAllocCap(totalMapped, runLen);
                    int flags = "ios".equals(platform) ? (0x1000 | 0x10 | 0x02) : (0x20 | 0x10 | 0x02);
                    long got = memory.mmap2(runStart, (int) runLen, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE,
                            flags, -1, 0);
                    if (got != runStart) {
                        throw new IllegalArgumentException(String.format(
                                "memory_writes[%d]: auto_map at 0x%x failed (mmap returned 0x%x)", i, runStart, got));
                    }
                    mappedHere += runLen;
                    runStart = -1L;
                }
            }
            backend.mem_write(va, data);
            JsonObject r = new JsonObject();
            r.addProperty("index", i);
            r.addProperty("address", obj.get("address").isJsonPrimitive()
                    ? obj.get("address").getAsString() : String.format("0x%x", raw));
            r.addProperty("resolved_va", String.format("0x%x", va));
            r.addProperty("address_space", res.resolvedSpace);
            r.addProperty("byte_len", data.length);
            r.addProperty("head_hex", headHex(data));
            r.addProperty("auto_mapped_bytes", mappedHere);
            r.addProperty("status", "ok");
            results.add(r);
        }
        return results;
    }

    // ------------------------------------------------------------------------------------------------
    // Declarative native_hooks
    // ------------------------------------------------------------------------------------------------

    private static final class HookDef {
        int index;
        long va;
        String action;
        JsonObject spec;
        long maxHits;
        final AtomicLong hits = new AtomicLong(0L);
    }

    private static final class HookRuntime {
        final List<HookDef> defs = new ArrayList<>();
        final List<JsonObject> events = Collections.synchronizedList(new ArrayList<>());
        final AtomicBoolean truncated = new AtomicBoolean(false);
        final AtomicLong totalHits = new AtomicLong(0L);
        volatile int currentRow = -1;

        void record(JsonObject ev) {
            synchronized (events) {
                if (events.size() < MAX_HOOK_EVENTS) {
                    events.add(ev);
                } else {
                    truncated.set(true);
                }
            }
        }
    }

    private static boolean hasNativeHooks(JsonObject spec) {
        return hasNonNull(spec, "native_hooks")
                && spec.get("native_hooks").isJsonArray()
                && !spec.getAsJsonArray("native_hooks").isEmpty();
    }

    private static HookRuntime installNativeHooks(
            JsonObject spec,
            Emulator<?> emulator,
            Module module,
            String platform,
            String defaultAddressSpace,
            long ghidraImageBase
    ) {
        if (!hasNonNull(spec, "native_hooks")) {
            return null;
        }
        if (!spec.get("native_hooks").isJsonArray()) {
            throw new IllegalArgumentException("native_hooks must be a JSON array");
        }
        JsonArray arr = spec.getAsJsonArray("native_hooks");
        if (arr.isEmpty()) {
            return null;
        }
        if (arr.size() > MAX_NATIVE_HOOKS) {
            throw new IllegalArgumentException(
                    "native_hooks exceeds maximum (" + MAX_NATIVE_HOOKS + "): " + arr.size()
            );
        }
        final boolean isArm32 = !emulator.is64Bit();
        HookRuntime rt = new HookRuntime();
        for (int i = 0; i < arr.size(); i++) {
            JsonElement el = arr.get(i);
            if (el == null || !el.isJsonObject()) {
                throw new IllegalArgumentException("native_hooks[" + i + "] must be a JSON object");
            }
            JsonObject h = el.getAsJsonObject();
            if (!hasNonNull(h, "address")) {
                throw new IllegalArgumentException("native_hooks[" + i + "] missing required field: address");
            }
            String action = getString(h, "action", "tap").trim().toLowerCase(Locale.ROOT);
            if (!"replace".equals(action) && !"tap".equals(action) && !"set".equals(action) && !"skip".equals(action)) {
                throw new IllegalArgumentException(
                        "native_hooks[" + i + "] unsupported action '" + action + "' (expected replace, tap, set, skip)"
                );
            }
            long raw = parseAddressOrLong(h.get("address"));
            String space = hasNonNull(h, "address_space") ? getAddressSpace(h) : defaultAddressSpace;
            AddressResolution res = resolveTargetAddress(raw, module, platform, space, ghidraImageBase);
            if (res.error != null) {
                throw new IllegalArgumentException("native_hooks[" + i + "]: " + res.error);
            }
            // Validate declarative payloads up-front so malformed hooks fail the request instead of mid-run
            if (hasNonNull(h, "registers")) {
                if (!h.get("registers").isJsonObject()) {
                    throw new IllegalArgumentException("native_hooks[" + i + "].registers must be a JSON object");
                }
                resolveRegisterWrites(h.getAsJsonObject("registers"), isArm32);
            }
            HookDef def = new HookDef();
            def.index = i;
            def.va = isArm32 ? (res.va & ~1L) : res.va;
            def.action = action;
            def.spec = h;
            def.maxHits = Math.max(0L, getLong(h, "max_hits", 0L));
            rt.defs.add(def);
            try {
                emulator.getBackend().hook_add_new(new CodeHook() {
                    @Override
                    public void hook(Backend b, long address, int size, Object user) {
                        onNativeHook(emulator, b, module, rt, def, address, size, isArm32);
                    }

                    @Override
                    public void onAttach(UnHook unHook) {
                    }

                    @Override
                    public void detach() {
                    }
                }, def.va, def.va, null);
            } catch (Throwable t) {
                throw new IllegalArgumentException(
                        "native_hooks[" + i + "] could not be installed (requires unicorn2 code hooks): " + safeMsg(t)
                );
            }
        }
        return rt;
    }

    private static void onNativeHook(
            Emulator<?> emulator,
            Backend b,
            Module module,
            HookRuntime rt,
            HookDef def,
            long address,
            int size,
            boolean isArm32
    ) {
        if (def.maxHits > 0 && def.hits.get() >= def.maxHits) {
            return;
        }
        long callIndex = def.hits.getAndIncrement();
        rt.totalHits.incrementAndGet();
        JsonObject ev = new JsonObject();
        ev.addProperty("hook_index", def.index);
        ev.addProperty("address", String.format("0x%x", address));
        if (module != null && address >= module.base && address < module.base + module.size) {
            ev.addProperty("offset", String.format("0x%x", address - module.base));
        }
        ev.addProperty("action", def.action);
        ev.addProperty("call_index", callIndex);
        if (rt.currentRow >= 0) {
            ev.addProperty("row", rt.currentRow);
        }
        JsonObject h = def.spec;
        try {
            ev.add("regs", readHookRegs(b, isArm32));
            if (hasNonNull(h, "deref_args") && h.get("deref_args").isJsonArray()) {
                int derefLen = (int) clamp(getLong(h, "deref_len", MAX_HOOK_DEREF_BYTES), 1L, MAX_HOOK_DEREF_BYTES);
                JsonArray previews = new JsonArray();
                for (JsonElement idxEl : h.getAsJsonArray("deref_args")) {
                    int argIdx = (int) parseAddressOrLong(idxEl);
                    previews.add(previewPointerArg(b, argIdx, derefLen, isArm32));
                }
                ev.add("ptr_previews", previews);
            }
            switch (def.action) {
                case "tap":
                    break;
                case "set": {
                    if (hasNonNull(h, "registers")) {
                        for (Map.Entry<ResolvedReg, Long> w : resolveRegisterWrites(h.getAsJsonObject("registers"), isArm32)) {
                            b.reg_write(w.getKey().ucRegConst(), w.getValue());
                        }
                    }
                    if (hasNonNull(h, "memory") && h.get("memory").isJsonArray()) {
                        for (JsonElement mEl : h.getAsJsonArray("memory")) {
                            JsonObject m = mEl.getAsJsonObject();
                            long mva = parseAddressOrLong(m.get("address"));
                            byte[] data = extractByteArg(m);
                            if (data.length > MAX_HOOK_WRITE_BYTES) {
                                throw new IllegalArgumentException("hook memory write exceeds " + MAX_HOOK_WRITE_BYTES);
                            }
                            b.mem_write(mva, data);
                        }
                    }
                    if (hasNonNull(h, "write_arg_buf")) {
                        applyWriteArgBuf(b, h.get("write_arg_buf"), isArm32);
                    }
                    break;
                }
                case "skip": {
                    boolean thumb = isArm32 && isThumbState(b);
                    int insnSize = size > 0 ? size : (thumb ? 2 : 4);
                    long next = address + insnSize;
                    writePc(b, thumb ? (next | 1L) : next, isArm32);
                    ev.addProperty("next_pc", String.format("0x%x", next));
                    break;
                }
                case "replace": {
                    if (hasNonNull(h, "write_arg_buf")) {
                        applyWriteArgBuf(b, h.get("write_arg_buf"), isArm32);
                    }
                    long ret = hasNonNull(h, "ret_value") ? parseAddressOrLong(h.get("ret_value")) : 0L;
                    if (isArm32) {
                        b.reg_write(ArmConst.UC_ARM_REG_R0, ret & 0xFFFFFFFFL);
                        if (hasNonNull(h, "ret_value_hi")) {
                            b.reg_write(ArmConst.UC_ARM_REG_R1, parseAddressOrLong(h.get("ret_value_hi")) & 0xFFFFFFFFL);
                        }
                        long lr = b.reg_read(ArmConst.UC_ARM_REG_LR).longValue() & 0xFFFFFFFFL;
                        writePc(b, lr, true);
                        ev.addProperty("return_to", String.format("0x%x", lr));
                    } else {
                        b.reg_write(Arm64Const.UC_ARM64_REG_X0, ret);
                        long lr = b.reg_read(Arm64Const.UC_ARM64_REG_X30).longValue();
                        writePc(b, lr, false);
                        ev.addProperty("return_to", String.format("0x%x", lr));
                    }
                    ev.addProperty("ret_value", String.format("0x%x", ret));
                    break;
                }
                default:
                    break;
            }
            ev.addProperty("applied", true);
        } catch (Throwable t) {
            ev.addProperty("applied", false);
            ev.addProperty("error", safeMsg(t));
        }
        rt.record(ev);
    }

    private static boolean isThumbState(Backend b) {
        try {
            Number cpsr = b.reg_read(ArmConst.UC_ARM_REG_CPSR);
            return cpsr != null && (cpsr.longValue() & 0x20L) != 0L;
        } catch (Throwable t) {
            return false;
        }
    }

    private static void writePc(Backend b, long pc, boolean isArm32) {
        if (isArm32) {
            // Unicorn derives the Thumb state from bit 0 of the written PC
            b.reg_write(ArmConst.UC_ARM_REG_PC, pc & 0xFFFFFFFFL);
        } else {
            b.reg_write(Arm64Const.UC_ARM64_REG_PC, pc);
        }
    }

    private static JsonObject readHookRegs(Backend b, boolean isArm32) {
        JsonObject regs = new JsonObject();
        if (isArm32) {
            for (int r = 0; r < 4; r++) {
                regs.addProperty("r" + r, String.format("0x%x", b.reg_read(ARM32_R_REGS[r]).longValue() & 0xFFFFFFFFL));
            }
            regs.addProperty("sp", String.format("0x%x", b.reg_read(ArmConst.UC_ARM_REG_SP).longValue() & 0xFFFFFFFFL));
            regs.addProperty("lr", String.format("0x%x", b.reg_read(ArmConst.UC_ARM_REG_LR).longValue() & 0xFFFFFFFFL));
        } else {
            for (int r = 0; r < 8; r++) {
                regs.addProperty("x" + r, String.format("0x%x", b.reg_read(ARM64_X_REGS[r]).longValue()));
            }
            regs.addProperty("sp", String.format("0x%x", b.reg_read(Arm64Const.UC_ARM64_REG_SP).longValue()));
            regs.addProperty("lr", String.format("0x%x", b.reg_read(Arm64Const.UC_ARM64_REG_X30).longValue()));
        }
        return regs;
    }

    /** Reads the AAPCS argument value at index (registers first, then stack slots). */
    private static long readArgValue(Backend b, int argIdx, boolean isArm32) {
        if (argIdx < 0) {
            throw new IllegalArgumentException("Negative arg index: " + argIdx);
        }
        if (isArm32) {
            if (argIdx < 4) {
                return b.reg_read(ARM32_R_REGS[argIdx]).longValue() & 0xFFFFFFFFL;
            }
            long sp = b.reg_read(ArmConst.UC_ARM_REG_SP).longValue() & 0xFFFFFFFFL;
            return readLittleEndian32(b.mem_read(sp + 4L * (argIdx - 4), 4)) & 0xFFFFFFFFL;
        }
        if (argIdx < 8) {
            return b.reg_read(ARM64_X_REGS[argIdx]).longValue();
        }
        long sp = b.reg_read(Arm64Const.UC_ARM64_REG_SP).longValue();
        byte[] raw = b.mem_read(sp + 8L * (argIdx - 8), 8);
        long v = 0L;
        for (int k = 7; k >= 0; k--) {
            v = (v << 8) | (raw[k] & 0xFFL);
        }
        return v;
    }

    private static JsonObject previewPointerArg(Backend b, int argIdx, int len, boolean isArm32) {
        JsonObject p = new JsonObject();
        p.addProperty("arg_index", argIdx);
        long ptr;
        try {
            ptr = readArgValue(b, argIdx, isArm32);
        } catch (Throwable t) {
            p.addProperty("error", "arg_unreadable: " + safeMsg(t));
            return p;
        }
        p.addProperty("ptr", String.format("0x%x", ptr));
        byte[] data = null;
        int tryLen = len;
        while (tryLen > 0 && data == null) {
            try {
                data = b.mem_read(ptr, tryLen);
            } catch (Throwable t) {
                // Shrink to the end of the current page, then give up
                long pageEnd = (ptr | 0xFFFL) + 1L;
                int toPageEnd = (int) Math.min(len, pageEnd - ptr);
                tryLen = (tryLen > toPageEnd) ? toPageEnd : 0;
            }
        }
        if (data == null) {
            p.addProperty("error", "unmapped_or_unreadable");
            return p;
        }
        p.addProperty("hex", bytesToHex(data));
        int nul = 0;
        while (nul < data.length && data[nul] != 0) {
            nul++;
        }
        String utf8 = new String(data, 0, nul, StandardCharsets.UTF_8);
        if (!utf8.isEmpty() && isMostlyPrintable(utf8)) {
            p.addProperty("utf8", utf8);
        }
        return p;
    }

    private static void applyWriteArgBuf(Backend b, JsonElement spec, boolean isArm32) {
        List<JsonObject> items = new ArrayList<>();
        if (spec.isJsonArray()) {
            for (JsonElement e : spec.getAsJsonArray()) {
                items.add(e.getAsJsonObject());
            }
        } else if (spec.isJsonObject()) {
            items.add(spec.getAsJsonObject());
        } else {
            throw new IllegalArgumentException("write_arg_buf must be an object or array of objects");
        }
        for (JsonObject item : items) {
            int argIdx = (int) getLong(item, "arg_index", 0L);
            byte[] data = extractByteArg(item);
            if (data.length > MAX_HOOK_WRITE_BYTES) {
                throw new IllegalArgumentException("write_arg_buf exceeds " + MAX_HOOK_WRITE_BYTES + " bytes");
            }
            long ptr = readArgValue(b, argIdx, isArm32) + getLong(item, "offset", 0L);
            if (ptr == 0L) {
                throw new IllegalArgumentException("write_arg_buf target arg " + argIdx + " is NULL");
            }
            b.mem_write(ptr, data);
        }
    }

    private static void attachHookTelemetry(JsonObject response, HookRuntime rt) {
        if (rt == null) {
            return;
        }
        JsonArray events = new JsonArray();
        synchronized (rt.events) {
            for (JsonObject ev : rt.events) {
                events.add(ev);
            }
        }
        response.add("hook_events", events);
        response.addProperty("hook_events_truncated", rt.truncated.get());
        JsonArray installed = new JsonArray();
        for (HookDef d : rt.defs) {
            JsonObject o = new JsonObject();
            o.addProperty("index", d.index);
            o.addProperty("va", String.format("0x%x", d.va));
            o.addProperty("action", d.action);
            o.addProperty("hits", d.hits.get());
            installed.add(o);
        }
        response.add("hooks_installed", installed);
    }

    // ------------------------------------------------------------------------------------------------
    // batch_oracle isolation
    // ------------------------------------------------------------------------------------------------

    private record MemSnapshot(long base, byte[] data) {
    }

    /**
     * Snapshots every writable mapped region (module .data/.bss, heap, anonymous maps), module regions first,
     * then smaller regions first, bounded by {@code capBytes}. {@code truncated[0]} is set if any writable
     * region had to be skipped.
     */
    private static List<MemSnapshot> snapshotWritableMemory(
            Emulator<?> emulator,
            Module module,
            long capBytes,
            boolean[] truncated
    ) {
        Backend backend = emulator.getBackend();
        List<long[]> ranges = new ArrayList<>();
        Collection<com.github.unidbg.memory.MemoryMap> maps = null;
        try {
            maps = emulator.getMemory().getMemoryMap();
        } catch (Throwable ignored) {
        }
        if (maps != null) {
            for (com.github.unidbg.memory.MemoryMap m : maps) {
                if (m != null && (m.prot & UnicornConst.UC_PROT_WRITE) != 0 && m.size > 0) {
                    ranges.add(new long[]{m.base, m.size});
                }
            }
        }
        if (module != null && module.getRegions() != null) {
            for (MemRegion reg : module.getRegions()) {
                if (reg != null && (reg.perms & UnicornConst.UC_PROT_WRITE) != 0 && reg.end > reg.begin) {
                    boolean covered = false;
                    for (long[] r : ranges) {
                        if (reg.begin >= r[0] && reg.end <= r[0] + r[1]) {
                            covered = true;
                            break;
                        }
                    }
                    if (!covered) {
                        ranges.add(new long[]{reg.begin, reg.end - reg.begin});
                    }
                }
            }
        }
        final long modBase = module != null ? module.base : 0L;
        final long modEnd = module != null ? module.base + module.size : 0L;
        ranges.sort((a, b) -> {
            boolean am = a[0] < modEnd && a[0] + a[1] > modBase;
            boolean bm = b[0] < modEnd && b[0] + b[1] > modBase;
            if (am != bm) {
                return am ? -1 : 1;
            }
            return Long.compare(a[1], b[1]);
        });
        List<MemSnapshot> snaps = new ArrayList<>();
        long total = 0L;
        for (long[] r : ranges) {
            if (total + r[1] > capBytes || r[1] > Integer.MAX_VALUE) {
                truncated[0] = true;
                continue;
            }
            try {
                byte[] data = backend.mem_read(r[0], r[1]);
                snaps.add(new MemSnapshot(r[0], data));
                total += r[1];
            } catch (Throwable t) {
                truncated[0] = true;
            }
        }
        return snaps;
    }

    private static int restoreWritableMemory(Backend backend, List<MemSnapshot> snaps) {
        int failures = 0;
        for (MemSnapshot s : snaps) {
            try {
                backend.mem_write(s.base(), s.data());
            } catch (Throwable t) {
                failures++;
            }
        }
        return failures;
    }

    private static Map<Integer, byte[]> outBufferBytes(JsonArray outBuffers) {
        Map<Integer, byte[]> map = new LinkedHashMap<>();
        if (outBuffers == null) {
            return map;
        }
        for (JsonElement e : outBuffers) {
            try {
                JsonObject o = e.getAsJsonObject();
                byte[] data;
                if (hasNonNull(o, "hex")) {
                    data = hexToBytes(o.get("hex").getAsString());
                } else if (hasNonNull(o, "base64")) {
                    data = Base64.getDecoder().decode(o.get("base64").getAsString());
                } else {
                    data = new byte[0];
                }
                map.put(o.get("index").getAsInt(), data);
            } catch (Throwable ignored) {
                // malformed entry: never let diff bookkeeping turn a successful row into a failure
            }
        }
        return map;
    }

    /** Compact byte-level diff of a row's return value and out buffers against row 0. */
    private static JsonObject diffFromRow0(
            JsonElement row0Result,
            Map<Integer, byte[]> row0Bufs,
            JsonElement rowResult,
            Map<Integer, byte[]> rowBufs
    ) {
        JsonObject d = new JsonObject();
        boolean retChanged = !String.valueOf(row0Result).equals(String.valueOf(rowResult));
        d.addProperty("ret_changed", retChanged);
        boolean outChanged = false;
        JsonArray perBuf = new JsonArray();
        JsonArray compact = new JsonArray();
        if (row0Bufs == null) {
            row0Bufs = Collections.emptyMap();
        }
        if (rowBufs == null) {
            rowBufs = Collections.emptyMap();
        }
        Set<Integer> keys = new LinkedHashSet<>(row0Bufs.keySet());
        keys.addAll(rowBufs.keySet());
        for (Integer k : keys) {
            byte[] a = row0Bufs.get(k);
            byte[] b = rowBufs.get(k);
            JsonObject bd = new JsonObject();
            bd.addProperty("index", k);
            if (a == null || b == null) {
                bd.addProperty("missing_in", a == null ? "row0" : "row");
                outChanged = true;
                perBuf.add(bd);
                JsonObject cb = new JsonObject();
                cb.addProperty("index", k);
                cb.addProperty("differing_bytes", Math.max(a == null ? 0 : a.length, b == null ? 0 : b.length));
                cb.addProperty("first_diff_offset", 0);
                cb.addProperty("missing_in", a == null ? "row0" : "row");
                compact.add(cb);
                continue;
            }
            int n = Math.max(a.length, b.length);
            int diffCount = 0;
            int firstDiff = -1;
            for (int i = 0; i < n; i++) {
                int av = i < a.length ? (a[i] & 0xFF) : -1;
                int bv = i < b.length ? (b[i] & 0xFF) : -1;
                if (av != bv) {
                    diffCount++;
                    if (firstDiff < 0) {
                        firstDiff = i;
                    }
                }
            }
            bd.addProperty("changed", diffCount > 0);
            bd.addProperty("differing_bytes", diffCount);
            if (firstDiff >= 0) {
                bd.addProperty("first_diff_offset", firstDiff);
                outChanged = true;
            }
            if (a.length != b.length) {
                bd.addProperty("size_changed", true);
            }
            perBuf.add(bd);
            JsonObject cb = new JsonObject();
            cb.addProperty("index", k);
            cb.addProperty("differing_bytes", diffCount);
            cb.addProperty("first_diff_offset", firstDiff);
            compact.add(cb);
        }
        d.addProperty("out_changed", outChanged);
        d.addProperty("changed", retChanged || outChanged);
        d.add("buffers", compact);
        if (!perBuf.isEmpty()) {
            d.add("out_buffers", perBuf);
        }
        return d;
    }

    private static String getAddressSpace(JsonObject obj) {
        if (obj == null || !hasNonNull(obj, "address_space")) {
            return "auto";
        }
        String raw = obj.get("address_space").getAsString().trim().toLowerCase(Locale.ROOT);
        if (raw.isEmpty()) {
            return "auto";
        }
        if (!"auto".equals(raw) && !"ghidra_va".equals(raw)
                && !"runtime_va".equals(raw) && !"offset".equals(raw)) {
            throw new IllegalArgumentException(
                    "Unsupported address_space '" + raw + "'; expected auto, ghidra_va, runtime_va, or offset"
            );
        }
        return raw;
    }

    private static long getGhidraImageBase(JsonObject spec) {
        if (spec == null || !hasNonNull(spec, "ghidra_image_base")) {
            return 0L;
        }
        try {
            long val = parseAddressOrLong(spec.get("ghidra_image_base"));
            return Long.compareUnsigned(val, 0L) > 0 ? val : 0L;
        } catch (Exception ignored) {
            return 0L;
        }
    }

    private static long effectiveModuleBase(Module module) {
        if (module == null) {
            return 0L;
        }
        if (module.base != 0L) {
            return module.base;
        }
        long minBegin = -1L;
        List<MemRegion> regions = module.getRegions();
        if (regions != null) {
            for (MemRegion reg : regions) {
                if (reg == null || (reg.perms & UnicornConst.UC_PROT_READ) == 0) {
                    continue;
                }
                if (Long.compareUnsigned(reg.end, reg.begin) <= 0) {
                    continue;
                }
                if (minBegin == -1L || Long.compareUnsigned(reg.begin, minBegin) < 0) {
                    minBegin = reg.begin;
                }
            }
        }
        return minBegin != -1L ? minBegin : module.base;
    }

    private static boolean isMappedInModuleRegions(long va, Module module) {
        if (module == null) {
            return false;
        }
        List<MemRegion> regions = module.getRegions();
        boolean sawReadableRegion = false;
        if (regions != null && !regions.isEmpty()) {
            for (MemRegion reg : regions) {
                if (reg == null || (reg.perms & UnicornConst.UC_PROT_READ) == 0) {
                    continue;
                }
                if (Long.compareUnsigned(reg.end, reg.begin) <= 0) {
                    continue;
                }
                sawReadableRegion = true;
                if (Long.compareUnsigned(va, reg.begin) >= 0 && Long.compareUnsigned(va, reg.end) < 0) {
                    return true;
                }
            }
            if (sawReadableRegion) {
                return false;
            }
        }
        long modEnd = module.base + module.size;
        return Long.compareUnsigned(va, module.base) >= 0 && Long.compareUnsigned(va, modEnd) < 0;
    }

    private static final class AddressResolution {
        final long va;
        final String resolvedSpace;
        final boolean inModuleRegions;
        final boolean ambiguous;
        final long alternateVa;
        final String error;

        AddressResolution(
                long va,
                String resolvedSpace,
                boolean inModuleRegions,
                boolean ambiguous,
                long alternateVa,
                String error
        ) {
            this.va = va;
            this.resolvedSpace = resolvedSpace;
            this.inModuleRegions = inModuleRegions;
            this.ambiguous = ambiguous;
            this.alternateVa = alternateVa;
            this.error = error;
        }
    }

    private static AddressResolution resolveTargetAddress(
            long addr,
            Module module,
            String platform,
            String addressSpace,
            long ghidraImageBase
    ) {
        String space = (addressSpace == null || addressSpace.isBlank())
                ? "auto"
                : addressSpace.trim().toLowerCase(Locale.ROOT);
        long effBase = effectiveModuleBase(module);
        long effGhidraBase = ghidraImageBase > 0L
                ? ghidraImageBase
                : ("ios".equals(platform) ? 0x100000000L : 0L);

        if ("runtime_va".equals(space)) {
            boolean inMod = isMappedInModuleRegions(addr, module);
            return new AddressResolution(addr, "runtime_va", inMod, false, 0L, null);
        }
        if ("offset".equals(space)) {
            long va = effBase + addr;
            boolean inMod = isMappedInModuleRegions(va, module);
            return new AddressResolution(va, "offset", inMod, false, 0L, null);
        }
        if ("ghidra_va".equals(space)) {
            if (effGhidraBase > 0L && Long.compareUnsigned(addr, effGhidraBase) < 0) {
                return new AddressResolution(
                        0L,
                        "ghidra_va",
                        false,
                        false,
                        0L,
                        String.format(
                                "Address 0x%x is below ghidra_image_base 0x%x for address_space='ghidra_va'",
                                addr, effGhidraBase
                        )
                );
            }
            long va = effGhidraBase > 0L ? (effBase + (addr - effGhidraBase)) : (effBase + addr);
            boolean inMod = isMappedInModuleRegions(va, module);
            return new AddressResolution(va, "ghidra_va", inMod, false, 0L, null);
        }

        // "auto" mode: resolve ONCE against actual module.getRegions()
        // 1. Direct runtime VA inside a readable mapped module region
        if (isMappedInModuleRegions(addr, module)) {
            return new AddressResolution(addr, "runtime_va", true, false, 0L, null);
        }

        // 2. Module-relative offset candidate
        long offsetVa = effBase + addr;
        boolean offsetValid = Long.compareUnsigned(addr, 0L) >= 0 && isMappedInModuleRegions(offsetVa, module);

        // 3. Ghidra VA candidate (only when ghidra_image_base > 0 and addr >= ghidra_image_base)
        boolean ghidraValid = false;
        long ghidraVa = 0L;
        if (effGhidraBase > 0L && Long.compareUnsigned(addr, effGhidraBase) >= 0) {
            ghidraVa = effBase + (addr - effGhidraBase);
            ghidraValid = isMappedInModuleRegions(ghidraVa, module);
        }

        if (offsetValid && ghidraValid && offsetVa != ghidraVa) {
            // Both offset and ghidra_va land inside mapped regions (e.g. Android ELF offset 0x1a7ba0 >= 0x100000).
            // Do NOT erroneously subtract ghidra_image_base from an already-relative offset; flag ambiguity.
            return new AddressResolution(offsetVa, "offset", true, true, ghidraVa, null);
        }
        if (offsetValid) {
            return new AddressResolution(offsetVa, "offset", true, false, 0L, null);
        }
        if (ghidraValid) {
            return new AddressResolution(ghidraVa, "ghidra_va", true, false, 0L, null);
        }

        // Fallback: external runtime VA (e.g. heap/stack pointer for read_memory)
        return new AddressResolution(addr, "runtime_va_external", false, false, 0L, null);
    }

    private static RegisteredNative resolveRegisteredNative(
            List<RegisteredNative> registeredNatives,
            String classQuery,
            String methodQuery,
            String rawEntry
    ) {
        if (registeredNatives == null || registeredNatives.isEmpty()
                || methodQuery == null || methodQuery.isEmpty()) {
            return null;
        }
        String normClass = (classQuery != null && !classQuery.isEmpty())
                ? classQuery.replace('.', '/')
                : null;
        List<RegisteredNative> exactMatches = new ArrayList<>();
        List<RegisteredNative> suffixMatches = new ArrayList<>();
        for (RegisteredNative rn : registeredNatives) {
            if (!methodQuery.equals(rn.methodName)) {
                continue;
            }
            if (normClass == null) {
                exactMatches.add(rn);
            } else {
                String rnClass = rn.className != null ? rn.className.replace('.', '/') : "";
                if (rnClass.equals(normClass)) {
                    exactMatches.add(rn);
                } else if (rnClass.endsWith("/" + normClass)) {
                    suffixMatches.add(rn);
                }
            }
        }
        List<RegisteredNative> matches = !exactMatches.isEmpty() ? exactMatches : suffixMatches;
        if (matches.isEmpty()) {
            return null;
        }
        if (matches.size() == 1) {
            return matches.get(0);
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < matches.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            RegisteredNative m = matches.get(i);
            sb.append(m.className).append("->").append(m.methodName).append(m.signature);
        }
        throw new IllegalArgumentException(
                "Ambiguous JNI entry '" + rawEntry + "' matches " + matches.size()
                        + " registered natives. Specify full signature: [" + sb + "]"
        );
    }

    private JsonElement dispatchJniCall(
            Emulator<?> emulator,
            DvmClass dvmClass,
            String methodSig,
            Object[] jniArgs,
            boolean isStatic
    ) {
        String retDesc = extractJniReturnType(methodSig);
        DvmObject<?> receiver = isStatic ? null : dvmClass.newObject(null);
        JsonObject out = new JsonObject();

        if ("V".equals(retDesc)) {
            if (isStatic) {
                dvmClass.callStaticJniMethod(emulator, methodSig, jniArgs);
            } else {
                receiver.callJniMethod(emulator, methodSig, jniArgs);
            }
            out.addProperty("type", "void");
            out.add("value", JsonNull.INSTANCE);
            return out;
        }
        if ("Z".equals(retDesc)) {
            boolean v = isStatic
                    ? dvmClass.callStaticJniMethodBoolean(emulator, methodSig, jniArgs)
                    : receiver.callJniMethodBoolean(emulator, methodSig, jniArgs);
            out.addProperty("type", "boolean");
            out.addProperty("value", v);
            return out;
        }
        if ("B".equals(retDesc)) {
            int raw = isStatic
                    ? dvmClass.callStaticJniMethodInt(emulator, methodSig, jniArgs)
                    : receiver.callJniMethodInt(emulator, methodSig, jniArgs);
            byte v = (byte) raw;
            out.addProperty("type", "byte");
            out.addProperty("value", v);
            return out;
        }
        if ("C".equals(retDesc)) {
            int raw = isStatic
                    ? dvmClass.callStaticJniMethodInt(emulator, methodSig, jniArgs)
                    : receiver.callJniMethodInt(emulator, methodSig, jniArgs);
            char c = (char) raw;
            out.addProperty("type", "char");
            out.addProperty("value", String.valueOf(c));
            out.addProperty("int_value", (int) c);
            return out;
        }
        if ("S".equals(retDesc)) {
            int raw = isStatic
                    ? dvmClass.callStaticJniMethodInt(emulator, methodSig, jniArgs)
                    : receiver.callJniMethodInt(emulator, methodSig, jniArgs);
            short v = (short) raw;
            out.addProperty("type", "short");
            out.addProperty("value", v);
            return out;
        }
        if ("I".equals(retDesc)) {
            int v = isStatic
                    ? dvmClass.callStaticJniMethodInt(emulator, methodSig, jniArgs)
                    : receiver.callJniMethodInt(emulator, methodSig, jniArgs);
            out.addProperty("type", "int");
            out.addProperty("value", v);
            out.addProperty("hex_value", String.format("0x%x", v));
            return out;
        }
        if ("J".equals(retDesc)) {
            long v = isStatic
                    ? dvmClass.callStaticJniMethodLong(emulator, methodSig, jniArgs)
                    : receiver.callJniMethodLong(emulator, methodSig, jniArgs);
            out.addProperty("type", "long");
            out.addProperty("value", v);
            out.addProperty("hex_value", String.format("0x%x", v));
            return out;
        }
        if ("F".equals(retDesc)) {
            int bits = isStatic
                    ? dvmClass.callStaticJniMethodInt(emulator, methodSig, jniArgs)
                    : receiver.callJniMethodInt(emulator, methodSig, jniArgs);
            float f = readFloatReturn(emulator, bits);
            out.addProperty("type", "float");
            out.addProperty("value", f);
            return out;
        }
        if ("D".equals(retDesc)) {
            long bits = isStatic
                    ? dvmClass.callStaticJniMethodLong(emulator, methodSig, jniArgs)
                    : receiver.callJniMethodLong(emulator, methodSig, jniArgs);
            double d = readDoubleReturn(emulator, bits);
            out.addProperty("type", "double");
            out.addProperty("value", d);
            return out;
        }
        // Object / Array (L...; or [... )
        DvmObject<?> ret = isStatic
                ? dvmClass.callStaticJniMethodObject(emulator, methodSig, jniArgs)
                : receiver.callJniMethodObject(emulator, methodSig, jniArgs);
        return serializeDvmReturn(ret);
    }

    private static float readFloatReturn(Emulator<?> emulator, int fallbackBits) {
        if (emulator.is64Bit()) {
            try {
                Number s0 = emulator.getBackend().reg_read(Arm64Const.UC_ARM64_REG_S0);
                if (s0 != null) {
                    return Float.intBitsToFloat(s0.intValue());
                }
            } catch (Throwable ignored) {
            }
        }
        return Float.intBitsToFloat(fallbackBits);
    }

    private static double readDoubleReturn(Emulator<?> emulator, long fallbackBits) {
        if (emulator.is64Bit()) {
            try {
                Number d0 = emulator.getBackend().reg_read(Arm64Const.UC_ARM64_REG_D0);
                if (d0 != null) {
                    return Double.longBitsToDouble(d0.longValue());
                }
            } catch (Throwable ignored) {
            }
        }
        return Double.longBitsToDouble(fallbackBits);
    }

    private static String extractJniReturnType(String methodSig) {
        if (methodSig == null) {
            return "Ljava/lang/Object;";
        }
        int paren = methodSig.lastIndexOf(')');
        if (paren >= 0 && paren + 1 < methodSig.length()) {
            return methodSig.substring(paren + 1).trim();
        }
        return "Ljava/lang/Object;";
    }

    private Object[] convertJniArgs(VM vm, JsonArray rawArgs) {
        Object[] out = new Object[rawArgs.size()];
        for (int i = 0; i < rawArgs.size(); i++) {
            JsonElement el = rawArgs.get(i);
            if (el == null || el.isJsonNull()) {
                out[i] = null;
            } else if (el.isJsonPrimitive()) {
                JsonPrimitive prim = el.getAsJsonPrimitive();
                if (prim.isBoolean()) {
                    out[i] = prim.getAsBoolean();
                } else if (prim.isNumber()) {
                    out[i] = jsonPrimitiveToJavaValue(prim);
                } else {
                    out[i] = new StringObject(vm, prim.getAsString());
                }
            } else if (el.isJsonArray()) {
                out[i] = buildDvmObjectArray(vm, el.getAsJsonArray(), 0);
            } else if (el.isJsonObject()) {
                JsonObject obj = el.getAsJsonObject();
                String type = getString(obj, "type", "str").toLowerCase(Locale.ROOT);
                String val = getString(obj, "value", "");
                switch (type) {
                    case "hex":
                        out[i] = new ByteArray(vm, extractByteArg(obj, "hex"));
                        break;
                    case "base64":
                        out[i] = new ByteArray(vm, extractByteArg(obj, "base64"));
                        break;
                    case "bytes":
                    case "buffer":
                        out[i] = new ByteArray(vm, extractByteArg(obj, "utf8"));
                        break;
                    case "jbytearray":
                        out[i] = new ByteArray(vm, extractByteArg(obj));
                        break;
                    case "jintarray":
                        out[i] = new IntArray(vm, extractIntArrayArg(obj));
                        break;
                    case "jstring":
                    case "str":
                    case "string":
                        out[i] = (obj.has("value") && obj.get("value").isJsonNull())
                                ? null
                                : new StringObject(vm, val);
                        break;
                    case "jobjectarray":
                        out[i] = buildDvmObjectArray(vm, extractArrayElements(obj), 0);
                        break;
                    case "jstringarray":
                        out[i] = buildDvmStringArray(vm, extractArrayElements(obj));
                        break;
                    case "int": {
                        long v = parseScalarValue(obj, i);
                        checkFits32(v, type, i);
                        out[i] = (int) v;
                        break;
                    }
                    case "long":
                        out[i] = parseScalarValue(obj, i);
                        break;
                    case "boolean":
                    case "bool":
                        out[i] = Boolean.parseBoolean(val.trim());
                        break;
                    case "null":
                        out[i] = null;
                        break;
                    default:
                        throw new IllegalArgumentException("Unsupported arg type: " + type + " (JNI arg index " + i + ")");
                }
            } else {
                out[i] = new StringObject(vm, el.toString());
            }
        }
        return out;
    }

    private ArrayObject buildDvmObjectArray(VM vm, JsonArray jsonArr, int depth) {
        if (depth > MAX_ARRAY_NESTING_DEPTH) {
            throw new IllegalArgumentException(
                    "Nested JSON array exceeds maximum depth (" + MAX_ARRAY_NESTING_DEPTH + ")"
            );
        }
        DvmObject<?>[] elements = new DvmObject<?>[jsonArr.size()];
        for (int i = 0; i < jsonArr.size(); i++) {
            elements[i] = boxToDvmObject(vm, jsonArr.get(i), depth);
        }
        return new ArrayObject(elements);
    }

    private ArrayObject buildDvmStringArray(VM vm, JsonArray jsonArr) {
        DvmObject<?>[] elements = new DvmObject<?>[jsonArr.size()];
        for (int i = 0; i < jsonArr.size(); i++) {
            JsonElement el = jsonArr.get(i);
            if (el == null || el.isJsonNull()) {
                elements[i] = null;
            } else if (el.isJsonPrimitive()) {
                elements[i] = new StringObject(vm, el.getAsString());
            } else if (el.isJsonObject()) {
                JsonObject obj = el.getAsJsonObject();
                elements[i] = (obj.has("value") && obj.get("value").isJsonNull())
                        ? null
                        : new StringObject(vm, getString(obj, "value", el.toString()));
            } else {
                elements[i] = new StringObject(vm, el.toString());
            }
        }
        return new ArrayObject(elements);
    }

    private DvmObject<?> boxToDvmObject(VM vm, JsonElement el, int depth) {
        if (el == null || el.isJsonNull()) {
            return null;
        }
        if (el.isJsonPrimitive()) {
            JsonPrimitive prim = el.getAsJsonPrimitive();
            if (prim.isString()) {
                return new StringObject(vm, prim.getAsString());
            }
            if (prim.isBoolean()) {
                return ProxyDvmObject.createObject(vm, prim.getAsBoolean());
            }
            if (prim.isNumber()) {
                return ProxyDvmObject.createObject(vm, jsonPrimitiveToJavaValue(prim));
            }
            return new StringObject(vm, prim.getAsString());
        }
        if (el.isJsonArray()) {
            return buildDvmObjectArray(vm, el.getAsJsonArray(), depth + 1);
        }
        if (el.isJsonObject()) {
            JsonObject obj = el.getAsJsonObject();
            String type = getString(obj, "type", "str").toLowerCase(Locale.ROOT);
            String val = getString(obj, "value", "");
            return switch (type) {
                case "jbytearray" -> new ByteArray(vm, extractByteArg(obj));
                case "jintarray" -> new IntArray(vm, extractIntArrayArg(obj));
                case "hex" -> new ByteArray(vm, extractByteArg(obj, "hex"));
                case "base64" -> new ByteArray(vm, extractByteArg(obj, "base64"));
                case "bytes", "buffer" -> new ByteArray(vm, extractByteArg(obj, "utf8"));
                case "jstring", "str", "string" -> (obj.has("value") && obj.get("value").isJsonNull())
                        ? null
                        : new StringObject(vm, val);
                case "jobjectarray" -> buildDvmObjectArray(vm, extractArrayElements(obj), depth + 1);
                case "jstringarray" -> buildDvmStringArray(vm, extractArrayElements(obj));
                case "int" -> {
                    long v = parseScalarValue(obj, -1);
                    checkFits32(v, type, -1);
                    yield ProxyDvmObject.createObject(vm, (int) v);
                }
                case "long" -> ProxyDvmObject.createObject(vm, parseScalarValue(obj, -1));
                case "boolean", "bool" -> ProxyDvmObject.createObject(vm, Boolean.parseBoolean(val.trim()));
                case "null" -> null;
                default -> throw new IllegalArgumentException("Unsupported arg type: " + type + " (JNI array element)");
            };
        }
        return new StringObject(vm, el.toString());
    }

    private static JsonArray extractArrayElements(JsonObject obj) {
        if (obj == null) {
            return new JsonArray();
        }
        if (obj.has("elements") && obj.get("elements").isJsonArray()) {
            return obj.getAsJsonArray("elements");
        }
        if (obj.has("value") && obj.get("value").isJsonArray()) {
            return obj.getAsJsonArray("value");
        }
        return new JsonArray();
    }

    private static Object jsonPrimitiveToJavaValue(JsonPrimitive prim) {
        if (prim.isBoolean()) {
            return prim.getAsBoolean();
        }
        if (prim.isNumber()) {
            String raw = prim.getAsString();
            if (raw.indexOf('.') >= 0 || raw.indexOf('e') >= 0 || raw.indexOf('E') >= 0) {
                return prim.getAsDouble();
            }
            try {
                long lv = Long.parseLong(raw);
                if (lv >= Integer.MIN_VALUE && lv <= Integer.MAX_VALUE) {
                    return (int) lv;
                }
                return lv;
            } catch (NumberFormatException ignored) {
                return prim.getAsDouble();
            }
        }
        return prim.getAsString();
    }

    private Object[] convertNativeArgs(
            Emulator<?> emulator,
            VM vm,
            JsonArray rawArgs,
            List<MemoryBlock> tempBlocks,
            List<OutBufferSpec> outBufSpecs
    ) {
        return convertNativeArgs(emulator, vm, rawArgs, tempBlocks, outBufSpecs, null);
    }

    /**
     * Converts JSON call args into unidbg native call arguments.
     *
     * <p>ABI notes: on 32-bit ARM, unidbg splits a boxed {@link Long} across an even-aligned register pair
     * (AAPCS 64-bit argument rule). Therefore 32-bit scalars ({@code int}, {@code ptr}, plain JSON numbers that
     * fit in 32 bits, booleans, null) are passed as {@link Integer} on ARM32, and only explicit {@code long}
     * (or numbers that do not fit in 32 bits) remain {@link Long}.
     *
     * <p>Every argument is recorded in {@code materialized} (when non-null) so callers can verify the exact guest
     * materialization: {@code index}, {@code type}, {@code addr} or {@code value}, {@code byte_len}, {@code head_hex}.
     */
    private Object[] convertNativeArgs(
            Emulator<?> emulator,
            VM vm,
            JsonArray rawArgs,
            List<MemoryBlock> tempBlocks,
            List<OutBufferSpec> outBufSpecs,
            JsonArray materialized
    ) {
        Memory memory = emulator.getMemory();
        final boolean is64 = emulator.is64Bit();
        Object[] out = new Object[rawArgs.size()];
        long[] totalAllocated = new long[]{0L};

        for (int i = 0; i < rawArgs.size(); i++) {
            JsonElement el = rawArgs.get(i);
            JsonObject mat = new JsonObject();
            mat.addProperty("index", i);
            if (el == null || el.isJsonNull()) {
                out[i] = nativeWord(0L, is64);
                mat.addProperty("type", "null");
                mat.addProperty("value", "0x0");
            } else if (el.isJsonPrimitive()) {
                JsonPrimitive prim = el.getAsJsonPrimitive();
                if (prim.isBoolean()) {
                    out[i] = prim.getAsBoolean() ? 1 : 0;
                    mat.addProperty("type", "bool");
                    mat.addProperty("value", prim.getAsBoolean() ? "0x1" : "0x0");
                } else if (prim.isNumber()) {
                    long v = parseJsonIntegral(prim);
                    out[i] = nativeNumber(v, is64);
                    mat.addProperty("type", out[i] instanceof Integer ? "int32" : "int64");
                    mat.addProperty("value", formatWord(v, out[i] instanceof Integer));
                } else {
                    out[i] = allocCString(memory, prim.getAsString(), tempBlocks, totalAllocated, mat, "str");
                }
            } else if (el.isJsonArray()) {
                if (vm == null) {
                    throw new IllegalArgumentException(
                            "Native JSON array arg at index " + i + " requires Android Dalvik VM (jobjectarray)"
                    );
                }
                ArrayObject arrObj = buildDvmObjectArray(vm, el.getAsJsonArray(), 0);
                int handle = vm.addLocalObject(arrObj);
                out[i] = handle;
                mat.addProperty("type", "jobjectarray");
                mat.addProperty("value", String.format("0x%x", handle));
            } else if (el.isJsonObject()) {
                JsonObject obj = el.getAsJsonObject();
                String type = getString(obj, "type", "str").trim().toLowerCase(Locale.ROOT);
                mat.addProperty("type", type);
                switch (type) {
                    case "jni_env": {
                        if (vm == null) {
                            throw new IllegalArgumentException("Native arg type 'jni_env' requires Android Dalvik VM");
                        }
                        Object env = vm.getJNIEnv();
                        out[i] = env;
                        if (env instanceof UnidbgPointer p) {
                            mat.addProperty("value", String.format("0x%x", p.peer));
                        }
                        break;
                    }
                    case "jstring": {
                        if (vm == null) {
                            throw new IllegalArgumentException("Native arg type 'jstring' requires Android Dalvik VM");
                        }
                        if (obj.has("value") && obj.get("value").isJsonNull()) {
                            out[i] = nativeWord(0L, is64);
                            mat.addProperty("value", "0x0");
                        } else {
                            StringObject strObj = new StringObject(vm, getString(obj, "value", ""));
                            int handle = vm.addLocalObject(strObj);
                            out[i] = handle;
                            mat.addProperty("value", String.format("0x%x", handle));
                        }
                        break;
                    }
                    case "jbytearray": {
                        if (vm == null) {
                            throw new IllegalArgumentException("Native arg type 'jbytearray' requires Android Dalvik VM");
                        }
                        byte[] bytes = extractByteArg(obj);
                        totalAllocated[0] = checkNativeAllocCap(totalAllocated[0], bytes.length);
                        int handle = vm.addLocalObject(new ByteArray(vm, bytes));
                        out[i] = handle;
                        mat.addProperty("value", String.format("0x%x", handle));
                        mat.addProperty("byte_len", bytes.length);
                        mat.addProperty("head_hex", headHex(bytes));
                        break;
                    }
                    case "jintarray": {
                        if (vm == null) {
                            throw new IllegalArgumentException("Native arg type 'jintarray' requires Android Dalvik VM");
                        }
                        int[] ints = extractIntArrayArg(obj);
                        totalAllocated[0] = checkNativeAllocCap(totalAllocated[0], (long) ints.length * 4L);
                        int handle = vm.addLocalObject(new IntArray(vm, ints));
                        out[i] = handle;
                        mat.addProperty("value", String.format("0x%x", handle));
                        mat.addProperty("byte_len", ints.length * 4);
                        break;
                    }
                    case "jobjectarray": {
                        if (vm == null) {
                            throw new IllegalArgumentException("Native arg type 'jobjectarray' requires Android Dalvik VM");
                        }
                        int handle = vm.addLocalObject(buildDvmObjectArray(vm, extractArrayElements(obj), 0));
                        out[i] = handle;
                        mat.addProperty("value", String.format("0x%x", handle));
                        break;
                    }
                    case "jstringarray": {
                        if (vm == null) {
                            throw new IllegalArgumentException("Native arg type 'jstringarray' requires Android Dalvik VM");
                        }
                        int handle = vm.addLocalObject(buildDvmStringArray(vm, extractArrayElements(obj)));
                        out[i] = handle;
                        mat.addProperty("value", String.format("0x%x", handle));
                        break;
                    }
                    case "str":
                    case "string":
                    case "cstr":
                    case "cstring": {
                        if (obj.has("value") && obj.get("value").isJsonNull()) {
                            out[i] = nativeWord(0L, is64);
                            mat.addProperty("value", "0x0");
                        } else {
                            out[i] = allocCString(memory, getString(obj, "value", ""), tempBlocks, totalAllocated, mat, type);
                        }
                        break;
                    }
                    case "out_buf": {
                        long sizeLong = getLong(obj, "size", 0L);
                        if (sizeLong <= 0 || sizeLong > MAX_OUT_BUF_BYTES) {
                            throw new IllegalArgumentException(
                                    "out_buf size must be in 1.." + MAX_OUT_BUF_BYTES + " bytes, got: " + sizeLong
                            );
                        }
                        byte[] prefill = hasAnyByteValue(obj) ? extractByteArg(obj) : new byte[0];
                        if (prefill.length > sizeLong) {
                            throw new IllegalArgumentException(
                                    "out_buf pre-fill (" + prefill.length + " bytes) exceeds size " + sizeLong
                                            + " at arg index " + i
                            );
                        }
                        int size = (int) sizeLong;
                        MemoryBlock blk = allocFilledBlock(memory, prefill, size, tempBlocks, totalAllocated);
                        outBufSpecs.add(new OutBufferSpec(i, getString(obj, "name", null), blk, size));
                        out[i] = blk.getPointer();
                        describeBlock(mat, blk, prefill, size);
                        if (prefill.length > 0) {
                            mat.addProperty("prefill_len", prefill.length);
                        }
                        break;
                    }
                    case "buffer":
                    case "bytes":
                    case "hex":
                    case "base64": {
                        String valueEncoding = "hex".equals(type) ? "hex" : ("base64".equals(type) ? "base64" : "utf8");
                        byte[] bytes = extractByteArg(obj, valueEncoding);
                        long sizeLong = hasNonNull(obj, "size") ? parseAddressOrLong(obj.get("size")) : bytes.length;
                        if (sizeLong < bytes.length) {
                            throw new IllegalArgumentException(
                                    type + " data (" + bytes.length + " bytes) exceeds declared size " + sizeLong
                                            + " at arg index " + i
                            );
                        }
                        if (sizeLong > MAX_TOTAL_NATIVE_ARG_BYTES) {
                            throw new IllegalArgumentException(type + " size exceeds cap: " + sizeLong);
                        }
                        int allocSize = (int) Math.max(1L, sizeLong);
                        MemoryBlock blk = allocFilledBlock(memory, bytes, allocSize, tempBlocks, totalAllocated);
                        boolean capture = (hasNonNull(obj, "out") && obj.get("out").getAsBoolean())
                                || (hasNonNull(obj, "capture") && obj.get("capture").getAsBoolean());
                        if (capture) {
                            if (allocSize > MAX_OUT_BUF_BYTES) {
                                throw new IllegalArgumentException(
                                        "Captured " + type + " exceeds " + MAX_OUT_BUF_BYTES + " bytes at arg index " + i
                                );
                            }
                            outBufSpecs.add(new OutBufferSpec(i, getString(obj, "name", null), blk, allocSize));
                        }
                        out[i] = blk.getPointer();
                        describeBlock(mat, blk, bytes, (int) sizeLong);
                        break;
                    }
                    case "int":
                    case "int32":
                    case "uint32": {
                        long v = parseScalarValue(obj, i);
                        checkFits32(v, type, i);
                        out[i] = (int) v;
                        mat.addProperty("value", formatWord(v, true));
                        break;
                    }
                    case "long":
                    case "int64":
                    case "uint64": {
                        long v = parseScalarValue(obj, i);
                        out[i] = v;
                        mat.addProperty("value", formatWord(v, false));
                        break;
                    }
                    case "ptr":
                    case "pointer":
                    case "addr": {
                        long v = parseScalarValue(obj, i);
                        if (!is64) {
                            checkFits32(v, type, i);
                        }
                        out[i] = nativeWord(v, is64);
                        mat.addProperty("value", formatWord(v, !is64));
                        break;
                    }
                    case "bool":
                    case "boolean": {
                        boolean b;
                        JsonElement ve = obj.get("value");
                        if (ve != null && ve.isJsonPrimitive() && ve.getAsJsonPrimitive().isBoolean()) {
                            b = ve.getAsBoolean();
                        } else {
                            b = Boolean.parseBoolean(getString(obj, "value", "false").trim());
                        }
                        out[i] = b ? 1 : 0;
                        mat.addProperty("value", b ? "0x1" : "0x0");
                        break;
                    }
                    case "null":
                    case "nullptr": {
                        out[i] = nativeWord(0L, is64);
                        mat.addProperty("value", "0x0");
                        break;
                    }
                    default:
                        throw new IllegalArgumentException("Unsupported arg type: " + type + " (arg index " + i + ")");
                }
            } else {
                throw new IllegalArgumentException("Unsupported native arg JSON at index " + i + ": " + el);
            }
            if (materialized != null) {
                materialized.add(mat);
            }
        }
        return out;
    }

    /** Pointer-width scalar: Integer on ARM32 (single register), Long on ARM64. */
    private static Number nativeWord(long v, boolean is64) {
        return is64 ? (Number) Long.valueOf(v) : (Number) Integer.valueOf((int) v);
    }

    /** Plain JSON number: Integer on ARM32 when it fits 32 bits (signed or unsigned), else Long. */
    private static Number nativeNumber(long v, boolean is64) {
        if (!is64 && fits32(v)) {
            return Integer.valueOf((int) v);
        }
        return Long.valueOf(v);
    }

    private static boolean fits32(long v) {
        return v >= Integer.MIN_VALUE && v <= 0xFFFFFFFFL;
    }

    private static void checkFits32(long v, String type, int index) {
        if (!fits32(v)) {
            throw new IllegalArgumentException(
                    String.format("Value 0x%x does not fit 32 bits for arg type '%s' at index %d", v, type, index)
            );
        }
    }

    private static String formatWord(long v, boolean as32) {
        return as32 ? String.format("0x%x", v & 0xFFFFFFFFL) : String.format("0x%x", v);
    }

    /** Parses a JSON integral number without silently truncating unsigned 64-bit values. */
    private static long parseJsonIntegral(JsonPrimitive prim) {
        String raw = prim.getAsString().trim();
        if (raw.indexOf('.') >= 0 || raw.indexOf('e') >= 0 || raw.indexOf('E') >= 0) {
            java.math.BigDecimal bd = new java.math.BigDecimal(raw);
            try {
                return bd.toBigIntegerExact().longValue();
            } catch (ArithmeticException ae) {
                throw new IllegalArgumentException("Non-integral numeric native arg: " + raw);
            }
        }
        return parseIntegerText(raw);
    }

    /**
     * Parses decimal / 0x-hex / 0b-binary integer text. Non-negative values are parsed UNSIGNED so values
     * {@code >= 0x80000000} (32-bit) and high-bit 64-bit / PAC pointers never throw or truncate to 0.
     */
    static long parseIntegerText(String text) {
        if (text == null) {
            throw new IllegalArgumentException("Expected integer, got null");
        }
        String s = text.trim().replace("_", "");
        if (s.isEmpty()) {
            throw new IllegalArgumentException("Expected integer, got empty string");
        }
        boolean neg = false;
        if (s.startsWith("-")) {
            neg = true;
            s = s.substring(1);
        } else if (s.startsWith("+")) {
            s = s.substring(1);
        }
        long v;
        try {
            if (s.startsWith("0x") || s.startsWith("0X")) {
                v = Long.parseUnsignedLong(s.substring(2), 16);
            } else if (s.startsWith("0b") || s.startsWith("0B")) {
                v = Long.parseUnsignedLong(s.substring(2), 2);
            } else {
                v = Long.parseUnsignedLong(s, 10);
            }
        } catch (NumberFormatException nfe) {
            throw new IllegalArgumentException("Invalid integer literal: '" + text + "'");
        }
        if (neg) {
            if (Long.compareUnsigned(v, Long.MIN_VALUE) > 0) {
                throw new IllegalArgumentException("Integer literal out of 64-bit range: '" + text + "'");
            }
            return -v;
        }
        return v;
    }

    private static long parseScalarValue(JsonObject obj, int index) {
        JsonElement ve = obj.has("value") ? obj.get("value") : null;
        if (ve == null || ve.isJsonNull()) {
            throw new IllegalArgumentException("Missing 'value' for scalar arg at index " + index);
        }
        if (ve.isJsonPrimitive() && ve.getAsJsonPrimitive().isNumber()) {
            return parseJsonIntegral(ve.getAsJsonPrimitive());
        }
        if (ve.isJsonPrimitive() && ve.getAsJsonPrimitive().isBoolean()) {
            return ve.getAsBoolean() ? 1L : 0L;
        }
        return parseIntegerText(ve.getAsString());
    }

    private static UnidbgPointer allocCString(
            Memory memory,
            String value,
            List<MemoryBlock> tempBlocks,
            long[] totalAllocated,
            JsonObject mat,
            String type
    ) {
        byte[] utf8 = value.getBytes(StandardCharsets.UTF_8);
        byte[] withNul = Arrays.copyOf(utf8, utf8.length + 1);
        MemoryBlock blk = allocFilledBlock(memory, withNul, withNul.length, tempBlocks, totalAllocated);
        mat.addProperty("type", type);
        describeBlock(mat, blk, withNul, withNul.length);
        return blk.getPointer();
    }

    private static MemoryBlock allocFilledBlock(
            Memory memory,
            byte[] data,
            int size,
            List<MemoryBlock> tempBlocks,
            long[] totalAllocated
    ) {
        int allocSize = Math.max(1, size);
        totalAllocated[0] = checkNativeAllocCap(totalAllocated[0], allocSize);
        MemoryBlock blk = memory.malloc(allocSize, true);
        tempBlocks.add(blk);
        byte[] buf = new byte[allocSize];
        if (data != null && data.length > 0) {
            System.arraycopy(data, 0, buf, 0, Math.min(data.length, allocSize));
        }
        blk.getPointer().write(0, buf, 0, allocSize);
        return blk;
    }

    private static void describeBlock(JsonObject mat, MemoryBlock blk, byte[] data, int size) {
        mat.addProperty("addr", String.format("0x%x", blk.getPointer().peer));
        mat.addProperty("byte_len", size);
        byte[] head;
        try {
            head = blk.getPointer().getByteArray(0, Math.min(16, Math.max(0, size)));
        } catch (Throwable t) {
            head = data != null ? Arrays.copyOf(data, Math.min(16, data.length)) : new byte[0];
        }
        mat.addProperty("head_hex", bytesToHex(head));
    }

    private static String headHex(byte[] data) {
        if (data == null) {
            return "";
        }
        return bytesToHex(Arrays.copyOf(data, Math.min(16, data.length)));
    }

    private static long checkNativeAllocCap(long currentTotal, long addBytes) {
        long next = currentTotal + Math.max(0L, addBytes);
        if (next > MAX_TOTAL_NATIVE_ARG_BYTES) {
            throw new IllegalArgumentException(
                    "Total native argument allocations exceed cap (" + MAX_TOTAL_NATIVE_ARG_BYTES + " bytes)"
            );
        }
        return next;
    }

    private static int[] extractIntArrayArg(JsonObject obj) {
        JsonArray arr = extractArrayElements(obj);
        int[] out = new int[arr.size()];
        for (int i = 0; i < arr.size(); i++) {
            JsonElement el = arr.get(i);
            if (el == null || el.isJsonNull()) {
                out[i] = 0;
            } else if (el.isJsonPrimitive()) {
                JsonPrimitive prim = el.getAsJsonPrimitive();
                long v;
                if (prim.isNumber()) {
                    v = parseJsonIntegral(prim);
                } else if (prim.isString()) {
                    v = parseIntegerText(prim.getAsString());
                } else {
                    throw new IllegalArgumentException("Invalid int element in jintarray: " + el);
                }
                if (!fits32(v)) {
                    throw new IllegalArgumentException("jintarray element does not fit 32 bits: " + el);
                }
                out[i] = (int) v;
            } else {
                throw new IllegalArgumentException("Invalid int element in jintarray: " + el);
            }
        }
        return out;
    }

    private static boolean hasAnyByteValue(JsonObject obj) {
        return hasNonNull(obj, "value_hex") || hasNonNull(obj, "hex")
                || hasNonNull(obj, "value_b64") || hasNonNull(obj, "base64")
                || hasNonNull(obj, "value");
    }

    /** Unified byte extraction; a bare {@code value} is interpreted as UTF-8 text. */
    private static byte[] extractByteArg(JsonObject obj) {
        return extractByteArg(obj, "utf8");
    }

    /**
     * Unified byte extraction across buffer/bytes/hex/base64/out_buf/jbytearray and memory writes.
     * Accepts {@code value_hex}, {@code hex}, {@code value_b64}, {@code base64}, then {@code value}
     * (decoded according to {@code valueEncoding}: "hex", "base64" or "utf8"; a JSON array of byte ints
     * is also accepted for {@code value}).
     */
    private static byte[] extractByteArg(JsonObject obj, String valueEncoding) {
        if (hasNonNull(obj, "value_hex")) {
            return hexToBytes(obj.get("value_hex").getAsString());
        }
        if (hasNonNull(obj, "hex")) {
            return hexToBytes(obj.get("hex").getAsString());
        }
        if (hasNonNull(obj, "value_b64")) {
            return Base64.getDecoder().decode(obj.get("value_b64").getAsString().trim());
        }
        if (hasNonNull(obj, "base64")) {
            return Base64.getDecoder().decode(obj.get("base64").getAsString().trim());
        }
        if (hasNonNull(obj, "value")) {
            JsonElement ve = obj.get("value");
            if (ve.isJsonArray()) {
                JsonArray arr = ve.getAsJsonArray();
                byte[] out = new byte[arr.size()];
                for (int i = 0; i < arr.size(); i++) {
                    long b = arr.get(i).isJsonPrimitive() && arr.get(i).getAsJsonPrimitive().isNumber()
                            ? arr.get(i).getAsLong()
                            : parseIntegerText(arr.get(i).getAsString());
                    if (b < -128 || b > 255) {
                        throw new IllegalArgumentException("Byte value out of range at element " + i + ": " + b);
                    }
                    out[i] = (byte) b;
                }
                return out;
            }
            String effectiveEncoding = valueEncoding;
            if (hasNonNull(obj, "encoding")) {
                String explicitEnc = obj.get("encoding").getAsString().trim().toLowerCase(Locale.ROOT);
                effectiveEncoding = switch (explicitEnc) {
                    case "hex" -> "hex";
                    case "base64", "b64" -> "base64";
                    case "utf-8", "utf8", "ascii" -> "utf8";
                    default -> throw new IllegalArgumentException("Unsupported byte encoding: " + explicitEnc);
                };
            }
            String text = ve.getAsString();
            switch (effectiveEncoding) {
                case "hex":
                    return hexToBytes(text);
                case "base64":
                    return Base64.getDecoder().decode(text.trim());
                default:
                    return text.getBytes(StandardCharsets.UTF_8);
            }
        }
        return new byte[0];
    }

    private static JsonArray readOutBuffers(List<OutBufferSpec> outBufSpecs) {
        if (outBufSpecs == null || outBufSpecs.isEmpty()) {
            return null;
        }
        JsonArray arr = new JsonArray();
        for (OutBufferSpec spec : outBufSpecs) {
            byte[] data = spec.block.getPointer().getByteArray(0, spec.size);
            JsonObject item = new JsonObject();
            item.addProperty("index", spec.argIndex);
            if (spec.name != null && !spec.name.isBlank()) {
                item.addProperty("name", spec.name);
            }
            item.addProperty("size", data.length);
            item.addProperty("hex", bytesToHex(data));
            item.addProperty("base64", Base64.getEncoder().encodeToString(data));
            String utf8 = new String(data, StandardCharsets.UTF_8);
            int nul = utf8.indexOf('\0');
            String trimmed = nul >= 0 ? utf8.substring(0, nul) : utf8;
            if (!trimmed.isEmpty() && isMostlyPrintable(trimmed)) {
                item.addProperty("utf8", trimmed);
            }
            arr.add(item);
        }
        return arr;
    }

    private JsonElement serializeDvmReturn(DvmObject<?> ret) {
        if (ret == null) {
            return JsonNull.INSTANCE;
        }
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
        if (retVal == null) {
            out.add("int_value", JsonNull.INSTANCE);
            return out;
        }
        long v = retVal.longValue();
        if (emulator.is32Bit()) {
            // unidbg's ARM32 eFunc returns (r1 << 32) | r0; the C return value of a 32-bit function is r0 only.
            long r0 = v & 0xFFFFFFFFL;
            out.addProperty("int_value", (int) r0);
            out.addProperty("hex_value", String.format("0x%x", r0));
            out.addProperty("int64_value", v);
            out.addProperty("int64_hex_value", String.format("0x%x", v));
            v = r0;
        } else {
            out.addProperty("int_value", v);
            out.addProperty("hex_value", String.format("0x%x", v));
        }
        // Best-effort C-string preview if return value looks like a mapped pointer
        if (v > 0x10000L) {
            try {
                UnidbgPointer ptr = UnidbgPointer.pointer(emulator, v);
                if (ptr != null) {
                    String cstr = ptr.getString(0);
                    if (cstr != null && !cstr.isEmpty() && cstr.length() <= 512 && isMostlyPrintable(cstr)) {
                        out.addProperty("cstr_preview", cstr);
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        return out;
    }

    private static Map<String, String> extractApkFields(VM vm, File apkFile) {
        Map<String, String> fields = new LinkedHashMap<>();
        if (vm != null && vm.getPackageName() != null) {
            fields.put("package_name", vm.getPackageName());
        }
        if (apkFile != null) {
            fields.put("apk_path", apkFile.getAbsolutePath());
            fields.put("apk_name", apkFile.getName());
        }
        return fields;
    }

    private static final class MemoryReadResult {
        final byte[] data;
        final int bytesRead;
        final int bytesRequested;
        final List<long[]> unmappedRanges;

        MemoryReadResult(byte[] data, int bytesRead, int bytesRequested, List<long[]> unmappedRanges) {
            this.data = data;
            this.bytesRead = bytesRead;
            this.bytesRequested = bytesRequested;
            this.unmappedRanges = unmappedRanges;
        }

        boolean isPartial() {
            return bytesRead > 0 && !unmappedRanges.isEmpty();
        }
    }

    private static void appendUnmappedRange(List<long[]> ranges, long start, long end) {
        if (end <= start) {
            return;
        }
        if (!ranges.isEmpty()) {
            long[] last = ranges.get(ranges.size() - 1);
            if (last[1] == start) {
                last[1] = end;
                return;
            }
        }
        ranges.add(new long[]{start, end});
    }

    private static JsonArray formatUnmappedRanges(List<long[]> ranges) {
        JsonArray arr = new JsonArray();
        if (ranges == null) {
            return arr;
        }
        for (long[] r : ranges) {
            JsonObject obj = new JsonObject();
            obj.addProperty("start", String.format("0x%x", r[0]));
            obj.addProperty("end", String.format("0x%x", r[1]));
            obj.addProperty("size", Math.max(0L, r[1] - r[0]));
            arr.add(obj);
        }
        return arr;
    }

    /**
     * Detailed page-safe memory reader for read_memory. Never silently hides unmapped holes:
     * returns exact bytesRead and merged unmappedRanges alongside zero-filled data buffer.
     */
    private static MemoryReadResult safeReadMemoryDetailed(Backend backend, Module module, long base, int length) {
        List<long[]> unmapped = new ArrayList<>();
        if (length <= 0) {
            return new MemoryReadResult(new byte[0], 0, 0, unmapped);
        }
        try {
            byte[] direct = backend.mem_read(base, length);
            if (direct != null && direct.length == length) {
                return new MemoryReadResult(direct, length, length, unmapped);
            }
        } catch (Throwable ignored) {
            // Fall through to page-by-page reader with exact unmapped tracking
        }

        byte[] out = new byte[length];
        int bytesRead = 0;
        int pos = 0;
        while (pos < length) {
            long addr = base + pos;
            int pageRem = DIRTY_PAGE_SIZE - (int) (addr & (DIRTY_PAGE_SIZE - 1));
            int chunkLen = Math.min(length - pos, pageRem);
            try {
                byte[] page = backend.mem_read(addr, chunkLen);
                if (page != null && page.length > 0) {
                    int copyLen = Math.min(page.length, chunkLen);
                    System.arraycopy(page, 0, out, pos, copyLen);
                    bytesRead += copyLen;
                    if (copyLen < chunkLen) {
                        appendUnmappedRange(unmapped, addr + copyLen, addr + chunkLen);
                    }
                } else {
                    appendUnmappedRange(unmapped, addr, addr + chunkLen);
                }
            } catch (Throwable ignored) {
                appendUnmappedRange(unmapped, addr, addr + chunkLen);
            }
            pos += chunkLen;
        }
        return new MemoryReadResult(bytesRead > 0 ? out : new byte[0], bytesRead, length, unmapped);
    }

    /**
     * Segment- and page-safe memory reader. Attempts contiguous read first; if unmapped
     * gaps (such as Mach-O __PAGEZERO or inter-segment holes) exist, falls back to reading
     * readable segments / 4 KiB pages and zero-filling unmapped holes.
     */
    private static byte[] safeReadMemoryPages(Backend backend, Module module, long base, int length) {
        if (length <= 0) {
            return new byte[0];
        }
        try {
            return backend.mem_read(base, length);
        } catch (Throwable ignored) {
            // Fall through to segment/page-safe reader
        }

        byte[] out = new byte[length];
        long rangeEnd = base + length;
        boolean anyRead = false;

        // First try reading mapped readable MemRegions overlapping [base, rangeEnd)
        if (module != null && module.getRegions() != null && !module.getRegions().isEmpty()) {
            for (MemRegion reg : module.getRegions()) {
                if (reg == null || (reg.perms & UnicornConst.UC_PROT_READ) == 0) {
                    continue;
                }
                long segStart = Math.max(base, reg.begin);
                long segEnd = Math.min(rangeEnd, reg.end);
                if (segEnd <= segStart) {
                    continue;
                }
                int segLen = (int) (segEnd - segStart);
                int dstOff = (int) (segStart - base);
                try {
                    byte[] chunk = backend.mem_read(segStart, segLen);
                    System.arraycopy(chunk, 0, out, dstOff, Math.min(chunk.length, segLen));
                    anyRead = true;
                } catch (Throwable ignored) {
                    // Page-by-page within this segment
                    if (readPageByPage(backend, segStart, segLen, out, dstOff)) {
                        anyRead = true;
                    }
                }
            }
        }

        // Fallback: full 4 KiB page-by-page scan if no regions matched
        if (!anyRead) {
            anyRead = readPageByPage(backend, base, length, out, 0);
        }
        return anyRead ? out : new byte[0];
    }

    private static boolean readPageByPage(Backend backend, long startAddr, int length, byte[] dst, int dstOffset) {
        boolean anyRead = false;
        int pos = 0;
        while (pos < length) {
            long addr = startAddr + pos;
            int pageRem = DIRTY_PAGE_SIZE - (int) (addr & (DIRTY_PAGE_SIZE - 1));
            int chunkLen = Math.min(length - pos, pageRem);
            try {
                byte[] page = backend.mem_read(addr, chunkLen);
                System.arraycopy(page, 0, dst, dstOffset + pos, Math.min(page.length, chunkLen));
                anyRead = true;
            } catch (Throwable ignored) {
                // Unmapped page; leave zero-filled
            }
            pos += chunkLen;
        }
        return anyRead;
    }

    private static List<JsonObject> computeDirtyRegions(
            byte[] before,
            byte[] after,
            long moduleBase,
            boolean[] truncatedOut
    ) {
        List<JsonObject> regions = new ArrayList<>();
        int len = Math.min(before.length, after.length);
        int offset = 0;
        boolean truncated = false;
        while (offset < len) {
            int end = Math.min(len, offset + DIRTY_PAGE_SIZE);
            boolean dirty = false;
            for (int i = offset; i < end; i++) {
                if (before[i] != after[i]) {
                    dirty = true;
                    break;
                }
            }
            if (dirty) {
                if (regions.size() >= MAX_DIRTY_REGIONS) {
                    truncated = true;
                    break;
                }
                int runStart = offset;
                int runEnd = end;
                while (runEnd < len) {
                    int nextEnd = Math.min(len, runEnd + DIRTY_PAGE_SIZE);
                    boolean nextDirty = false;
                    for (int i = runEnd; i < nextEnd; i++) {
                        if (before[i] != after[i]) {
                            nextDirty = true;
                            break;
                        }
                    }
                    if (!nextDirty) {
                        break;
                    }
                    runEnd = nextEnd;
                }
                JsonObject reg = new JsonObject();
                reg.addProperty("offset", String.format("0x%x", runStart));
                reg.addProperty("vaddr", String.format("0x%x", moduleBase + runStart));
                reg.addProperty("size", runEnd - runStart);
                regions.add(reg);
                offset = runEnd;
            } else {
                offset = end;
            }
        }
        if (truncatedOut != null && truncatedOut.length > 0) {
            truncatedOut[0] = truncated;
        }
        return regions;
    }

    private static final class RegionSnapshot {
        final long begin;
        final byte[] beforeBytes;

        RegionSnapshot(long begin, byte[] beforeBytes) {
            this.begin = begin;
            this.beforeBytes = beforeBytes;
        }
    }

    private static final class DirtyRegionSlice {
        final JsonObject regionObj;
        final byte[] afterBytes;
        final int localOffset;
        final int size;

        DirtyRegionSlice(JsonObject regionObj, byte[] afterBytes, int localOffset, int size) {
            this.regionObj = regionObj;
            this.afterBytes = afterBytes;
            this.localOffset = localOffset;
            this.size = size;
        }
    }

    private static List<RegionSnapshot> snapshotWritableModuleRegions(
            Backend backend,
            Module module,
            int maxTotalBytes
    ) {
        List<RegionSnapshot> snapshots = new ArrayList<>();
        if (module == null || maxTotalBytes <= 0) {
            return snapshots;
        }
        int remaining = maxTotalBytes;
        List<MemRegion> regions = module.getRegions();
        if (regions != null && !regions.isEmpty()) {
            for (MemRegion reg : regions) {
                if (remaining <= 0) {
                    break;
                }
                if (reg == null
                        || (reg.perms & UnicornConst.UC_PROT_WRITE) == 0
                        || (reg.perms & UnicornConst.UC_PROT_READ) == 0) {
                    continue;
                }
                if (Long.compareUnsigned(reg.end, reg.begin) <= 0) {
                    continue;
                }
                long regLen = reg.end - reg.begin;
                int toRead = (int) Math.min(regLen, remaining);
                if (toRead <= 0) {
                    continue;
                }
                byte[] data = safeReadMemoryPages(backend, module, reg.begin, toRead);
                if (data.length > 0) {
                    snapshots.add(new RegionSnapshot(reg.begin, data));
                    remaining -= data.length;
                }
            }
        }
        if (snapshots.isEmpty()) {
            long effBase = effectiveModuleBase(module);
            int fallbackLen = (int) Math.min(Math.max(0L, module.size), maxTotalBytes);
            if (fallbackLen > 0) {
                byte[] data = safeReadMemoryPages(backend, module, effBase, fallbackLen);
                if (data.length > 0) {
                    snapshots.add(new RegionSnapshot(effBase, data));
                }
            }
        }
        return snapshots;
    }

    private static List<JsonObject> diffWritableRegionSnapshots(
            JsonObject spec,
            Backend backend,
            Module module,
            List<RegionSnapshot> preSnapshots,
            boolean[] truncatedOut,
            List<String> extractedStringsOut
    ) {
        List<JsonObject> allDirty = new ArrayList<>();
        List<DirtyRegionSlice> slices = new ArrayList<>();
        Set<String> seenStrings = new LinkedHashSet<>();
        long effBase = effectiveModuleBase(module);
        boolean anyTruncated = false;

        for (RegionSnapshot snap : preSnapshots) {
            if (snap == null || snap.beforeBytes == null || snap.beforeBytes.length == 0) {
                continue;
            }
            byte[] afterBytes = safeReadMemoryPages(backend, module, snap.begin, snap.beforeBytes.length);
            if (afterBytes.length == 0) {
                continue;
            }
            boolean[] regTrunc = new boolean[1];
            List<JsonObject> regDirty = computeDirtyRegions(
                    snap.beforeBytes, afterBytes, snap.begin, regTrunc
            );
            if (regTrunc[0]) {
                anyTruncated = true;
            }
            if (!regDirty.isEmpty() && extractedStringsOut != null && seenStrings.size() < MAX_EXTRACTED_STRINGS) {
                List<String> regStrings = extractPrintableStrings(snap.beforeBytes, afterBytes, regDirty);
                for (String s : regStrings) {
                    if (seenStrings.size() >= MAX_EXTRACTED_STRINGS) {
                        break;
                    }
                    if (seenStrings.add(s)) {
                        extractedStringsOut.add(s);
                    }
                }
            }
            for (JsonObject reg : regDirty) {
                if (allDirty.size() >= MAX_DIRTY_REGIONS) {
                    anyTruncated = true;
                    break;
                }
                int localOffset = Integer.decode(reg.get("offset").getAsString());
                int size = reg.get("size").getAsInt();
                long vaddr = snap.begin + localOffset;
                long relOffset = vaddr - effBase;
                reg.addProperty("offset", String.format("0x%x", relOffset));
                reg.addProperty("vaddr", String.format("0x%x", vaddr));
                allDirty.add(reg);
                slices.add(new DirtyRegionSlice(reg, afterBytes, localOffset, size));
            }
            if (allDirty.size() >= MAX_DIRTY_REGIONS) {
                break;
            }
        }

        if (!slices.isEmpty()) {
            long totalDirtyBytes = 0L;
            for (DirtyRegionSlice sl : slices) {
                totalDirtyBytes += Math.max(0L, sl.size);
            }
            if (totalDirtyBytes > 0L && totalDirtyBytes <= MAX_INLINE_DIRTY_BYTES_HARD_CAP) {
                boolean shouldInclude;
                if (hasNonNull(spec, "include_dirty_bytes")) {
                    shouldInclude = spec.get("include_dirty_bytes").getAsBoolean();
                } else {
                    shouldInclude = totalDirtyBytes <= MAX_INLINE_DIRTY_BYTES_DEFAULT;
                }
                if (shouldInclude) {
                    for (DirtyRegionSlice sl : slices) {
                        if (sl.localOffset >= 0 && sl.size > 0
                                && sl.localOffset + sl.size <= sl.afterBytes.length) {
                            byte[] slice = Arrays.copyOfRange(
                                    sl.afterBytes, sl.localOffset, sl.localOffset + sl.size
                            );
                            sl.regionObj.addProperty("data_b64", Base64.getEncoder().encodeToString(slice));
                        }
                    }
                }
            }
        }

        if (truncatedOut != null && truncatedOut.length > 0) {
            truncatedOut[0] = anyTruncated;
        }
        return allDirty;
    }

    private static void attachInlineDirtyBytesIfEligible(
            JsonObject spec,
            List<JsonObject> dirtyRegions,
            byte[] afterSnapshot
    ) {
        if (dirtyRegions == null || dirtyRegions.isEmpty() || afterSnapshot == null || afterSnapshot.length == 0) {
            return;
        }
        long totalDirtyBytes = 0L;
        for (JsonObject reg : dirtyRegions) {
            totalDirtyBytes += Math.max(0L, getLong(reg, "size", 0L));
        }
        if (totalDirtyBytes <= 0L || totalDirtyBytes > MAX_INLINE_DIRTY_BYTES_HARD_CAP) {
            return;
        }
        boolean shouldInclude;
        if (hasNonNull(spec, "include_dirty_bytes")) {
            shouldInclude = spec.get("include_dirty_bytes").getAsBoolean();
        } else {
            shouldInclude = totalDirtyBytes <= MAX_INLINE_DIRTY_BYTES_DEFAULT;
        }
        if (!shouldInclude) {
            return;
        }
        for (JsonObject reg : dirtyRegions) {
            int start = Integer.decode(reg.get("offset").getAsString());
            int size = reg.get("size").getAsInt();
            if (start >= 0 && size > 0 && start + size <= afterSnapshot.length) {
                byte[] slice = Arrays.copyOfRange(afterSnapshot, start, start + size);
                reg.addProperty("data_b64", Base64.getEncoder().encodeToString(slice));
            }
        }
    }

    private static IndirectBranchCollector installIndirectBranchHooks(
            JsonObject spec,
            JsonObject limits,
            Backend backend,
            Module module,
            String arch,
            String platform
    ) {
        int maxHitsPerSite = (int) clamp(
                getLongWithFallback(spec, limits, "max_hits_per_site", DEFAULT_MAX_HITS_PER_SITE),
                1L,
                MAX_HITS_PER_SITE_CAP
        );
        int maxTotalHits = (int) clamp(
                getLongWithFallback(spec, limits, "max_total_hits", DEFAULT_MAX_TOTAL_HITS),
                1L,
                MAX_TOTAL_HITS_CAP
        );

        String addressSpace = getAddressSpace(spec);
        long ghidraImageBase = getGhidraImageBase(spec);
        long effBase = effectiveModuleBase(module);

        List<Long> brOffsets = new ArrayList<>();
        List<String> brLabels = new ArrayList<>();
        if (hasNonNull(spec, "br_offsets")) {
            if (!spec.get("br_offsets").isJsonArray()) {
                throw new IllegalArgumentException("br_offsets must be a JSON array of hex offsets");
            }
            Set<Long> seen = new LinkedHashSet<>();
            for (JsonElement el : spec.getAsJsonArray("br_offsets")) {
                if (el == null || el.isJsonNull()) {
                    continue;
                }
                long off = parseAddressOrLong(el);
                if (off < 0L) {
                    continue;
                }
                if (seen.add(off)) {
                    brOffsets.add(off);
                    String label = (el.isJsonPrimitive() && el.getAsJsonPrimitive().isString())
                            ? el.getAsString().trim()
                            : String.format("0x%x", off);
                    brLabels.add(label);
                    if (brOffsets.size() >= MAX_INDIRECT_BRANCH_SITES) {
                        break;
                    }
                }
            }
        }

        Map<Long, String> regOverrides = new HashMap<>();
        if (hasNonNull(spec, "br_regs")) {
            JsonElement brRegsEl = spec.get("br_regs");
            if (brRegsEl.isJsonObject()) {
                for (Map.Entry<String, JsonElement> entry : brRegsEl.getAsJsonObject().entrySet()) {
                    if (entry.getValue() == null || entry.getValue().isJsonNull()) {
                        continue;
                    }
                    long keyOff = parseAddressOrLong(new com.google.gson.JsonPrimitive(entry.getKey()));
                    String regName = entry.getValue().getAsString().trim();
                    if (!regName.isEmpty()) {
                        regOverrides.put(keyOff, regName);
                    }
                }
            } else if (brRegsEl.isJsonArray()) {
                JsonArray arr = brRegsEl.getAsJsonArray();
                if (arr.size() == 1 && !brOffsets.isEmpty()) {
                    String regName = arr.get(0).getAsString().trim();
                    if (!regName.isEmpty()) {
                        for (long off : brOffsets) {
                            regOverrides.put(off, regName);
                        }
                    }
                } else if (arr.size() == brOffsets.size()) {
                    for (int i = 0; i < arr.size(); i++) {
                        if (arr.get(i) != null && !arr.get(i).isJsonNull()) {
                            String regName = arr.get(i).getAsString().trim();
                            if (!regName.isEmpty()) {
                                regOverrides.put(brOffsets.get(i), regName);
                            }
                        }
                    }
                } else if (arr.size() > 0) {
                    throw new IllegalArgumentException(
                            "br_regs array length must be 1 or match br_offsets length"
                    );
                }
            } else {
                throw new IllegalArgumentException(
                        "br_regs must be a JSON object mapping offset -> reg_name or a JSON array of register names"
                );
            }
        }

        boolean isArm32 = "arm32".equals(arch);
        IndirectBranchCollector collector = new IndirectBranchCollector(
                effBase, module.base + module.size, isArm32, maxHitsPerSite, maxTotalHits
        );

        for (int i = 0; i < brOffsets.size(); i++) {
            long rawRequested = brOffsets.get(i);
            String requestedLabel = brLabels.get(i);
            AddressResolution addrRes = resolveTargetAddress(
                    rawRequested, module, platform, addressSpace, ghidraImageBase
            );
            if (addrRes.error != null) {
                collector.siteResolutions.add(new SiteResolution(
                        requestedLabel, null, addrRes.resolvedSpace, false, addrRes.error, null
                ));
                continue;
            }

            long hookVa = isArm32 ? (addrRes.va & ~1L) : addrRes.va;
            String resolvedSpace = addrRes.resolvedSpace;
            if (!isMappedInModuleRegions(hookVa, module)) {
                collector.siteResolutions.add(new SiteResolution(
                        requestedLabel, hookVa, resolvedSpace, false, "out_of_module_regions", null
                ));
                continue;
            }

            String overrideRegName = regOverrides.get(rawRequested);
            if (overrideRegName == null && isArm32) {
                overrideRegName = regOverrides.get(rawRequested & ~1L);
            }

            ResolvedReg resolvedReg = null;
            String rejectReason = null;
            if (overrideRegName != null) {
                resolvedReg = parseRegisterOverride(overrideRegName, isArm32);
                if (resolvedReg == null) {
                    rejectReason = "invalid_override_register";
                }
            } else {
                DecodeRegOutcome decoded = decodeIndirectBranchRegDetailed(backend, hookVa, rawRequested, isArm32);
                resolvedReg = decoded.reg;
                rejectReason = decoded.rejectReason;
                // Disambiguate offset vs ghidra_va in "auto" mode using actual instruction decoding
                if (resolvedReg == null && addrRes.ambiguous && addrRes.alternateVa != 0L) {
                    long altVa = isArm32 ? (addrRes.alternateVa & ~1L) : addrRes.alternateVa;
                    if (isMappedInModuleRegions(altVa, module)) {
                        DecodeRegOutcome altDecoded = decodeIndirectBranchRegDetailed(
                                backend, altVa, rawRequested, isArm32
                        );
                        if (altDecoded.reg != null) {
                            hookVa = altVa;
                            resolvedSpace = "ghidra_va";
                            resolvedReg = altDecoded.reg;
                            rejectReason = null;
                        }
                    }
                }
            }

            if (resolvedReg == null) {
                collector.siteResolutions.add(new SiteResolution(
                        requestedLabel,
                        hookVa,
                        resolvedSpace,
                        false,
                        rejectReason != null ? rejectReason : "not_indirect_branch_insn",
                        null
                ));
                continue;
            }

            final long siteOffset = hookVa - effBase;
            final long siteVa = hookVa;
            final ResolvedReg targetReg = resolvedReg;
            try {
                backend.hook_add_new(new CodeHook() {
                    @Override
                    public void hook(Backend b, long address, int size, Object user) {
                        collector.onSiteHit(b, siteOffset, siteVa, targetReg);
                    }

                    @Override
                    public void onAttach(UnHook unHook) {
                    }

                    @Override
                    public void detach() {
                    }
                }, hookVa, hookVa, null);
                collector.sitesHooked++;
                collector.siteResolutions.add(new SiteResolution(
                        requestedLabel, hookVa, resolvedSpace, true, null, resolvedReg.regName
                ));
            } catch (Throwable hookErr) {
                collector.siteResolutions.add(new SiteResolution(
                        requestedLabel, hookVa, resolvedSpace, false, "hook_install_failed", null
                ));
            }
        }

        return collector;
    }

    private static void attachIndirectBranchTelemetry(JsonObject response, IndirectBranchCollector collector) {
        if (collector == null) {
            response.add("observed_edges", new JsonArray());
            response.addProperty("sites_requested", 0);
            response.addProperty("sites_hooked", 0);
            response.addProperty("sites_hit", 0);
            response.add("site_resolutions", new JsonArray());
            response.addProperty("total_hits", 0);
            response.addProperty("trace_truncated", false);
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

    private static final class DecodeRegOutcome {
        final ResolvedReg reg;
        final String rejectReason;

        DecodeRegOutcome(ResolvedReg reg, String rejectReason) {
            this.reg = reg;
            this.rejectReason = rejectReason;
        }
    }

    private static DecodeRegOutcome decodeIndirectBranchRegDetailed(
            Backend backend,
            long hookVa,
            long brOffset,
            boolean isArm32
    ) {
        if (!isArm32) {
            byte[] insn;
            try {
                insn = backend.mem_read(hookVa, 4);
            } catch (Throwable ignored) {
                return new DecodeRegOutcome(null, "mem_read_failed");
            }
            if (insn == null || insn.length < 4) {
                return new DecodeRegOutcome(null, "mem_read_failed");
            }
            int w = readLittleEndian32(insn);
            boolean isBr = (w & 0xFFFFFC1F) == 0xD61F0000;
            boolean isBlr = (w & 0xFFFFFC1F) == 0xD63F0000;
            boolean isPacBr = (w & 0xFFBFF000) == 0xD71F0000
                    || (w & 0xFFDFF800) == 0xD71F0800
                    || (w & 0xFFDFF81F) == 0xD61F081F;
            if (isBr || isBlr || isPacBr) {
                int rn = (w >>> 5) & 0x1F;
                if (rn <= 30) {
                    return new DecodeRegOutcome(new ResolvedReg(ARM64_X_REGS[rn], "x" + rn), null);
                }
            }
            return new DecodeRegOutcome(null, "not_indirect_branch_insn");
        }

        boolean thumbHint = (brOffset & 1L) != 0L;
        if (thumbHint) {
            byte[] insn;
            try {
                insn = backend.mem_read(hookVa, 2);
            } catch (Throwable ignored) {
                return new DecodeRegOutcome(null, "mem_read_failed");
            }
            if (insn == null || insn.length < 2) {
                return new DecodeRegOutcome(null, "mem_read_failed");
            }
            int h = readLittleEndian16(insn);
            if ((h & 0xFF07) == 0x4700) {
                int rm = (h >>> 3) & 0xF;
                return new DecodeRegOutcome(new ResolvedReg(ARM32_R_REGS[rm], arm32RegName(rm)), null);
            }
            return new DecodeRegOutcome(null, "not_indirect_branch_insn");
        }

        byte[] insn;
        try {
            insn = backend.mem_read(hookVa, 4);
        } catch (Throwable ignored) {
            return new DecodeRegOutcome(null, "mem_read_failed");
        }
        if (insn == null || insn.length < 4) {
            return new DecodeRegOutcome(null, "mem_read_failed");
        }
        int w = readLittleEndian32(insn);
        if ((w & 0x0FFFFFF0) == 0x012FFF10 || (w & 0x0FFFFFF0) == 0x012FFF30) {
            int rm = w & 0xF;
            return new DecodeRegOutcome(new ResolvedReg(ARM32_R_REGS[rm], arm32RegName(rm)), null);
        }
        int h = readLittleEndian16(insn);
        if ((h & 0xFF07) == 0x4700) {
            int rm = (h >>> 3) & 0xF;
            return new DecodeRegOutcome(new ResolvedReg(ARM32_R_REGS[rm], arm32RegName(rm)), null);
        }
        return new DecodeRegOutcome(null, "not_indirect_branch_insn");
    }

    private static ResolvedReg parseRegisterOverride(String rawName, boolean isArm32) {
        if (rawName == null || rawName.isBlank()) {
            return null;
        }
        String name = rawName.trim().toLowerCase(Locale.ROOT);
        if (!isArm32) {
            if ("fp".equals(name)) {
                return new ResolvedReg(Arm64Const.UC_ARM64_REG_X29, "x29");
            }
            if ("lr".equals(name)) {
                return new ResolvedReg(Arm64Const.UC_ARM64_REG_X30, "x30");
            }
            if ("sp".equals(name)) {
                return new ResolvedReg(Arm64Const.UC_ARM64_REG_SP, "sp");
            }
            if ((name.startsWith("x") || name.startsWith("w")) && name.length() >= 2) {
                int idx = parseIntOrDefault(name.substring(1), -1);
                if (idx >= 0 && idx <= 30) {
                    return new ResolvedReg(ARM64_X_REGS[idx], "x" + idx);
                }
            }
            return null;
        }
        switch (name) {
            case "sb":
                return new ResolvedReg(ARM32_R_REGS[9], "r9");
            case "sl":
                return new ResolvedReg(ARM32_R_REGS[10], "r10");
            case "fp":
                return new ResolvedReg(ARM32_R_REGS[11], "r11");
            case "ip":
                return new ResolvedReg(ARM32_R_REGS[12], "r12");
            case "sp":
                return new ResolvedReg(ARM32_R_REGS[13], "sp");
            case "lr":
                return new ResolvedReg(ARM32_R_REGS[14], "lr");
            case "pc":
                return new ResolvedReg(ARM32_R_REGS[15], "pc");
            default:
                if (name.startsWith("r") && name.length() >= 2) {
                    int idx = parseIntOrDefault(name.substring(1), -1);
                    if (idx >= 0 && idx <= 15) {
                        return new ResolvedReg(ARM32_R_REGS[idx], arm32RegName(idx));
                    }
                }
                return null;
        }
    }

    private static String arm32RegName(int rm) {
        return switch (rm) {
            case 13 -> "sp";
            case 14 -> "lr";
            case 15 -> "pc";
            default -> "r" + rm;
        };
    }

    private static int readLittleEndian32(byte[] b) {
        return (b[0] & 0xFF)
                | ((b[1] & 0xFF) << 8)
                | ((b[2] & 0xFF) << 16)
                | ((b[3] & 0xFF) << 24);
    }

    private static int readLittleEndian16(byte[] b) {
        return (b[0] & 0xFF) | ((b[1] & 0xFF) << 8);
    }

    private static long getLongWithFallback(JsonObject primary, JsonObject secondary, String key, long defaultValue) {
        if (hasNonNull(primary, key)) {
            return getLong(primary, key, defaultValue);
        }
        if (hasNonNull(secondary, key)) {
            return getLong(secondary, key, defaultValue);
        }
        return defaultValue;
    }

    private static List<String> extractPrintableStrings(
            byte[] before,
            byte[] after,
            List<JsonObject> dirtyRegions
    ) {
        Set<String> result = new LinkedHashSet<>();
        // Prioritize strings from dirty regions first
        for (JsonObject reg : dirtyRegions) {
            int start = Integer.decode(reg.get("offset").getAsString());
            int size = reg.get("size").getAsInt();
            scanStrings(after, start, Math.min(after.length, start + size), result);
            if (result.size() >= MAX_EXTRACTED_STRINGS) {
                break;
            }
        }
        // Fallback: scan up to first 1 MiB of after snapshot if dirty regions yielded few strings
        if (result.size() < 20 && after.length > 0) {
            scanStrings(after, 0, Math.min(after.length, 1024 * 1024), result);
        }
        return new ArrayList<>(result);
    }

    private static void scanStrings(byte[] data, int start, int end, Set<String> out) {
        StringBuilder sb = new StringBuilder();
        for (int i = start; i < end && out.size() < MAX_EXTRACTED_STRINGS; i++) {
            int b = data[i] & 0xFF;
            if (b >= 0x20 && b <= 0x7E) {
                sb.append((char) b);
            } else {
                if (sb.length() >= 6 && sb.length() <= 256) {
                    out.add(sb.toString());
                }
                sb.setLength(0);
            }
        }
        if (sb.length() >= 6 && sb.length() <= 256 && out.size() < MAX_EXTRACTED_STRINGS) {
            out.add(sb.toString());
        }
    }

    private static void writeOutboxDump(
            JsonObject response,
            String outboxDir,
            String targetName,
            byte[] data
    ) throws IOException {
        if (data == null || data.length == 0) {
            return;
        }
        Path outDir = Paths.get(outboxDir);
        Files.createDirectories(outDir);
        String safeName = targetName.replaceAll("[^A-Za-z0-9._-]", "_");
        String fileName = UUID.randomUUID().toString().substring(0, 8) + "_" + safeName + ".dump.bin";
        Path dumpPath = outDir.resolve(fileName);
        Files.write(dumpPath, data);
        response.addProperty("dump_path", dumpPath.toAbsolutePath().toString());
        response.addProperty("dump_file", fileName);
        response.addProperty("dump_size", data.length);
        response.addProperty("dump_sha256", sha256Hex(data));
    }

    private static void attachJniTelemetry(JsonObject response, RuleJni ruleJni) {
        JsonArray missingArr = new JsonArray();
        JsonArray autoStubArr = new JsonArray();
        int hits = 0;
        if (ruleJni != null) {
            for (String sig : ruleJni.getMissingJni()) {
                missingArr.add(sig);
            }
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
        if (!spec.has("rules") || !spec.get("rules").isJsonObject()) {
            return Collections.emptyMap();
        }
        Map<String, JsonElement> map = new LinkedHashMap<>();
        for (Map.Entry<String, JsonElement> e : spec.getAsJsonObject("rules").entrySet()) {
            map.put(e.getKey(), e.getValue());
        }
        return map;
    }

    private static JsonObject reorderResponseHeaderFirst(JsonObject raw) {
        if (raw == null) {
            return null;
        }
        Map<String, JsonElement> ordered = new LinkedHashMap<>();
        ordered.put("ok", raw.has("ok") ? raw.get("ok") : new JsonPrimitive(false));
        ordered.put("status", raw.has("status") ? raw.get("status") : new JsonPrimitive("error"));
        ordered.put("error", raw.has("error") ? raw.get("error") : JsonNull.INSTANCE);
        if (raw.has("fault_detail")) {
            ordered.put("fault_detail", raw.get("fault_detail"));
        }
        for (Map.Entry<String, JsonElement> entry : raw.entrySet()) {
            ordered.putIfAbsent(entry.getKey(), entry.getValue());
        }
        JsonObject out = new JsonObject();
        for (Map.Entry<String, JsonElement> entry : ordered.entrySet()) {
            out.add(entry.getKey(), entry.getValue());
        }
        return out;
    }

    private static boolean isJniThrowable(Throwable t) {
        if (t instanceof IOException || (t != null && t.getClass().getName().startsWith("net.fornwall.jelf."))) {
            return false;
        }
        Throwable cur = t;
        int depth = 0;
        while (cur != null && depth < 8) {
            if (cur instanceof IOException || cur.getClass().getName().startsWith("net.fornwall.jelf.")) {
                return false;
            }
            String msg = cur.getMessage();
            if (msg != null && (msg.contains("jmethodID") || msg.contains("jfieldID") || msg.contains("JNIEnv"))) {
                return true;
            }
            for (StackTraceElement frame : cur.getStackTrace()) {
                String cls = frame.getClassName();
                if (cls.startsWith("com.github.unidbg.linux.android.dvm.")
                        || cls.startsWith("com.ghidramcp.unidbg.RuleJni")) {
                    return true;
                }
            }
            cur = cur.getCause() == cur ? null : cur.getCause();
            depth++;
        }
        return false;
    }

    private static JsonObject buildJniFaultDetail(
            Emulator<?> emulator,
            Module module,
            FaultCapture capture,
            String fallbackPhase
    ) {
        JsonObject detail = new JsonObject();
        long pc = capture.jniFaultPc;
        boolean hasPc = capture.jniFaultHasPc;
        long lr = capture.jniFaultLr;
        boolean hasLr = capture.jniFaultHasLr;
        if ((!hasPc || !hasLr) && emulator != null) {
            try {
                RegisterContext ctx = emulator.getContext();
                if (ctx != null) {
                    if (!hasPc && ctx.getPCPointer() != null) {
                        pc = ctx.getPCPointer().peer;
                        hasPc = true;
                    }
                    if (!hasLr && ctx.getLRPointer() != null) {
                        lr = ctx.getLRPointer().peer;
                        hasLr = true;
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        if (hasPc) {
            detail.addProperty("pc", String.format("0x%x", pc));
            if (module != null && pc >= module.base && pc < module.base + module.size) {
                detail.addProperty("pc_offset", String.format("0x%x", pc - module.base));
            }
        } else {
            detail.add("pc", JsonNull.INSTANCE);
        }
        if (hasLr) {
            detail.addProperty("lr", String.format("0x%x", lr));
            if (module != null && lr >= module.base && lr < module.base + module.size) {
                detail.addProperty("lr_offset", String.format("0x%x", lr - module.base));
            }
        } else {
            detail.add("lr", JsonNull.INSTANCE);
        }
        String reason = capture.jniFaultReason != null ? capture.jniFaultReason : "unknown_jni_fault";
        detail.addProperty("reason", reason);
        if (capture.jniFaultExceptionClass != null) {
            detail.addProperty("exception", capture.jniFaultExceptionClass);
        }
        String phase = capture.jniFaultPhase != null ? capture.jniFaultPhase : fallbackPhase;
        if (phase != null) {
            detail.addProperty("phase", phase);
        }
        if (capture.jniFaultIntno >= 0) {
            detail.addProperty("intno", capture.jniFaultIntno);
        }
        if (capture.jniFaultSwi >= 0) {
            detail.addProperty("svc_number", String.format("0x%x", capture.jniFaultSwi));
        }
        return detail;
    }

    private static JsonObject buildJniFaultResponse(
            JsonObject response,
            Emulator<?> emulator,
            VM vm,
            Module module,
            IndirectBranchCollector indirectCollector,
            RuleJni ruleJni,
            HookRuntime hookRuntime,
            FaultCapture faultCapture,
            InsnBudgetTracker budgetTracker,
            boolean hasInsnCounting,
            String executionPhase,
            String errorMessage,
            long startNs
    ) {
        response.addProperty("execution_phase", executionPhase);
        if (vm != null && module != null && !response.has("registered_natives")) {
            response.add("registered_natives", extractRegisteredNatives(vm, module));
        }
        if (indirectCollector != null && !response.has("site_resolutions")) {
            attachIndirectBranchTelemetry(response, indirectCollector);
        }
        JsonObject detail = buildJniFaultDetail(emulator, module, faultCapture, executionPhase);
        response.add("fault_detail", detail);
        if (detail.has("pc") && !detail.get("pc").isJsonNull()) {
            response.addProperty("pc", detail.get("pc").getAsString());
        }
        if (detail.has("pc_offset")) {
            response.addProperty("pc_offset", detail.get("pc_offset").getAsString());
        }
        if (detail.has("lr") && !detail.get("lr").isJsonNull()) {
            response.addProperty("lr", detail.get("lr").getAsString());
        }
        if (detail.has("lr_offset")) {
            response.addProperty("lr_offset", detail.get("lr_offset").getAsString());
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

    private static JsonArray toJsonArray(List<JsonObject> items) {
        JsonArray arr = new JsonArray();
        for (JsonObject item : items) {
            arr.add(item);
        }
        return arr;
    }

    private static JsonArray singleElementArray(JsonElement el) {
        JsonArray arr = new JsonArray();
        arr.add(el);
        return arr;
    }

    private static String getString(JsonObject obj, String key, String defaultValue) {
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull()) {
            return defaultValue;
        }
        return obj.get(key).getAsString();
    }

    private static long getLong(JsonObject obj, String key, long defaultValue) {
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull()) {
            return defaultValue;
        }
        try {
            return parseAddressOrLong(obj.get(key));
        } catch (Exception ignored) {
            return defaultValue;
        }
    }

    private static int parseIntOrDefault(String value, int def) {
        if (value == null) {
            return def;
        }
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException ignored) {
            return def;
        }
    }

    private static long clamp(long val, long min, long max) {
        return Math.max(min, Math.min(max, val));
    }

    private static long elapsedMs(long startNs) {
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs);
    }

    private static String safeMsg(Throwable t) {
        String m = t.getMessage();
        return (m != null && !m.isBlank()) ? t.getClass().getSimpleName() + ": " + m : t.getClass().getSimpleName();
    }

    private static boolean isMostlyPrintable(String s) {
        int printable = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ((c >= 0x20 && c <= 0x7E) || c == '\t' || c == '\n' || c == '\r') {
                printable++;
            }
        }
        return s.length() > 0 && (printable * 10 >= s.length() * 8);
    }

    private static byte[] hexToBytes(String hex) {
        String clean = hex.replaceAll("\\s+", "");
        if (clean.startsWith("0x") || clean.startsWith("0X")) {
            clean = clean.substring(2);
        }
        int len = clean.length();
        if ((len & 1) != 0) {
            throw new IllegalArgumentException("Invalid hex string length: " + len);
        }
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            int hi = Character.digit(clean.charAt(i), 16);
            int lo = Character.digit(clean.charAt(i + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex character");
            }
            out[i / 2] = (byte) ((hi << 4) + lo);
        }
        return out;
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }

    private static String sha256Hex(byte[] bytes) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return bytesToHex(md.digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            return "";
        }
    }

    private static final class InsnBudgetTracker {
        final long initMaxInsns;
        final long entryMaxInsns;
        final boolean explicitInitMaxInsns;
        final boolean hasTargetEntry;
        final boolean combinedInitAndEntryTrace;
        final AtomicBoolean anyLimitHit;
        final AtomicBoolean inEntryPhase = new AtomicBoolean(false);
        final AtomicBoolean initLimitHit = new AtomicBoolean(false);
        final AtomicBoolean entryLimitHit = new AtomicBoolean(false);
        final AtomicLong insnCounter = new AtomicLong(0L);
        final AtomicLong initInsnsExecuted = new AtomicLong(0L);

        InsnBudgetTracker(
                long initMaxInsns,
                long entryMaxInsns,
                boolean explicitInitMaxInsns,
                boolean hasTargetEntry,
                boolean combinedInitAndEntryTrace,
                AtomicBoolean anyLimitHit
        ) {
            this.initMaxInsns = Math.max(0L, initMaxInsns);
            this.entryMaxInsns = Math.max(0L, entryMaxInsns);
            this.explicitInitMaxInsns = explicitInitMaxInsns;
            this.hasTargetEntry = hasTargetEntry;
            this.combinedInitAndEntryTrace = combinedInitAndEntryTrace;
            this.anyLimitHit = anyLimitHit;
        }

        void enterEntryPhase() {
            if (inEntryPhase.compareAndSet(false, true)) {
                initInsnsExecuted.set(insnCounter.getAndSet(0L));
            }
        }

        boolean onInstructions(long delta) {
            long count = insnCounter.addAndGet(Math.max(1L, delta));
            if (inEntryPhase.get()) {
                if (entryMaxInsns > 0L && count >= entryMaxInsns) {
                    entryLimitHit.set(true);
                    anyLimitHit.set(true);
                    return true;
                }
                return false;
            }
            // Init phase (.init_array + JNI_OnLoad + setup_calls)
            if (hasTargetEntry && !combinedInitAndEntryTrace) {
                if (initMaxInsns > 0L && count >= initMaxInsns) {
                    initLimitHit.set(true);
                    anyLimitHit.set(true);
                    return true;
                }
                return false;
            }
            // No separate entry (e.g. unpack/dump without entry) or trace_include_init=true
            if (explicitInitMaxInsns) {
                if (initMaxInsns > 0L && count >= initMaxInsns) {
                    initLimitHit.set(true);
                    anyLimitHit.set(true);
                    return true;
                }
            } else if (entryMaxInsns > 0L) {
                if (count >= entryMaxInsns) {
                    entryLimitHit.set(true);
                    anyLimitHit.set(true);
                    return true;
                }
            } else if (initMaxInsns > 0L && count >= initMaxInsns) {
                initLimitHit.set(true);
                anyLimitHit.set(true);
                return true;
            }
            return false;
        }
    }

    private static final class FaultCapture {
        volatile boolean captured;
        volatile String faultType;
        volatile long faultVaddr;
        volatile int faultSize;
        volatile boolean hasPc;
        volatile long pc;
        volatile boolean hasLr;
        volatile long lr;
        // Monotonic count of every invalid-memory / trap event (not only the first), plus the most recent one,
        // so each entry invocation can detect a fault that unidbg swallowed into a silent -1 return.
        final AtomicLong eventCount = new AtomicLong(0L);
        volatile String lastFaultType;
        volatile String lastFaultReason;
        volatile long lastFaultVaddr;
        volatile long lastPc;
        volatile boolean lastHasPc;

        volatile RuleJni ruleJni;
        volatile Module module;
        volatile String currentPhase = "init";
        volatile UnsupportedOperationException missingJniException;

        final AtomicLong jniFaultCount = new AtomicLong(0L);
        volatile String jniFaultReason;
        volatile String jniFaultExceptionClass;
        volatile String jniFaultPhase;
        volatile long jniFaultPc;
        volatile boolean jniFaultHasPc;
        volatile long jniFaultLr;
        volatile boolean jniFaultHasLr;
        volatile int jniFaultIntno = -1;
        volatile int jniFaultSwi = -1;

        boolean hasJniFault() {
            return jniFaultCount.get() > 0L;
        }

        boolean shouldAbort() {
            return hasJniFault() || missingJniException != null;
        }

        void recordJniFault(Emulator<?> emulator, Throwable t, int intno, int swi) {
            long curPc = 0L;
            boolean gotPc = false;
            long curLr = 0L;
            boolean gotLr = false;
            if (emulator != null) {
                try {
                    RegisterContext ctx = emulator.getContext();
                    if (ctx != null) {
                        if (ctx.getPCPointer() != null) {
                            curPc = ctx.getPCPointer().peer;
                            gotPc = true;
                        }
                        if (ctx.getLRPointer() != null) {
                            curLr = ctx.getLRPointer().peer;
                            gotLr = true;
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
            recordJniFaultWithRegs(t, curPc, gotPc, curLr, gotLr, intno, swi);
        }

        void recordJniFaultWithRegs(
                Throwable t,
                long regPc,
                boolean gotPc,
                long regLr,
                boolean gotLr,
                int intno,
                int swi
        ) {
            if (jniFaultCount.get() == 0L) {
                this.jniFaultReason = safeMsg(t);
                this.jniFaultExceptionClass = t != null ? t.getClass().getSimpleName() : "Unknown";
                this.jniFaultPhase = this.currentPhase;
                this.jniFaultPc = regPc;
                this.jniFaultHasPc = gotPc;
                this.jniFaultLr = regLr;
                this.jniFaultHasLr = gotLr;
                this.jniFaultIntno = intno;
                this.jniFaultSwi = swi;
            }
            this.jniFaultCount.incrementAndGet();
        }

        void recordSyscallFaultWithRegs(
                Throwable t,
                long regPc,
                boolean gotPc,
                long regLr,
                boolean gotLr,
                int intno,
                int swi
        ) {
            String reason = safeMsg(t) + " (intno=" + intno + ", svc=0x" + Integer.toHexString(swi) + ")";
            this.lastFaultType = "syscall_fault";
            this.lastFaultReason = reason;
            this.lastFaultVaddr = gotPc ? regPc : 0L;
            this.lastPc = regPc;
            this.lastHasPc = gotPc;
            if (!this.captured) {
                this.captured = true;
                this.faultType = "syscall_fault";
                this.faultVaddr = gotPc ? regPc : 0L;
                this.pc = regPc;
                this.hasPc = gotPc;
                this.lr = regLr;
                this.hasLr = gotLr;
            }
            this.eventCount.incrementAndGet();
        }

        void recordDebuggerTrap(Emulator<?> emulator, String trapType, String reason, Long explicitPc) {
            long curPc = explicitPc != null ? explicitPc : 0L;
            boolean gotPc = explicitPc != null;
            long curLr = 0L;
            boolean gotLr = false;
            if (emulator != null) {
                try {
                    RegisterContext ctx = emulator.getContext();
                    if (ctx != null) {
                        if (!gotPc && ctx.getPCPointer() != null) {
                            curPc = ctx.getPCPointer().peer;
                            gotPc = true;
                        }
                        if (ctx.getLRPointer() != null) {
                            curLr = ctx.getLRPointer().peer;
                            gotLr = true;
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
            this.lastFaultType = trapType;
            this.lastFaultReason = reason;
            this.lastFaultVaddr = gotPc ? curPc : 0L;
            this.lastPc = curPc;
            this.lastHasPc = gotPc;
            if (!this.captured) {
                this.captured = true;
                this.faultType = trapType;
                this.faultVaddr = gotPc ? curPc : 0L;
                this.pc = curPc;
                this.hasPc = gotPc;
                this.lr = curLr;
                this.hasLr = gotLr;
            }
            this.eventCount.incrementAndGet();
        }
    }

    /** Raised when a Java/JNI exception occurs inside DalvikVM/RuleJni during emulation. */
    private static final class JniFaultException extends RuntimeException {
        JniFaultException(String message) {
            super(message);
        }
    }

    /** Raised when a guest CPU/memory fault occurred during an entry invocation (never reported as ok=true). */
    private static final class NativeFaultException extends RuntimeException {
        NativeFaultException(String message) {
            super(message);
        }
    }

    private record OutBufferSpec(int argIndex, String name, MemoryBlock block, int size) {
    }

    private record InvokeOutcome(JsonElement result, JsonArray outBuffers, JsonArray materializedArgs) {
        InvokeOutcome(JsonElement result, JsonArray outBuffers) {
            this(result, outBuffers, null);
        }
    }

    private record RegisteredNative(String className, String methodName, String signature, long fnAddr) {
    }

    private record ResolvedReg(int ucRegConst, String regName) {
    }

    private record EdgeKey(long brOffset, long targetVa) {
    }

    private static final class EdgeEntry {
        final long brOffset;
        final long brVa;
        final long targetVa;
        final String targetReg;
        final boolean inModule;
        int hitCount;

        EdgeEntry(long brOffset, long brVa, long targetVa, String targetReg, boolean inModule) {
            this.brOffset = brOffset;
            this.brVa = brVa;
            this.targetVa = targetVa;
            this.targetReg = targetReg;
            this.inModule = inModule;
        }
    }

    private static final class SiteResolution {
        final String requested;
        final Long resolvedVa;
        final String addressSpace;
        final boolean hooked;
        final String rejectedReason;
        final String targetReg;

        SiteResolution(
                String requested,
                Long resolvedVa,
                String addressSpace,
                boolean hooked,
                String rejectedReason,
                String targetReg
        ) {
            this.requested = requested;
            this.resolvedVa = resolvedVa;
            this.addressSpace = addressSpace;
            this.hooked = hooked;
            this.rejectedReason = rejectedReason;
            this.targetReg = targetReg;
        }

        JsonObject toJson() {
            JsonObject obj = new JsonObject();
            obj.addProperty("requested", requested);
            if (resolvedVa != null) {
                obj.addProperty("resolved_va", String.format("0x%x", resolvedVa));
            } else {
                obj.add("resolved_va", JsonNull.INSTANCE);
            }
            if (addressSpace != null) {
                obj.addProperty("address_space", addressSpace);
            } else {
                obj.add("address_space", JsonNull.INSTANCE);
            }
            obj.addProperty("hooked", hooked);
            if (rejectedReason != null) {
                obj.addProperty("rejected_reason", rejectedReason);
            } else {
                obj.add("rejected_reason", JsonNull.INSTANCE);
            }
            if (targetReg != null) {
                obj.addProperty("target_reg", targetReg);
            } else {
                obj.add("target_reg", JsonNull.INSTANCE);
            }
            return obj;
        }
    }

    private static final class IndirectBranchCollector {
        final long modBase;
        final long modEnd;
        final boolean isArm32;
        final int maxHitsPerSite;
        final int maxTotalHits;
        final Map<EdgeKey, EdgeEntry> edges = new LinkedHashMap<>();
        final Map<Long, Integer> siteHitCounts = new HashMap<>();
        final List<SiteResolution> siteResolutions = new ArrayList<>();
        int sitesHooked;
        int totalHits;
        boolean truncated;
        boolean stopped;

        IndirectBranchCollector(long modBase, long modEnd, boolean isArm32, int maxHitsPerSite, int maxTotalHits) {
            this.modBase = modBase;
            this.modEnd = modEnd;
            this.isArm32 = isArm32;
            this.maxHitsPerSite = maxHitsPerSite;
            this.maxTotalHits = maxTotalHits;
        }

        boolean isStopped() {
            return stopped;
        }

        void onSiteHit(Backend backend, long brOffset, long brVa, ResolvedReg reg) {
            if (totalHits >= maxTotalHits) {
                truncated = true;
                stopped = true;
                backend.emu_stop();
                return;
            }
            int currentSiteHits = siteHitCounts.getOrDefault(brOffset, 0);
            if (currentSiteHits >= maxHitsPerSite) {
                truncated = true;
                return;
            }
            Number regVal;
            try {
                regVal = backend.reg_read(reg.ucRegConst);
            } catch (Throwable ignored) {
                return;
            }
            if (regVal == null) {
                return;
            }
            long targetVa = isArm32 ? (regVal.longValue() & 0xFFFFFFFFL) : regVal.longValue();
            long targetCheckVa = isArm32 ? (targetVa & ~1L) : targetVa;
            boolean inModule = targetCheckVa >= modBase && targetCheckVa < modEnd;

            siteHitCounts.put(brOffset, currentSiteHits + 1);
            totalHits++;

            EdgeKey key = new EdgeKey(brOffset, targetVa);
            EdgeEntry entry = edges.get(key);
            if (entry == null) {
                entry = new EdgeEntry(brOffset, brVa, targetVa, reg.regName, inModule);
                edges.put(key, entry);
            }
            entry.hitCount++;

            if (totalHits >= maxTotalHits) {
                truncated = true;
                stopped = true;
                backend.emu_stop();
            }
        }

        JsonArray toSiteResolutionsJsonArray() {
            JsonArray arr = new JsonArray();
            for (SiteResolution sr : siteResolutions) {
                arr.add(sr.toJson());
            }
            return arr;
        }

        JsonArray toEdgesJsonArray() {
            JsonArray arr = new JsonArray();
            for (EdgeEntry e : edges.values()) {
                JsonObject obj = new JsonObject();
                obj.addProperty("br_offset", String.format("0x%x", e.brOffset));
                obj.addProperty("br_va", String.format("0x%x", e.brVa));
                if (e.inModule) {
                    obj.addProperty("target_offset", String.format("0x%x", e.targetVa - modBase));
                } else {
                    obj.add("target_offset", JsonNull.INSTANCE);
                }
                obj.addProperty("target_va", String.format("0x%x", e.targetVa));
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

    // ------------------------------------------------------------------------------------------------
    // Zero-image-load micro-execution: action="snippet"
    // ------------------------------------------------------------------------------------------------

    private static final int SNIPPET_MIN_BYTES = 2;
    private static final int SNIPPET_MAX_BYTES = 16_384;
    private static final long SNIPPET_DEFAULT_BASE = 0x400000L;
    private static final long SNIPPET_DEFAULT_MAX_INSNS = 10_000L;
    private static final long SNIPPET_MAX_INSNS_CAP = 100_000L;
    private static final long SNIPPET_PAGE_SIZE = 0x1000L;
    private static final long SNIPPET_STACK_SIZE = 0x10000L;
    private static final long SNIPPET_HEAP_SIZE = 0x100000L;
    private static final long SNIPPET_SENTINEL_LR_64 = 0x7ffff0000L;
    private static final long SNIPPET_SENTINEL_LR_32 = 0x7fff0000L;

    private record SnippetOutBuf(int index, long addr, int size) {
    }

    private JsonObject executeSnippet(JsonObject spec, long startNs) {
        String codeHex = getString(spec, "code_hex", null);
        if (codeHex == null || codeHex.isBlank()) {
            return errorResponse("invalid_request", "Missing required field: code_hex", startNs);
        }
        byte[] codeBytes;
        try {
            codeBytes = hexToBytes(codeHex);
        } catch (IllegalArgumentException iae) {
            return errorResponse("invalid_request", "Invalid code_hex: " + iae.getMessage(), startNs);
        }
        if (codeBytes.length < SNIPPET_MIN_BYTES || codeBytes.length > SNIPPET_MAX_BYTES) {
            return errorResponse(
                    "invalid_request",
                    "code_hex must be between " + SNIPPET_MIN_BYTES + " and " + SNIPPET_MAX_BYTES + " bytes",
                    startNs
            );
        }

        String arch = getString(spec, "arch", "arm64").toLowerCase(Locale.ROOT);
        if ("arm32".equals(arch) && hasNonNull(spec, "thumb") && spec.get("thumb").getAsBoolean()) {
            arch = "thumb";
        }
        if (!"arm64".equals(arch) && !"arm32".equals(arch) && !"thumb".equals(arch)) {
            return errorResponse(
                    "invalid_request",
                    "Unsupported snippet arch (expected arm64, arm32, or thumb): " + arch,
                    startNs
            );
        }
        boolean isArm64 = "arm64".equals(arch);
        boolean isThumb = "thumb".equals(arch);

        long baseAddress = SNIPPET_DEFAULT_BASE;
        if (hasNonNull(spec, "base_address")) {
            try {
                baseAddress = parseAddressOrLong(spec.get("base_address"));
            } catch (IllegalArgumentException iae) {
                return errorResponse("invalid_request", "Invalid base_address: " + iae.getMessage(), startNs);
            }
            if (baseAddress == 0L || (baseAddress & (SNIPPET_PAGE_SIZE - 1L)) != 0L) {
                return errorResponse("invalid_request", "base_address must be non-zero and 4KB page-aligned", startNs);
            }
        }

        JsonObject limits = spec.has("limits") && spec.get("limits").isJsonObject()
                ? spec.getAsJsonObject("limits")
                : new JsonObject();
        long requestedMaxInsns = hasNonNull(limits, "max_instructions")
                ? getLong(limits, "max_instructions", SNIPPET_DEFAULT_MAX_INSNS)
                : getLong(limits, "max_insns", SNIPPET_DEFAULT_MAX_INSNS);
        long maxInstructions = clamp(requestedMaxInsns, 1L, SNIPPET_MAX_INSNS_CAP);
        long timeoutMs = clamp(getLong(limits, "timeout_ms", 5_000L), 500L, MAX_TIMEOUT_MS);

        com.github.unidbg.arm.backend.unicorn.Unicorn uc = null;
        try {
            // Ensure native libunicorn is loaded via Unicorn2Factory static initializer
            new Unicorn2Factory(true);
            int ucArch = isArm64 ? UnicornConst.UC_ARCH_ARM64 : UnicornConst.UC_ARCH_ARM;
            int ucMode = isThumb ? UnicornConst.UC_MODE_THUMB : UnicornConst.UC_MODE_ARM;
            uc = new com.github.unidbg.arm.backend.unicorn.Unicorn(ucArch, ucMode);

            if (isArm64) {
                try {
                    uc.reg_write(Arm64Const.UC_ARM64_REG_CPACR_EL1, 3L << 20);
                } catch (Throwable ignored) {
                }
            }

            Set<Long> mappedPages = new HashSet<>();
            long codeMapSize = (codeBytes.length + SNIPPET_PAGE_SIZE - 1L) & -SNIPPET_PAGE_SIZE;
            if (codeBytes.length == codeMapSize) {
                codeMapSize += SNIPPET_PAGE_SIZE; // guard page so codeEnd is mapped
            }
            snippetEnsureMapped(uc, mappedPages, baseAddress, codeMapSize,
                    UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC);
            uc.mem_write(baseAddress, codeBytes);

            long sentinelLr = isArm64 ? SNIPPET_SENTINEL_LR_64 : SNIPPET_SENTINEL_LR_32;
            snippetEnsureMapped(uc, mappedPages, sentinelLr, SNIPPET_PAGE_SIZE,
                    UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC);

            long stackBase = snippetChooseNonOverlapping(0x70000000L, 0x60000000L, baseAddress, codeMapSize, SNIPPET_STACK_SIZE);
            snippetEnsureMapped(uc, mappedPages, stackBase, SNIPPET_STACK_SIZE,
                    UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
            long sp = stackBase + SNIPPET_STACK_SIZE - 0x100L;

            long heapBase = snippetChooseNonOverlapping(0x50000000L, 0x58000000L, baseAddress, codeMapSize, SNIPPET_HEAP_SIZE);
            snippetEnsureMapped(uc, mappedPages, heapBase, SNIPPET_HEAP_SIZE,
                    UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);

            if (isArm64) {
                uc.reg_write(Arm64Const.UC_ARM64_REG_SP, sp);
                uc.reg_write(Arm64Const.UC_ARM64_REG_X30, sentinelLr);
            } else {
                uc.reg_write(ArmConst.UC_ARM_REG_SP, sp);
                uc.reg_write(ArmConst.UC_ARM_REG_LR, sentinelLr);
            }

            // Apply top-level memory_writes and pre_state.memory_writes (auto-mapping RW pages)
            JsonArray memWrites = collectMemoryWrites(spec);
            for (int i = 0; i < memWrites.size(); i++) {
                JsonElement el = memWrites.get(i);
                if (el == null || !el.isJsonObject()) {
                    throw new IllegalArgumentException("memory_writes[" + i + "] must be a JSON object");
                }
                JsonObject obj = el.getAsJsonObject();
                if (!hasNonNull(obj, "address")) {
                    throw new IllegalArgumentException("memory_writes[" + i + "] missing required field: address");
                }
                long va = parseAddressOrLong(obj.get("address"));
                byte[] data = extractByteArg(obj);
                if (data.length == 0) {
                    throw new IllegalArgumentException("memory_writes[" + i + "] has no data");
                }
                snippetEnsureMapped(uc, mappedPages, va, data.length,
                        UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
                uc.mem_write(va, data);
            }

            // Materialize call_args (or args) into registers + heap scratch
            JsonArray rawCallArgs = null;
            if (hasNonNull(spec, "call_args") && spec.get("call_args").isJsonArray()) {
                rawCallArgs = spec.getAsJsonArray("call_args");
            } else if (hasNonNull(spec, "args") && spec.get("args").isJsonArray()) {
                rawCallArgs = spec.getAsJsonArray("args");
            }
            List<SnippetOutBuf> outBufSpecs = new ArrayList<>();
            JsonArray materializedArgs = new JsonArray();
            if (rawCallArgs != null) {
                long[] heapCursor = new long[]{heapBase};
                long heapEnd = heapBase + SNIPPET_HEAP_SIZE;
                int regArgCount = isArm64 ? 8 : 4;
                int wordSize = isArm64 ? 8 : 4;
                for (int i = 0; i < rawCallArgs.size(); i++) {
                    long argVal = snippetMaterializeArg(
                            uc, rawCallArgs.get(i), i, isArm64, heapCursor, heapEnd, outBufSpecs, materializedArgs
                    );
                    if (i < regArgCount) {
                        int regConst = isArm64 ? ARM64_X_REGS[i] : ARM32_R_REGS[i];
                        uc.reg_write(regConst, isArm64 ? argVal : (argVal & 0xFFFFFFFFL));
                    } else {
                        long stackSlot = sp + (long) (i - regArgCount) * wordSize;
                        byte[] word = new byte[wordSize];
                        for (int b = 0; b < wordSize; b++) {
                            word[b] = (byte) ((argVal >>> (b * 8)) & 0xFFL);
                        }
                        uc.mem_write(stackSlot, word);
                    }
                }
            }

            // Apply pre_state.registers (after call_args so explicit registers win)
            JsonObject preRegs = getPreStateRegisters(spec);
            if (preRegs != null) {
                for (Map.Entry<ResolvedReg, Long> w : resolveRegisterWrites(preRegs, !isArm64)) {
                    uc.reg_write(w.getKey().ucRegConst(), w.getValue());
                }
            }

            long codeEnd = baseAddress + codeBytes.length;
            AtomicLong insnsExecuted = new AtomicLong(0L);
            uc.hook_add_new(
                    (com.github.unidbg.arm.backend.unicorn.CodeHook) (u, address, size, user) -> {
                        if (address == sentinelLr || address == codeEnd) {
                            u.emu_stop();
                            return;
                        }
                        insnsExecuted.incrementAndGet();
                    },
                    1L,
                    0L,
                    null
            );

            long startPc = isThumb ? (baseAddress | 1L) : baseAddress;
            uc.emu_start(startPc, sentinelLr, timeoutMs * 1000L, maxInstructions);

            JsonObject regsOut = new JsonObject();
            long retVal;
            if (isArm64) {
                for (int i = 0; i < 8; i++) {
                    long v = uc.reg_read(ARM64_X_REGS[i]);
                    regsOut.addProperty("x" + i, String.format("0x%x", v));
                }
                regsOut.addProperty("sp", String.format("0x%x", uc.reg_read(Arm64Const.UC_ARM64_REG_SP)));
                regsOut.addProperty("lr", String.format("0x%x", uc.reg_read(Arm64Const.UC_ARM64_REG_X30)));
                regsOut.addProperty("pc", String.format("0x%x", uc.reg_read(Arm64Const.UC_ARM64_REG_PC)));
                retVal = uc.reg_read(Arm64Const.UC_ARM64_REG_X0);
            } else {
                for (int i = 0; i < 4; i++) {
                    long v = uc.reg_read(ARM32_R_REGS[i]) & 0xFFFFFFFFL;
                    regsOut.addProperty("r" + i, String.format("0x%x", v));
                }
                regsOut.addProperty("sp", String.format("0x%x", uc.reg_read(ArmConst.UC_ARM_REG_SP) & 0xFFFFFFFFL));
                regsOut.addProperty("lr", String.format("0x%x", uc.reg_read(ArmConst.UC_ARM_REG_LR) & 0xFFFFFFFFL));
                regsOut.addProperty("pc", String.format("0x%x", uc.reg_read(ArmConst.UC_ARM_REG_PC) & 0xFFFFFFFFL));
                retVal = uc.reg_read(ArmConst.UC_ARM_REG_R0) & 0xFFFFFFFFL;
            }

            JsonArray outBuffersJson = new JsonArray();
            for (SnippetOutBuf ob : outBufSpecs) {
                byte[] bufData = uc.mem_read(ob.addr(), ob.size());
                JsonObject obObj = new JsonObject();
                obObj.addProperty("index", ob.index());
                obObj.addProperty("addr", String.format("0x%x", ob.addr()));
                obObj.addProperty("size", ob.size());
                obObj.addProperty("hex", bytesToHex(bufData));
                outBuffersJson.add(obObj);
            }

            JsonArray readMemJson = new JsonArray();
            if (hasNonNull(spec, "read_memory") && spec.get("read_memory").isJsonArray()) {
                JsonArray reqArr = spec.getAsJsonArray("read_memory");
                int count = Math.min(reqArr.size(), MAX_READ_MEMORY_ENTRIES);
                for (int i = 0; i < count; i++) {
                    JsonElement el = reqArr.get(i);
                    JsonObject item = new JsonObject();
                    if (el == null || !el.isJsonObject()) {
                        item.addProperty("status", "error");
                        item.addProperty("error", "read_memory[" + i + "] must be a JSON object");
                        readMemJson.add(item);
                        continue;
                    }
                    JsonObject req = el.getAsJsonObject();
                    try {
                        long va = parseAddressOrLong(req.get("address"));
                        JsonElement szEl = hasNonNull(req, "size") ? req.get("size") : req.get("length");
                        int sz = (int) clamp(parseAddressOrLong(szEl), 1L, MAX_READ_MEMORY_BYTES);
                        item.addProperty("address", String.format("0x%x", va));
                        item.addProperty("size", sz);
                        byte[] data = uc.mem_read(va, sz);
                        item.addProperty("status", "ok");
                        item.addProperty("data_hex", bytesToHex(data));
                        item.addProperty("data_b64", Base64.getEncoder().encodeToString(data));
                    } catch (Throwable rmErr) {
                        item.addProperty("status", "error");
                        item.addProperty("error", safeMsg(rmErr));
                    }
                    readMemJson.add(item);
                }
            }

            JsonObject resp = new JsonObject();
            resp.addProperty("ok", true);
            resp.addProperty("status", "ok");
            resp.addProperty("action", "snippet");
            resp.addProperty("arch", arch);
            resp.addProperty("base_address", String.format("0x%x", baseAddress));
            resp.addProperty("instructions_executed", insnsExecuted.get());
            resp.addProperty("ret_hex", String.format("0x%x", retVal));
            resp.add("registers_out", regsOut);
            resp.add("out_buffers", outBuffersJson);
            resp.add("read_memory", readMemJson);
            resp.add("materialized_args", materializedArgs);
            resp.addProperty("duration_ms", elapsedMs(startNs));
            return resp;
        } catch (IllegalArgumentException iae) {
            return errorResponse("invalid_request", safeMsg(iae), startNs);
        } catch (Throwable t) {
            return errorResponse("sample_fault", "Snippet execution failed: " + safeMsg(t), startNs);
        } finally {
            if (uc != null) {
                try {
                    uc.closeAll();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static long snippetChooseNonOverlapping(
            long preferred, long fallback, long otherBase, long otherSize, long thisSize
    ) {
        long prefEnd = preferred + thisSize;
        long otherEnd = otherBase + otherSize;
        boolean overlaps = Long.compareUnsigned(preferred, otherEnd) < 0
                && Long.compareUnsigned(otherBase, prefEnd) < 0;
        return overlaps ? fallback : preferred;
    }

    private static void snippetEnsureMapped(
            com.github.unidbg.arm.backend.unicorn.Unicorn uc,
            Set<Long> mappedPages,
            long startVa,
            long length,
            int perms
    ) {
        if (length <= 0L) {
            return;
        }
        long startPage = startVa & -SNIPPET_PAGE_SIZE;
        long endPage = (startVa + length + SNIPPET_PAGE_SIZE - 1L) & -SNIPPET_PAGE_SIZE;
        for (long page = startPage; Long.compareUnsigned(page, endPage) < 0; page += SNIPPET_PAGE_SIZE) {
            if (mappedPages.add(page)) {
                uc.mem_map(page, SNIPPET_PAGE_SIZE, perms);
            }
        }
    }

    private static long snippetHeapAlloc(long[] cursor, long heapEnd, int size) {
        int aligned = Math.max(16, (size + 15) & ~15);
        long ptr = cursor[0];
        if (ptr + aligned > heapEnd) {
            throw new IllegalArgumentException("Snippet call_args scratch heap exhausted (max 1MB)");
        }
        cursor[0] = ptr + aligned;
        return ptr;
    }

    private static long snippetMaterializeArg(
            com.github.unidbg.arm.backend.unicorn.Unicorn uc,
            JsonElement el,
            int index,
            boolean isArm64,
            long[] heapCursor,
            long heapEnd,
            List<SnippetOutBuf> outBufSpecs,
            JsonArray materialized
    ) {
        JsonObject mat = new JsonObject();
        mat.addProperty("index", index);
        if (el == null || el.isJsonNull()) {
            mat.addProperty("type", "null");
            mat.addProperty("value", "0x0");
            materialized.add(mat);
            return 0L;
        }
        if (el.isJsonPrimitive()) {
            JsonPrimitive prim = el.getAsJsonPrimitive();
            if (prim.isBoolean()) {
                long v = prim.getAsBoolean() ? 1L : 0L;
                mat.addProperty("type", "int");
                mat.addProperty("value", String.format("0x%x", v));
                materialized.add(mat);
                return v;
            }
            if (prim.isNumber()) {
                long v = parseJsonIntegral(prim);
                mat.addProperty("type", isArm64 ? "long" : "int");
                mat.addProperty("value", String.format("0x%x", v));
                materialized.add(mat);
                return v;
            }
            byte[] raw = prim.getAsString().getBytes(StandardCharsets.UTF_8);
            byte[] cstr = Arrays.copyOf(raw, raw.length + 1);
            long ptr = snippetHeapAlloc(heapCursor, heapEnd, cstr.length);
            uc.mem_write(ptr, cstr);
            mat.addProperty("type", "cstr");
            mat.addProperty("addr", String.format("0x%x", ptr));
            mat.addProperty("size", cstr.length);
            materialized.add(mat);
            return ptr;
        }
        if (el.isJsonObject()) {
            JsonObject obj = el.getAsJsonObject();
            String type = getString(obj, "type", "").toLowerCase(Locale.ROOT);
            switch (type) {
                case "null":
                    mat.addProperty("type", "null");
                    mat.addProperty("value", "0x0");
                    materialized.add(mat);
                    return 0L;
                case "int":
                case "int32":
                case "long":
                case "int64":
                case "ptr": {
                    long v = hasNonNull(obj, "value") ? parseAddressOrLong(obj.get("value")) : 0L;
                    mat.addProperty("type", type);
                    mat.addProperty("value", String.format("0x%x", v));
                    materialized.add(mat);
                    return v;
                }
                case "str":
                case "cstr":
                case "cstring": {
                    String s = getString(obj, "value", "");
                    byte[] raw = s.getBytes(StandardCharsets.UTF_8);
                    byte[] cstr = Arrays.copyOf(raw, raw.length + 1);
                    long ptr = snippetHeapAlloc(heapCursor, heapEnd, cstr.length);
                    uc.mem_write(ptr, cstr);
                    mat.addProperty("type", type);
                    mat.addProperty("addr", String.format("0x%x", ptr));
                    mat.addProperty("size", cstr.length);
                    materialized.add(mat);
                    return ptr;
                }
                case "buffer":
                case "bytes":
                case "hex":
                case "base64": {
                    byte[] data = extractByteArg(obj);
                    long ptr = snippetHeapAlloc(heapCursor, heapEnd, Math.max(1, data.length));
                    if (data.length > 0) {
                        uc.mem_write(ptr, data);
                    }
                    mat.addProperty("type", type);
                    mat.addProperty("addr", String.format("0x%x", ptr));
                    mat.addProperty("size", data.length);
                    materialized.add(mat);
                    return ptr;
                }
                case "out_buf": {
                    byte[] prefill = extractByteArg(obj);
                    int size = hasNonNull(obj, "size") ? (int) parseAddressOrLong(obj.get("size")) : prefill.length;
                    if (size <= 0 || size > MAX_OUT_BUF_BYTES) {
                        throw new IllegalArgumentException("out_buf.size must be 1.." + MAX_OUT_BUF_BYTES);
                    }
                    if (prefill.length > size) {
                        size = prefill.length;
                    }
                    long ptr = snippetHeapAlloc(heapCursor, heapEnd, size);
                    byte[] init = new byte[size];
                    if (prefill.length > 0) {
                        System.arraycopy(prefill, 0, init, 0, prefill.length);
                    }
                    uc.mem_write(ptr, init);
                    outBufSpecs.add(new SnippetOutBuf(index, ptr, size));
                    mat.addProperty("type", "out_buf");
                    mat.addProperty("addr", String.format("0x%x", ptr));
                    mat.addProperty("size", size);
                    materialized.add(mat);
                    return ptr;
                }
                default:
                    throw new IllegalArgumentException("Unsupported snippet arg type: " + type);
            }
        }
        throw new IllegalArgumentException("Unsupported snippet call_args element at index " + index);
    }
}
