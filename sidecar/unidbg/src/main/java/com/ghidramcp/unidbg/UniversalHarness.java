package com.ghidramcp.unidbg;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.ios.DarwinEmulatorBuilder;
import com.github.unidbg.linux.LinuxModule;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.InitFunction;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Universal data-driven unidbg execution harness supporting Android (.so) and iOS (Mach-O)
 * targets without per-sample Java code generation.
 */
public class UniversalHarness {

    private static final long DEFAULT_TIMEOUT_MS = 25_000L;
    private static final long MAX_TIMEOUT_MS = 120_000L;
    private static final long HALT_GRACE_MS = 2_000L;
    private static final int DEFAULT_MAX_DUMP_MB = 32;
    private static final int MAX_DUMP_MB_CAP = 128;
    private static final int MAX_TRACE_ENTRIES = 2_048;
    private static final int MAX_EXTRACTED_STRINGS = 200;
    private static final int MAX_DIRTY_REGIONS = 128;
    private static final int DIRTY_PAGE_SIZE = 4096;
    private static final int HALT_EXIT_CODE = 70;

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

        return Collections.unmodifiableMap(profiles);
    }

    public void shutdown() {
        watchdogExecutor.shutdownNow();
    }

    public JsonObject execute(JsonObject spec) {
        long startNs = System.nanoTime();
        JsonObject response = new JsonObject();

        String target = getString(spec, "target", null);
        if (target == null || target.isBlank()) {
            return errorResponse("invalid_request", "Missing required field: target", startNs);
        }
        File targetFile = new File(target);
        if (!targetFile.isFile() || !targetFile.canRead()) {
            return errorResponse("invalid_request", "Target binary not found or unreadable", startNs);
        }

        String arch = getString(spec, "arch", "arm64").toLowerCase();
        if (!"arm64".equals(arch) && !"arm32".equals(arch)) {
            return errorResponse("invalid_request", "Unsupported arch (expected arm64 or arm32): " + arch, startNs);
        }

        String platform = getString(spec, "platform", "android").toLowerCase();
        if (!"android".equals(platform) && !"ios".equals(platform)) {
            return errorResponse("invalid_request", "Unsupported platform (expected android or ios): " + platform, startNs);
        }

        String profileName = getString(spec, "profile", "pixel7_a13");
        Map<String, String> profileVars = DEVICE_PROFILES.getOrDefault(
                profileName, DEVICE_PROFILES.get("pixel7_a13")
        );

        String action = getString(spec, "action", "unpack").toLowerCase();
        String apkPath = getString(spec, "apk_path", null);
        String entry = getString(spec, "entry", null);
        boolean autoStub = !spec.has("auto_stub") || spec.get("auto_stub").getAsBoolean();
        String outboxDir = getString(spec, "outbox_dir",
                System.getenv().getOrDefault("UNIDBG_OUTBOX_DIR", "/outbox"));

        JsonObject limits = spec.has("limits") && spec.get("limits").isJsonObject()
                ? spec.getAsJsonObject("limits")
                : new JsonObject();
        long timeoutMs = clamp(getLong(limits, "timeout_ms", DEFAULT_TIMEOUT_MS), 500L, MAX_TIMEOUT_MS);
        long maxInsns = Math.max(0L, getLong(limits, "max_insns", 0L));
        int maxDumpMb = (int) clamp(getLong(limits, "max_dump_mb", DEFAULT_MAX_DUMP_MB), 1L, MAX_DUMP_MB_CAP);

        Map<String, JsonElement> rules = extractRules(spec);

        boolean needsUnicorn = "trace".equals(action) || maxInsns > 0;
        String backendChoice = needsUnicorn ? "unicorn2" : "dynarmic";

        response.addProperty("action", action);
        response.addProperty("arch", arch);
        response.addProperty("platform", platform);
        response.addProperty("profile", profileName);

        try {
            return runWithBackend(
                    spec, targetFile, arch, platform, profileVars, apkPath, action,
                    entry, rules, autoStub, outboxDir, timeoutMs, maxInsns, maxDumpMb,
                    backendChoice, startNs
            );
        } catch (UnsatisfiedLinkError | NoClassDefFoundError | BackendException e) {
            // If Dynarmic fails to initialize or execute, retry once on Unicorn2
            if (!needsUnicorn && "dynarmic".equals(backendChoice)) {
                return runWithBackend(
                        spec, targetFile, arch, platform, profileVars, apkPath, action,
                        entry, rules, autoStub, outboxDir, timeoutMs, maxInsns, maxDumpMb,
                        "unicorn2", startNs
                );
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
            Map<String, String> profileVars,
            String apkPath,
            String action,
            String entry,
            Map<String, JsonElement> rules,
            boolean autoStub,
            String outboxDir,
            long timeoutMs,
            long maxInsns,
            int maxDumpMb,
            String backendChoice,
            long startNs
    ) {
        JsonObject response = new JsonObject();
        response.addProperty("action", action);
        response.addProperty("arch", arch);
        response.addProperty("platform", platform);
        response.addProperty("backend", backendChoice);

        AtomicBoolean finished = new AtomicBoolean(false);
        AtomicBoolean timedOut = new AtomicBoolean(false);
        AtomicBoolean insnLimitHit = new AtomicBoolean(false);
        AtomicLong insnCounter = new AtomicLong(0L);
        List<JsonObject> traceEntries = new ArrayList<>();
        RuleJni ruleJni = null;

        Emulator<?> emulator = null;
        ScheduledFuture<?> watchdogFuture = null;
        ScheduledFuture<?> haltFuture = null;

        try {
            BackendFactory factory = "unicorn2".equals(backendChoice)
                    ? new Unicorn2Factory(true)
                    : new DynarmicFactory(true);

            emulator = buildEmulator(platform, arch, profileVars, factory);
            final Emulator<?> emuRef = emulator;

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
                watchdogExecutor.schedule(() -> {
                    if (!finished.get()) {
                        Runtime.getRuntime().halt(HALT_EXIT_CODE);
                    }
                }, HALT_GRACE_MS, TimeUnit.MILLISECONDS);
            }, timeoutMs, TimeUnit.MILLISECONDS);

            Memory memory = emulator.getMemory();
            Module module;
            VM vm = null;
            DalvikModule dm = null;

            if ("android".equals(platform)) {
                AndroidEmulator androidEmu = (AndroidEmulator) emulator;
                int sdkInt = parseIntOrDefault(profileVars.get("sdk_int"), 33);
                memory.setLibraryResolver(new AndroidResolver(sdkInt >= 23 ? 23 : 19));

                File apkFile = (apkPath != null && !apkPath.isBlank()) ? new File(apkPath) : null;
                if (apkFile != null && apkFile.isFile()) {
                    vm = androidEmu.createDalvikVM(apkFile);
                } else {
                    vm = androidEmu.createDalvikVM();
                }
                vm.setVerbose(false);

                Map<String, String> apkFields = extractApkFields(vm, apkFile);
                ruleJni = new RuleJni(rules, profileVars, apkFields, autoStub);
                vm.setJni(ruleJni);

                // Load without init first so we can capture pre-init memory for diffing
                dm = vm.loadLibrary(targetFile, false);
                module = dm.getModule();
            } else {
                // iOS Mach-O target (runs Mach-O initializers on load)
                module = emulator.loadLibrary(targetFile, true);
            }

            long moduleSize = module.size;
            int maxDumpBytes = maxDumpMb * 1024 * 1024;
            int snapshotLen = (int) Math.min(moduleSize, maxDumpBytes);
            byte[] beforeSnapshot = safeReadMemory(emulator.getBackend(), module.base, snapshotLen);

            // Install Unicorn2 code hook for instruction counting and/or tracing
            if ("unicorn2".equals(backendChoice) && (maxInsns > 0 || "trace".equals(action))) {
                final long modBase = module.base;
                final long modEnd = module.base + module.size;
                final boolean recordTrace = "trace".equals(action);
                emulator.getBackend().hook_add_new(new CodeHook() {
                    @Override
                    public void hook(Backend backend, long address, int size, Object user) {
                        long count = insnCounter.incrementAndGet();
                        if (recordTrace && traceEntries.size() < MAX_TRACE_ENTRIES) {
                            JsonObject step = new JsonObject();
                            step.addProperty("pc", String.format("0x%x", address));
                            if (address >= modBase && address < modEnd) {
                                step.addProperty("offset", String.format("0x%x", address - modBase));
                            }
                            step.addProperty("size", size);
                            traceEntries.add(step);
                        }
                        if (maxInsns > 0 && count >= maxInsns) {
                            insnLimitHit.set(true);
                            backend.emu_stop();
                        }
                    }

                    @Override
                    public void onAttach(UnHook unHook) {
                    }

                    @Override
                    public void detach() {
                    }
                }, modBase, modEnd, null);
            }

            // Run .init_array and JNI_OnLoad (for Android)
            if ("android".equals(platform) && dm != null) {
                if (module instanceof LinuxModule linuxModule) {
                    for (InitFunction initFn : linuxModule.initFunctionList) {
                        if (timedOut.get() || insnLimitHit.get()) {
                            break;
                        }
                        initFn.call(emulator);
                    }
                }
                if (!timedOut.get() && !insnLimitHit.get()) {
                    try {
                        dm.callJNI_OnLoad(emulator);
                    } catch (UnsupportedOperationException e) {
                        // Propagate missing JNI cleanly when autoStub=false
                        throw e;
                    } catch (Throwable ignored) {
                        // Some native libs do not export JNI_OnLoad; safe to continue for non-JNI targets
                    }
                }
            }

            // Dispatch action
            if (!timedOut.get() && !insnLimitHit.get()) {
                switch (action) {
                    case "unpack":
                    case "dump":
                        if (entry != null && !entry.isBlank()) {
                            JsonElement callRes = invokeEntry(emulator, vm, module, entry,
                                    spec.has("args") && spec.get("args").isJsonArray()
                                            ? spec.getAsJsonArray("args") : new JsonArray());
                            response.add("result", callRes);
                        }
                        break;
                    case "call":
                    case "trace":
                        if (entry == null || entry.isBlank()) {
                            throw new IllegalArgumentException("Action '" + action + "' requires 'entry'");
                        }
                        JsonArray callArgs = spec.has("args") && spec.get("args").isJsonArray()
                                ? spec.getAsJsonArray("args")
                                : new JsonArray();
                        JsonElement callResult = invokeEntry(emulator, vm, module, entry, callArgs);
                        response.add("result", callResult);
                        break;
                    case "batch_oracle":
                        if (entry == null || entry.isBlank()) {
                            throw new IllegalArgumentException("Action 'batch_oracle' requires 'entry'");
                        }
                        JsonArray batchArgs = spec.has("batch_args") && spec.get("batch_args").isJsonArray()
                                ? spec.getAsJsonArray("batch_args")
                                : new JsonArray();
                        JsonArray batchResults = new JsonArray();
                        for (JsonElement item : batchArgs) {
                            if (timedOut.get() || insnLimitHit.get()) {
                                break;
                            }
                            JsonArray rowArgs = item.isJsonArray() ? item.getAsJsonArray() : singleElementArray(item);
                            JsonObject rowOut = new JsonObject();
                            try {
                                rowOut.addProperty("ok", true);
                                rowOut.add("result", invokeEntry(emulator, vm, module, entry, rowArgs));
                            } catch (Throwable rowErr) {
                                rowOut.addProperty("ok", false);
                                rowOut.addProperty("error", safeMsg(rowErr));
                            }
                            batchResults.add(rowOut);
                        }
                        response.add("batch_results", batchResults);
                        break;
                    default:
                        throw new IllegalArgumentException("Unknown action: " + action);
                }
            }

            // Capture post-execution memory snapshot, compute dirty diffs & printable strings
            byte[] afterSnapshot = safeReadMemory(emulator.getBackend(), module.base, snapshotLen);
            List<JsonObject> dirtyRegions = computeDirtyRegions(beforeSnapshot, afterSnapshot);
            response.add("dirty_regions", toJsonArray(dirtyRegions));

            List<String> extractedStrings = extractPrintableStrings(beforeSnapshot, afterSnapshot, dirtyRegions);
            JsonArray stringsArr = new JsonArray();
            for (String s : extractedStrings) {
                stringsArr.add(s);
            }
            response.add("extracted_strings", stringsArr);

            // Persist memory dump to outbox for unpack / dump actions
            if ("unpack".equals(action) || "dump".equals(action)) {
                writeOutboxDump(response, outboxDir, targetFile.getName(), afterSnapshot);
            }

            if ("trace".equals(action)) {
                response.add("trace", toJsonArray(traceEntries));
            }

            attachJniTelemetry(response, ruleJni);
            response.addProperty("insns_executed", insnCounter.get());
            response.addProperty("duration_ms", elapsedMs(startNs));

            if (timedOut.get()) {
                response.addProperty("ok", false);
                response.addProperty("status", "timeout");
                response.addProperty("error", "Emulation timed out after " + timeoutMs + " ms");
            } else if (insnLimitHit.get()) {
                response.addProperty("ok", false);
                response.addProperty("status", "insn_limit");
                response.addProperty("error", "Instruction limit reached: " + maxInsns);
            } else {
                response.addProperty("ok", true);
                response.addProperty("status", "ok");
            }
            return response;

        } catch (UnsupportedOperationException e) {
            attachJniTelemetry(response, ruleJni);
            response.addProperty("ok", false);
            response.addProperty("status", "missing_jni");
            response.addProperty("error", safeMsg(e));
            response.addProperty("insns_executed", insnCounter.get());
            response.addProperty("duration_ms", elapsedMs(startNs));
            return response;
        } catch (IllegalArgumentException e) {
            attachJniTelemetry(response, ruleJni);
            response.addProperty("ok", false);
            response.addProperty("status", "invalid_request");
            response.addProperty("error", safeMsg(e));
            response.addProperty("duration_ms", elapsedMs(startNs));
            return response;
        } catch (Throwable t) {
            attachJniTelemetry(response, ruleJni);
            response.addProperty("ok", false);
            response.addProperty("status", timedOut.get() ? "timeout" : "sample_fault");
            response.addProperty("error", safeMsg(t));
            response.addProperty("insns_executed", insnCounter.get());
            response.addProperty("duration_ms", elapsedMs(startNs));
            return response;
        } finally {
            finished.set(true);
            if (watchdogFuture != null) {
                watchdogFuture.cancel(false);
            }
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

    private Emulator<?> buildEmulator(
            String platform,
            String arch,
            Map<String, String> profileVars,
            BackendFactory factory
    ) {
        String processName = profileVars.getOrDefault("process_name", "com.ghidramcp.target");
        if ("ios".equals(platform)) {
            DarwinEmulatorBuilder builder = "arm64".equals(arch)
                    ? DarwinEmulatorBuilder.for64Bit()
                    : DarwinEmulatorBuilder.for32Bit();
            return builder
                    .setProcessName(processName)
                    .addBackendFactory(factory)
                    .build();
        }
        AndroidEmulatorBuilder builder = "arm64".equals(arch)
                ? AndroidEmulatorBuilder.for64Bit()
                : AndroidEmulatorBuilder.for32Bit();
        return builder
                .setProcessName(processName)
                .addBackendFactory(factory)
                .build();
    }

    private JsonElement invokeEntry(
            Emulator<?> emulator,
            VM vm,
            Module module,
            String entry,
            JsonArray rawArgs
    ) {
        // JNI signature invocation: "com/example/Foo->bar(Ljava/lang/String;)Ljava/lang/String;"
        if (vm != null && entry.contains("->")) {
            int arrow = entry.indexOf("->");
            String className = entry.substring(0, arrow).trim();
            String methodSig = entry.substring(arrow + 2).trim();
            DvmClass dvmClass = vm.resolveClass(className);
            Object[] jniArgs = convertJniArgs(vm, rawArgs);
            DvmObject<?> ret = dvmClass.callStaticJniMethodObject(emulator, methodSig, jniArgs);
            return serializeDvmReturn(ret);
        }

        // Native symbol or hex offset invocation
        List<MemoryBlock> tempBlocks = new ArrayList<>();
        try {
            Object[] nativeArgs = convertNativeArgs(emulator, rawArgs, tempBlocks);
            Number retVal;
            if (entry.startsWith("0x") || entry.startsWith("0X")) {
                long offset = Long.parseUnsignedLong(entry.substring(2), 16);
                retVal = module.callFunction(emulator, offset, nativeArgs);
            } else {
                Symbol sym = module.findSymbolByName(entry, false);
                if (sym == null) {
                    throw new IllegalArgumentException("Symbol not found in target module: " + entry);
                }
                retVal = sym.call(emulator, nativeArgs);
            }
            return serializeNativeReturn(emulator, retVal);
        } finally {
            for (MemoryBlock block : tempBlocks) {
                try {
                    block.free();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private Object[] convertJniArgs(VM vm, JsonArray rawArgs) {
        Object[] out = new Object[rawArgs.size()];
        for (int i = 0; i < rawArgs.size(); i++) {
            JsonElement el = rawArgs.get(i);
            if (el == null || el.isJsonNull()) {
                out[i] = null;
            } else if (el.isJsonPrimitive()) {
                if (el.getAsJsonPrimitive().isBoolean()) {
                    out[i] = el.getAsBoolean();
                } else if (el.getAsJsonPrimitive().isNumber()) {
                    out[i] = el.getAsNumber();
                } else {
                    out[i] = new StringObject(vm, el.getAsString());
                }
            } else if (el.isJsonObject()) {
                JsonObject obj = el.getAsJsonObject();
                String type = getString(obj, "type", "str").toLowerCase();
                String val = getString(obj, "value", "");
                switch (type) {
                    case "hex":
                        out[i] = new ByteArray(vm, hexToBytes(val));
                        break;
                    case "base64":
                        out[i] = new ByteArray(vm, Base64.getDecoder().decode(val));
                        break;
                    case "bytes":
                        out[i] = new ByteArray(vm, val.getBytes(StandardCharsets.UTF_8));
                        break;
                    case "int":
                        out[i] = Integer.decode(val);
                        break;
                    case "long":
                        out[i] = Long.decode(val);
                        break;
                    default:
                        out[i] = new StringObject(vm, val);
                        break;
                }
            } else {
                out[i] = new StringObject(vm, el.toString());
            }
        }
        return out;
    }

    private Object[] convertNativeArgs(
            Emulator<?> emulator,
            JsonArray rawArgs,
            List<MemoryBlock> tempBlocks
    ) {
        Memory memory = emulator.getMemory();
        Object[] out = new Object[rawArgs.size()];
        for (int i = 0; i < rawArgs.size(); i++) {
            JsonElement el = rawArgs.get(i);
            if (el == null || el.isJsonNull()) {
                out[i] = 0L;
            } else if (el.isJsonPrimitive()) {
                if (el.getAsJsonPrimitive().isBoolean()) {
                    out[i] = el.getAsBoolean() ? 1 : 0;
                } else if (el.getAsJsonPrimitive().isNumber()) {
                    out[i] = el.getAsLong();
                } else {
                    out[i] = el.getAsString();
                }
            } else if (el.isJsonObject()) {
                JsonObject obj = el.getAsJsonObject();
                String type = getString(obj, "type", "str").toLowerCase();
                String val = getString(obj, "value", "");
                switch (type) {
                    case "hex": {
                        byte[] bytes = hexToBytes(val);
                        MemoryBlock blk = memory.malloc(Math.max(1, bytes.length), true);
                        blk.getPointer().write(0, bytes, 0, bytes.length);
                        tempBlocks.add(blk);
                        out[i] = blk.getPointer();
                        break;
                    }
                    case "base64": {
                        byte[] bytes = Base64.getDecoder().decode(val);
                        MemoryBlock blk = memory.malloc(Math.max(1, bytes.length), true);
                        blk.getPointer().write(0, bytes, 0, bytes.length);
                        tempBlocks.add(blk);
                        out[i] = blk.getPointer();
                        break;
                    }
                    case "int":
                        out[i] = Integer.decode(val);
                        break;
                    case "long":
                    case "ptr":
                        out[i] = Long.decode(val);
                        break;
                    default:
                        out[i] = val;
                        break;
                }
            } else {
                out[i] = el.toString();
            }
        }
        return out;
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
        out.addProperty("int_value", v);
        out.addProperty("hex_value", String.format("0x%x", v));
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

    private static byte[] safeReadMemory(Backend backend, long base, int length) {
        if (length <= 0) {
            return new byte[0];
        }
        try {
            return backend.mem_read(base, length);
        } catch (Throwable ignored) {
            return new byte[0];
        }
    }

    private static List<JsonObject> computeDirtyRegions(byte[] before, byte[] after) {
        List<JsonObject> regions = new ArrayList<>();
        int len = Math.min(before.length, after.length);
        int offset = 0;
        while (offset < len && regions.size() < MAX_DIRTY_REGIONS) {
            int end = Math.min(len, offset + DIRTY_PAGE_SIZE);
            boolean dirty = false;
            for (int i = offset; i < end; i++) {
                if (before[i] != after[i]) {
                    dirty = true;
                    break;
                }
            }
            if (dirty) {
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
                reg.addProperty("size", runEnd - runStart);
                regions.add(reg);
                offset = runEnd;
            } else {
                offset = end;
            }
        }
        return regions;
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
            return obj.get(key).getAsLong();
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
        byte[] out = new byte[len / 2];
        for (int i = 0; i + 1 < len; i += 2) {
            out[i / 2] = (byte) ((Character.digit(clean.charAt(i), 16) << 4)
                    + Character.digit(clean.charAt(i + 1), 16));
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
}
