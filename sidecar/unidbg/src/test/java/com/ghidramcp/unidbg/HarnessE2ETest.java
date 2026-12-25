package com.ghidramcp.unidbg;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.BaseVM;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.jni.ProxyDvmObject;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.CRC32;

/**
 * Dependency-free end-to-end self test for {@link UniversalHarness} (no JUnit in the pom).
 *
 * <p>Uses the AOSP libz.so shipped inside unidbg-android as a generic, sample-agnostic target.
 * Run with {@code UNIDBG_FILES_ROOT=<dir>} pointing at a writable directory:
 * <pre>
 *   UNIDBG_FILES_ROOT=/tmp/unidbg-e2e java -cp target/classes:target/test-classes:$(deps) \
 *       com.ghidramcp.unidbg.HarnessE2ETest
 * </pre>
 */
public final class HarnessE2ETest {

    private static int failures = 0;
    private static int passes = 0;

    public static void main(String[] args) throws Exception {
        runAllChecks(true);
    }

    /** Maven Surefire JUnit 5 entry point so {@code mvn -f sidecar/unidbg/pom.xml test} runs the full E2E suite. */
    @Test
    public void testHarnessE2E() throws Exception {
        failures = 0;
        passes = 0;
        runAllChecks(false);
    }

    private static void runAllChecks(boolean exitOnFailure) throws Exception {
        unitChecks();
        snippetCheck();
        String rootEnv = System.getenv("UNIDBG_FILES_ROOT");
        if (rootEnv == null || rootEnv.isBlank()) {
            System.out.println("[skip] UNIDBG_FILES_ROOT not set; only unit checks executed");
            finish(exitOnFailure);
            return;
        }
        Path root = Paths.get(rootEnv).toAbsolutePath();
        Files.createDirectories(root);
        Path lib64 = extract("android/sdk23/lib64/libz.so", root.resolve("libz64.so"));
        Path lib32 = extract("android/sdk23/lib/libz.so", root.resolve("libz32.so"));

        UniversalHarness h = new UniversalHarness();
        try {
            for (String arch : new String[]{"arm64", "arm32"}) {
                Path lib = "arm64".equals(arch) ? lib64 : lib32;
                e2e(h, arch, lib);
            }
            Path libc64 = extract("android/sdk23/lib64/libc.so", root.resolve("libc64.so"));
            Path libc32 = extract("android/sdk23/lib/libc.so", root.resolve("libc32.so"));
            thumbCheck(h, libc32);
            detCheck(h, "arm64", libc64);
            detCheck(h, "arm32", libc32);
            opt60Checks(h, root);
            coverageProbeChecks(h, root, lib64, lib32, libc64);
            iosMemoryWritesAutoMapCheck(h, root);
            opt69Checks(h, root, lib64);
        } finally {
            h.shutdown();
        }
        finish(exitOnFailure);
    }

    /** ARM32 Thumb entry by raw offset: bit 0 must be preserved when thumb=true. */
    private static void thumbCheck(UniversalHarness h, Path libc32) throws Exception {
        long off;
        AndroidEmulator emu = AndroidEmulatorBuilder.for32Bit().build();
        try {
            emu.getMemory().setLibraryResolver(new AndroidResolver(23));
            Module m = emu.loadLibrary(libc32.toFile(), false);
            off = m.findSymbolByName("strlen", false).getAddress() - m.base;
        } finally {
            emu.close();
        }
        if ((off & 1L) == 0L) {
            System.out.println("[skip] libc strlen is not Thumb; thumb check skipped");
            return;
        }
        JsonObject th = base("arm32", libc32, "call", String.format("0x%x", off & ~1L), "[\"abcd\"]");
        th.addProperty("address_space", "offset");
        th.addProperty("thumb", true);
        JsonObject r = run(h, th);
        check("[arm32] thumb entry by offset", r.get("ok").getAsBoolean() && intValue(r) == 4L);
    }

    /** deterministic_env against bionic libc exports (time / gettimeofday / arc4random_buf / arc4random). */
    private static void detCheck(UniversalHarness h, String arch, Path libc) throws Exception {
        String tag = "[" + arch + "] det ";
        boolean is64 = "arm64".equals(arch);
        JsonObject s = base(arch, libc, "call", "time", "[0]");
        s.add("deterministic_env", JsonParser.parseString("{\"seed\":\"0x1234\",\"epoch_sec\":1234567890}"));
        JsonObject r = run(h, s);
        check(tag + "time() == epoch_sec", r.get("ok").getAsBoolean() && (intValue(r) & 0xFFFFFFFFL) == 1234567890L);
        JsonObject applied = r.has("deterministic_env_applied") ? r.getAsJsonObject("deterministic_env_applied") : null;
        check(tag + "applied metadata", applied != null && applied.get("enabled").getAsBoolean()
                && "0x1234".equals(applied.get("seed").getAsString())
                && applied.get("epoch_sec").getAsLong() == 1234567890L
                && applied.getAsJsonArray("hooked_symbols").size() > 0
                && applied.getAsJsonObject("hits").has("time"));

        int tvSize = is64 ? 16 : 8;
        s = base(arch, libc, "call", "gettimeofday", "[{\"type\":\"out_buf\",\"size\":" + tvSize + "}, 0]");
        s.add("deterministic_env", JsonParser.parseString("true"));
        r = run(h, s);
        String tvHex = outHex(r, 0);
        String expectSec = is64 ? "00f1536500000000" : "00f15365"; // 1700000000 LE
        check(tag + "gettimeofday default epoch", r.get("ok").getAsBoolean() && tvHex.startsWith(expectSec));
        if (!tvHex.startsWith(expectSec)) {
            System.out.println("    tv=" + tvHex + " det=" + r.get("deterministic_env_applied") + " res=" + r.get("result"));
        }

        String bufArgs = "[{\"type\":\"out_buf\",\"size\":32}, 32]";
        s = base(arch, libc, "call", "arc4random_buf", bufArgs);
        s.add("deterministic_env", JsonParser.parseString("true"));
        String a1 = outHex(run(h, s), 0);
        String a2 = outHex(run(h, s), 0);
        s.add("deterministic_env", JsonParser.parseString("{\"seed\":99}"));
        String a3 = outHex(run(h, s), 0);
        check(tag + "arc4random_buf reproducible", a1.length() == 64 && a1.equals(a2)
                && !a1.equals("0".repeat(64)));
        check(tag + "arc4random_buf seed-sensitive", a3.length() == 64 && !a1.equals(a3));

        s = base(arch, libc, "call", "arc4random", "[]");
        s.add("deterministic_env", JsonParser.parseString("true"));
        long v1 = intValue(run(h, s));
        long v2 = intValue(run(h, s));
        check(tag + "arc4random reproducible", v1 != Long.MIN_VALUE && v1 == v2);

        s = base(arch, libc, "call", "time", "[0]");
        s.add("deterministic_env", JsonParser.parseString("false"));
        r = run(h, s);
        check(tag + "disabled -> real time, no metadata", r.get("ok").getAsBoolean()
                && !r.has("deterministic_env_applied") && (intValue(r) & 0xFFFFFFFFL) > 1700000000L);
    }

    private static String outHex(JsonObject r, int idx) {
        if (r == null || !r.has("out_buffers")) {
            return "";
        }
        for (JsonElement e : r.getAsJsonArray("out_buffers")) {
            JsonObject o = e.getAsJsonObject();
            if (o.get("index").getAsInt() == idx) {
                return o.get("hex").getAsString();
            }
        }
        return "";
    }

    private static void finish(boolean exitOnFailure) {
        System.out.printf("RESULT: %d passed, %d failed%n", passes, failures);
        if (failures > 0) {
            if (exitOnFailure) {
                System.exit(1);
            }
            throw new AssertionError("HarnessE2ETest had " + failures + " failure(s)");
        }
    }

    /**
     * opt60 regression suite (100% generic synthetic ARM64 ELF64 .so):
     * 1. DalvikVM64 null jmethodID NPE -> ok:false, status:"jni_fault", fault_detail:{pc,lr,reason}, zero stdout debugger flood.
     * 2. Split limits.init_max_insns vs entry limits.max_insns -> heavy JNI_OnLoad never starves entry max_insns or trace.
     * 3. Init phase exceeding limits.init_max_insns -> ok:false, status:"init_insn_limit" noting target entry not reached.
     * 4. Top-level response keys begin with ["ok", "status", "error"] on both success and failure responses.
     * 5. read_memory accepts "length" alias for "size".
     */
    private static void opt60Checks(UniversalHarness h, Path root) throws Exception {
        Path synthSo = buildSyntheticOpt60Arm64So(root.resolve("libopt60_synth.so"));

        // 1. JNI fault (DalvikVM64 jmethodID is null) without ConsoleDebugger stdout spam
        // (tested on unicorn2; upstream dynarmic native lib aborts the host JVM on Apple Silicon W^X)
        for (String backend : new String[]{"unicorn2"}) {
            JsonObject faultSpec = base("arm64", synthSo, "call",
                    "com/example/Probe->nullMethodFault()Ljava/lang/Object;", "[]");
            faultSpec.addProperty("backend", backend);
            faultSpec.getAsJsonObject("limits").addProperty("timeout_ms", 3_000);

            PrintStream origOut = System.out;
            ByteArrayOutputStream capturedOut = new ByteArrayOutputStream();
            JsonObject r;
            try (PrintStream ps = new PrintStream(capturedOut, true, StandardCharsets.UTF_8)) {
                System.setOut(ps);
                r = h.execute(faultSpec);
            } finally {
                System.setOut(origOut);
            }
            String stdoutText = capturedOut.toString(StandardCharsets.UTF_8);
            check("[opt60 " + backend + "] jni_fault zero ConsoleDebugger stdout flood",
                    !stdoutText.contains("debugger break at") && !stdoutText.contains(">>> x0="));
            check("[opt60 " + backend + "] jni_fault ok=false & status=jni_fault",
                    !r.get("ok").getAsBoolean()
                            && "jni_fault".equals(r.get("status").getAsString())
                            && r.get("error").getAsString().contains("jmethodID"));
            JsonObject fd = r.has("fault_detail") && r.get("fault_detail").isJsonObject()
                    ? r.getAsJsonObject("fault_detail") : null;
            check("[opt60 " + backend + "] jni_fault structured fault_detail",
                    fd != null
                            && fd.has("pc") && !fd.get("pc").isJsonNull()
                            && fd.has("lr") && fd.get("lr").getAsString().startsWith("0x")
                            && fd.has("lr_offset") && "0x450".equals(fd.get("lr_offset").getAsString())
                            && fd.has("reason") && fd.get("reason").getAsString().contains("jmethodID"));
            List<String> keys = new ArrayList<>(r.keySet());
            check("[opt60 " + backend + "] ok,status,error inserted first on error",
                    keys.size() >= 3
                            && "ok".equals(keys.get(0))
                            && "status".equals(keys.get(1))
                            && "error".equals(keys.get(2)));
        }

        // 2. Heavy JNI_OnLoad (~604 insns) does NOT starve entry max_insns=20 on call or trace(trace_include_init=false)
        JsonObject callSpec = base("arm64", synthSo, "call", "fast_add", "[35]");
        callSpec.getAsJsonObject("limits").addProperty("max_insns", 20);
        JsonObject callResp = run(h, callSpec);
        List<String> okKeys = new ArrayList<>(callResp.keySet());
        check("[opt60] ok,status,error inserted first on success",
                okKeys.size() >= 3
                        && "ok".equals(okKeys.get(0))
                        && "status".equals(okKeys.get(1))
                        && "error".equals(okKeys.get(2)));
        check("[opt60] call entry budget not starved by 604-insn JNI_OnLoad",
                callResp.get("ok").getAsBoolean()
                        && intValue(callResp) == 42L
                        && callResp.get("insns_executed").getAsLong() <= 5L
                        && callResp.has("init_insns_executed")
                        && callResp.get("init_insns_executed").getAsLong() >= 600L);

        JsonObject traceSpec = base("arm64", synthSo, "trace", "fast_add", "[35]");
        traceSpec.addProperty("trace_include_init", false);
        traceSpec.getAsJsonObject("limits").addProperty("max_insns", 20);
        JsonObject traceResp = run(h, traceSpec);
        JsonArray tr = traceResp.has("trace") ? traceResp.getAsJsonArray("trace") : new JsonArray();
        check("[opt60] trace(trace_include_init=false) resets counter at entry",
                traceResp.get("ok").getAsBoolean()
                        && intValue(traceResp) == 42L
                        && tr.size() == 2
                        && traceResp.get("insns_executed").getAsLong() == 2L);

        // 3. Init phase exceeding limits.init_max_insns=100 returns status="init_insn_limit"
        JsonObject initLimitSpec = base("arm64", synthSo, "call", "fast_add", "[35]");
        initLimitSpec.getAsJsonObject("limits").addProperty("init_max_insns", 100);
        initLimitSpec.getAsJsonObject("limits").addProperty("max_insns", 50);
        JsonObject initLimitResp = h.execute(initLimitSpec);
        check("[opt60] init_max_insns exceeded -> status=init_insn_limit",
                !initLimitResp.get("ok").getAsBoolean()
                        && "init_insn_limit".equals(initLimitResp.get("status").getAsString())
                        && initLimitResp.get("error").getAsString().contains("fast_add")
                        && initLimitResp.get("error").getAsString().contains("not reached"));

        // 4. read_memory length alias on Java harness
        JsonObject rmSpec = base("arm64", synthSo, "call", "fast_add", "[1]");
        rmSpec.add("read_memory", JsonParser.parseString("[{\"address\":\"0x0\",\"address_space\":\"offset\",\"length\":4}]"));
        JsonObject rmResp = run(h, rmSpec);
        JsonArray rmArr = rmResp.has("memory_reads") ? rmResp.getAsJsonArray("memory_reads") : new JsonArray();
        JsonObject rm0 = rmArr.isEmpty() ? new JsonObject() : rmArr.get(0).getAsJsonObject();
        check("[opt60] read_memory accepts length alias",
                rmResp.get("ok").getAsBoolean()
                        && rm0.has("data_hex")
                        && "7f454c46".equals(rm0.get("data_hex").getAsString()));
    }

    /** Builds a minimal 4KB ARM64 ELF64 ET_DYN shared library in pure Java (zero sample dependency). */
    private static Path buildSyntheticOpt60Arm64So(Path dst) throws Exception {
        ByteBuffer buf = ByteBuffer.allocate(0x1000).order(ByteOrder.LITTLE_ENDIAN);

        // .dynstr at 0x300
        String s0 = "\0";
        String soName = "libopt60_synth.so";
        String symJniOnLoad = "JNI_OnLoad";
        String symNullMethod = "Java_com_example_Probe_nullMethodFault";
        String symFastAdd = "fast_add";
        ByteArrayOutputStream dynstr = new ByteArrayOutputStream();
        dynstr.write(s0.getBytes(StandardCharsets.US_ASCII));
        int offSoName = dynstr.size();
        dynstr.write((soName + "\0").getBytes(StandardCharsets.US_ASCII));
        int offJniOnLoad = dynstr.size();
        dynstr.write((symJniOnLoad + "\0").getBytes(StandardCharsets.US_ASCII));
        int offNullMethod = dynstr.size();
        dynstr.write((symNullMethod + "\0").getBytes(StandardCharsets.US_ASCII));
        int offFastAdd = dynstr.size();
        dynstr.write((symFastAdd + "\0").getBytes(StandardCharsets.US_ASCII));
        byte[] dynstrBytes = dynstr.toByteArray();

        // ELF64 header at 0x00
        buf.position(0);
        buf.put(new byte[]{0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0});
        buf.putShort((short) 3);     // ET_DYN
        buf.putShort((short) 183);   // EM_AARCH64
        buf.putInt(1);               // EV_CURRENT
        buf.putLong(0L);             // e_entry
        buf.putLong(0x40L);          // e_phoff
        buf.putLong(0x600L);         // e_shoff
        buf.putInt(0);               // e_flags
        buf.putShort((short) 64);    // e_ehsize
        buf.putShort((short) 56);    // e_phentsize
        buf.putShort((short) 2);     // e_phnum
        buf.putShort((short) 64);    // e_shentsize
        buf.putShort((short) 2);     // e_shnum (SHT_NULL + .shstrtab)
        buf.putShort((short) 1);     // e_shstrndx = 1

        // PHDR 0: PT_LOAD (0..0x1000 RWX)
        buf.position(0x40);
        buf.putInt(1);               // PT_LOAD
        buf.putInt(7);               // PF_R | PF_W | PF_X
        buf.putLong(0L);             // p_offset
        buf.putLong(0L);             // p_vaddr
        buf.putLong(0L);             // p_paddr
        buf.putLong(0x1000L);        // p_filesz
        buf.putLong(0x1000L);        // p_memsz
        buf.putLong(0x1000L);        // p_align

        // PHDR 1: PT_DYNAMIC (0x100..0x180 RW)
        buf.putInt(2);               // PT_DYNAMIC
        buf.putInt(6);               // PF_R | PF_W
        buf.putLong(0x100L);         // p_offset
        buf.putLong(0x100L);         // p_vaddr
        buf.putLong(0x100L);         // p_paddr
        buf.putLong(0x80L);          // p_filesz
        buf.putLong(0x80L);          // p_memsz
        buf.putLong(8L);             // p_align

        // .dynamic at 0x100
        buf.position(0x100);
        buf.putLong(4L).putLong(0x200L);              // DT_HASH
        buf.putLong(5L).putLong(0x300L);              // DT_STRTAB
        buf.putLong(6L).putLong(0x240L);              // DT_SYMTAB
        buf.putLong(10L).putLong(dynstrBytes.length); // DT_STRSZ
        buf.putLong(11L).putLong(24L);                // DT_SYMENT
        buf.putLong(14L).putLong(offSoName);          // DT_SONAME
        buf.putLong(0L).putLong(0L);                  // DT_NULL

        // SysV DT_HASH at 0x200 (1 bucket -> chain 1 -> 2 -> 3 -> 0)
        buf.position(0x200);
        buf.putInt(1); // nbuckets
        buf.putInt(4); // nchains
        buf.putInt(1); // buckets[0] = 1
        buf.putInt(0); // chains[0] = 0
        buf.putInt(2); // chains[1] = 2
        buf.putInt(3); // chains[2] = 3
        buf.putInt(0); // chains[3] = 0

        // .dynsym at 0x240 (4 * 24 bytes)
        // Sym 1: JNI_OnLoad @ 0x400
        buf.position(0x240 + 24);
        buf.putInt(offJniOnLoad).put((byte) 0x12).put((byte) 0).putShort((short) 1).putLong(0x400L).putLong(24L);
        // Sym 2: Java_com_example_Probe_nullMethodFault @ 0x440
        buf.putInt(offNullMethod).put((byte) 0x12).put((byte) 0).putShort((short) 1).putLong(0x440L).putLong(20L);
        // Sym 3: fast_add @ 0x480
        buf.putInt(offFastAdd).put((byte) 0x12).put((byte) 0).putShort((short) 1).putLong(0x480L).putLong(8L);

        // .dynstr at 0x300
        buf.position(0x300);
        buf.put(dynstrBytes);

        // JNI_OnLoad @ 0x400: 300-iteration loop (~604 insns) returning JNI_VERSION_1_6 (0x00010006)
        buf.position(0x400);
        buf.putInt(0x52802589); // mov w9, #300
        buf.putInt(0x71000529); // subs w9, w9, #1
        buf.putInt(0x54FFFFE1); // b.ne -4
        buf.putInt(0x528000C0); // mov w0, #6
        buf.putInt(0x72A00020); // movk w0, #1, lsl #16
        buf.putInt(0xD65F03C0); // ret

        // Java_com_example_Probe_nullMethodFault @ 0x440: (*env)->CallObjectMethod(env, cls, NULL)
        // 0x440: ldr x9, [x0]
        // 0x444: ldr x9, [x9, #0x110]
        // 0x448: mov x2, #0
        // 0x44c: blr x9  (return LR = base + 0x450)
        // 0x450: ret
        buf.position(0x440);
        buf.putInt(0xF9400009);
        buf.putInt(0xF9408929);
        buf.putInt(0xD2800002);
        buf.putInt(0xD63F0120);
        buf.putInt(0xD65F03C0);

        // fast_add @ 0x480: add x0, x0, #7; ret
        buf.position(0x480);
        buf.putInt(0x91001C00);
        buf.putInt(0xD65F03C0);

        // .shstrtab bytes at 0x500 + minimal section header table at 0x600 (satisfies jelf e_shnum > 0 check)
        byte[] shstr = "\0.shstrtab\0".getBytes(StandardCharsets.US_ASCII);
        buf.position(0x500);
        buf.put(shstr);
        // Section 0 @ 0x600: SHT_NULL (64 zero bytes)
        // Section 1 @ 0x640: .shstrtab (SHT_STRTAB = 3)
        buf.position(0x640);
        buf.putInt(1);               // sh_name = ".shstrtab"
        buf.putInt(3);               // sh_type = SHT_STRTAB
        buf.putLong(0L);             // sh_flags
        buf.putLong(0L);             // sh_addr
        buf.putLong(0x500L);         // sh_offset
        buf.putLong(shstr.length);   // sh_size
        buf.putInt(0);               // sh_link
        buf.putInt(0);               // sh_info
        buf.putLong(1L);             // sh_addralign
        buf.putLong(0L);             // sh_entsize

        Files.write(dst, buf.array());
        return dst.toRealPath();
    }

    private static void unitChecks() {
        check("parse unsigned 32 hex", UniversalHarness.parseIntegerText("0x80000000") == 0x80000000L);
        check("parse unsigned 64 PAC", UniversalHarness.parseIntegerText("0xffffff8000001234") == 0xffffff8000001234L);
        check("parse unsigned decimal 2^63", UniversalHarness.parseIntegerText("9223372036854775808") == Long.MIN_VALUE);
        check("parse negative", UniversalHarness.parseIntegerText("-1") == -1L);
        boolean threw = false;
        try {
            UniversalHarness.parseIntegerText("zz");
        } catch (IllegalArgumentException e) {
            threw = true;
        }
        check("parse invalid throws", threw);
        JsonObject spec = new JsonObject();
        check("watchdog auto fallback margin",
                UdsWorkerServer.computeJoinDeadlineMs(spec, 10_000L) >= 2 * 10_000L + 2 * 2_500L);
        spec.addProperty("backend", "unicorn2");
        check("watchdog single attempt margin",
                UdsWorkerServer.computeJoinDeadlineMs(spec, 10_000L) >= 10_000L + 2_500L);

        // PrimitiveLongSet unit checks (zero sentinel, dedup, rehash, cap, sorted output)
        CoverageProbeSupport.PrimitiveLongSet set = new CoverageProbeSupport.PrimitiveLongSet(16, 40);
        check("PrimitiveLongSet add 0L", set.add(0L) && !set.add(0L) && set.contains(0L));
        for (int i = 1; i <= 50; i++) {
            set.add(i * 16L);
        }
        check("PrimitiveLongSet bounded & truncated", set.size() == 40 && set.isTruncated());
        long[] sorted = set.toSortedArray();
        boolean monotonic = sorted.length == 40 && sorted[0] == 0L;
        for (int i = 1; i < sorted.length; i++) {
            if (sorted[i] <= sorted[i - 1]) monotonic = false;
        }
        check("PrimitiveLongSet sorted ascending", monotonic);
    }

    /** End-to-end coverage_probe checks: block/edge capture, snapshots, stall stop, truncation, all 4 env_blocks, ARM32. */
    private static void coverageProbeChecks(UniversalHarness h, Path root, Path libz64, Path libz32, Path libc64) throws Exception {
        Path covSo = buildSyntheticCoverageArm64So(root.resolve("libcov_synth.so"));

        // 0. Request validation (dynarmic rejected, invalid snapshot_mode rejected, non-array inputs rejected)
        JsonObject badBackend = base("arm64", covSo, "coverage_probe", "branch_dispatch", null);
        badBackend.addProperty("backend", "dynarmic");
        JsonObject br0 = h.execute(badBackend);
        check("[cov] backend=dynarmic rejected as invalid_request",
                !br0.get("ok").getAsBoolean() && "invalid_request".equals(br0.get("status").getAsString()));

        JsonObject badSnap = base("arm64", covSo, "coverage_probe", "branch_dispatch", null);
        badSnap.addProperty("snapshot_mode", "bogus_mode");
        JsonObject br1 = h.execute(badSnap);
        check("[cov] invalid snapshot_mode rejected",
                !br1.get("ok").getAsBoolean() && "invalid_request".equals(br1.get("status").getAsString()));

        // 1. Multi-round block & edge capture + full_mem_snapshot restores writable .data counter
        JsonObject multi = base("arm64", covSo, "coverage_probe", "branch_dispatch", null);
        multi.addProperty("backend", "auto");
        multi.add("inputs", JsonParser.parseString(
                "[{\"tag\":\"case1\",\"args\":[1]},"
                        + "{\"tag\":\"case2\",\"args\":[2]},"
                        + "{\"tag\":\"case3\",\"args\":[3]},"
                        + "{\"tag\":\"dup1\",\"args\":[1]}]"));
        multi.add("read_memory", JsonParser.parseString("[{\"address\":\"0x900\",\"address_space\":\"offset\",\"size\":8}]"));
        JsonObject mr = run(h, multi);
        JsonArray hitBlocks = mr.has("hit_block_offsets") ? mr.getAsJsonArray("hit_block_offsets") : new JsonArray();
        JsonArray newCov = mr.has("new_coverage_inputs") ? mr.getAsJsonArray("new_coverage_inputs") : new JsonArray();
        JsonArray rres = mr.has("round_results") ? mr.getAsJsonArray("round_results") : new JsonArray();
        JsonArray rmInit = mr.has("memory_reads") ? mr.getAsJsonArray("memory_reads") : new JsonArray();
        check("[cov] JNI_OnLoad ran exactly once across 4 batch rounds",
                rmInit.size() == 1
                        && "0100000000000000".equals(rmInit.get(0).getAsJsonObject().get("data_hex").getAsString()));
        check("[cov] multi-round ok + unicorn2 + full_mem_snapshot",
                mr.get("ok").getAsBoolean()
                        && "unicorn2".equals(mr.get("actual_backend").getAsString())
                        && "full_mem_snapshot".equals(mr.get("snapshot_mode").getAsString())
                        && mr.get("rounds_executed").getAsInt() == 4
                        && mr.get("module_size").getAsLong() >= 0x1000L
                        && mr.get("hit_edge_count").getAsInt() > 0
                        && mr.get("execs_per_sec").getAsDouble() > 0.0
                        && !mr.get("truncated").getAsBoolean());
        check("[cov] branch offsets 0x470, 0x480, 0x490 captured & sorted",
                jsonArrayContains(hitBlocks, "0x440")
                        && jsonArrayContains(hitBlocks, "0x470")
                        && jsonArrayContains(hitBlocks, "0x480")
                        && jsonArrayContains(hitBlocks, "0x490")
                        && isHexArraySorted(hitBlocks));
        check("[cov] new_coverage_inputs records only novel rounds (0,1,2) not dup round 3",
                newCov.size() == 3
                        && newCov.get(0).getAsJsonObject().get("round_index").getAsInt() == 0
                        && "case1".equals(newCov.get(0).getAsJsonObject().get("tag").getAsString())
                        && newCov.get(1).getAsJsonObject().get("round_index").getAsInt() == 1
                        && newCov.get(2).getAsJsonObject().get("round_index").getAsInt() == 2);
        // Under full_mem_snapshot, global call_count resets to 0 before each round -> returns 101, 201, 301, 101
        check("[cov] full_mem_snapshot restores writable .data between rounds",
                rres.size() == 4
                        && roundIntResult(rres, 0) == 101L
                        && roundIntResult(rres, 1) == 201L
                        && roundIntResult(rres, 2) == 301L
                        && roundIntResult(rres, 3) == 101L);

        // 2. Explicit register_stack_reset and none modes report honestly
        JsonObject regReset = base("arm64", covSo, "coverage_probe", "branch_dispatch", null);
        regReset.addProperty("snapshot_mode", "register_stack_reset");
        regReset.add("inputs", JsonParser.parseString("[{\"args\":[1]},{\"args\":[2]}]"));
        JsonObject rrResp = run(h, regReset);
        check("[cov] register_stack_reset mode reported honestly",
                rrResp.get("ok").getAsBoolean()
                        && "register_stack_reset".equals(rrResp.get("snapshot_mode").getAsString())
                        && rrResp.getAsJsonObject("snapshot_details").get("context_saved").getAsBoolean()
                        && rrResp.get("rounds_executed").getAsInt() == 2);

        JsonObject noSnap = base("arm64", covSo, "coverage_probe", "branch_dispatch", null);
        noSnap.addProperty("snapshot_mode", "none");
        noSnap.add("inputs", JsonParser.parseString("[{\"args\":[1]},{\"args\":[1]}]"));
        JsonObject nsResp = run(h, noSnap);
        JsonArray nsRes = nsResp.getAsJsonArray("round_results");
        check("[cov] snapshot_mode=none preserves dirty .data counter (101 -> 102)",
                nsResp.get("ok").getAsBoolean()
                        && "none".equals(nsResp.get("snapshot_mode").getAsString())
                        && roundIntResult(nsRes, 0) == 101L
                        && roundIntResult(nsRes, 1) == 102L);

        // 3. Early-stop on stall (stall_rounds=2): round 0(x=1) new, round 1(x=2) new, rounds 2&3(x=1,x=1) stall -> stop at 4
        JsonObject stallSpec = base("arm64", covSo, "coverage_probe", "branch_dispatch", null);
        stallSpec.addProperty("stall_rounds", 2);
        stallSpec.add("inputs", JsonParser.parseString(
                "[[1],[2],[1],[1],[3],[4]]"));
        JsonObject stallResp = run(h, stallSpec);
        check("[cov] early-stop on stall_rounds=2 stops at round 4 before case 3",
                stallResp.get("ok").getAsBoolean()
                        && "stalled".equals(stallResp.get("stop_reason").getAsString())
                        && stallResp.get("rounds_executed").getAsInt() == 4
                        && !jsonArrayContains(stallResp.getAsJsonArray("hit_block_offsets"), "0x490"));

        // 4. Bounded max_blocks cap sets truncated=true
        JsonObject capSpec = base("arm64", covSo, "coverage_probe", "branch_dispatch", null);
        capSpec.addProperty("max_blocks", 2);
        capSpec.add("inputs", JsonParser.parseString("[[1],[2],[3]]"));
        JsonObject capResp = run(h, capSpec);
        check("[cov] max_blocks=2 caps hit_block_offsets & marks truncated",
                capResp.get("ok").getAsBoolean()
                        && capResp.get("truncated").getAsBoolean()
                        && capResp.getAsJsonObject("truncated_details").get("blocks").getAsBoolean()
                        && capResp.getAsJsonArray("hit_block_offsets").size() == 2);

        // 5. env_blocks: failed_file_open in round 0 -> overridden via env_overrides.files in round 1
        JsonObject fileSpec = base("arm64", covSo, "coverage_probe", "open_file_probe", null);
        fileSpec.add("inputs", JsonParser.parseString(
                "[{\"tag\":\"no_file\",\"args\":[\"/data/local/tmp/cov_missing.bin\"]},"
                        + "{\"tag\":\"with_file\",\"args\":[\"/data/local/tmp/cov_missing.bin\"],"
                        + "\"env_overrides\":{\"files\":{\"/data/local/tmp/cov_missing.bin\":\"HELLO\"}}}]"));
        JsonObject fileResp = run(h, fileSpec);
        JsonArray fileEnvBlocks = fileResp.getAsJsonArray("env_blocks");
        JsonArray fileRounds = fileResp.getAsJsonArray("round_results");
        check("[cov] env_blocks captures failed_file_open with caller_offset & round_index=0",
                fileResp.get("ok").getAsBoolean()
                        && hasEnvBlock(fileEnvBlocks, "failed_file_open", "/data/local/tmp/cov_missing.bin", 0, true)
                        && roundIntResult(fileRounds, 0) == 0L);
        check("[cov] per-round env_overrides.files unlocks open success branch (0x4e0) in round 1",
                roundIntResult(fileRounds, 1) == 1L
                        && jsonArrayContains(fileResp.getAsJsonArray("hit_block_offsets"), "0x4e0")
                        && fileRounds.get(1).getAsJsonObject().get("new_blocks").getAsInt() > 0);

        // 6. env_blocks: unimplemented_syscall in round 0 -> snapshot recovers cleanly in round 1
        JsonObject sysSpec = base("arm64", covSo, "coverage_probe", "unknown_syscall_probe", null);
        sysSpec.add("inputs", JsonParser.parseString(
                "[{\"tag\":\"bad_svc\",\"entry\":\"unknown_syscall_probe\",\"args\":[]},"
                        + "{\"tag\":\"recover\",\"entry\":\"branch_dispatch\",\"args\":[2]}]"));
        JsonObject sysResp = run(h, sysSpec);
        JsonArray sysEnvBlocks = sysResp.getAsJsonArray("env_blocks");
        JsonArray sysRounds = sysResp.getAsJsonArray("round_results");
        check("[cov] env_blocks captures unimplemented_syscall & recovers on next round",
                sysResp.get("ok").getAsBoolean()
                        && hasEnvBlock(sysEnvBlocks, "unimplemented_syscall", "syscall:9999 (0x270f)", 0, true)
                        && sysRounds.size() == 2
                        && "unimplemented_syscall".equals(sysRounds.get(0).getAsJsonObject().get("stop_reason").getAsString())
                        && sysRounds.get(1).getAsJsonObject().get("ok").getAsBoolean()
                        && roundIntResult(sysRounds, 1) == 201L);

        // 7. env_blocks: missing_jni in round 0 -> unlocked via per-round rules tweak in round 1
        JsonObject jniSpec = base("arm64", covSo, "coverage_probe",
                "com/example/CovProbe->checkEnv()I", null);
        jniSpec.addProperty("auto_stub", true);
        jniSpec.add("inputs", JsonParser.parseString(
                "[{\"tag\":\"unstubbed\",\"args\":[]},"
                        + "{\"tag\":\"ruled\",\"args\":[],\"rules\":{\"com/example/Secret->getFlag()I\":42}}]"));
        JsonObject jniResp = run(h, jniSpec);
        JsonArray jniEnvBlocks = jniResp.getAsJsonArray("env_blocks");
        JsonArray jniRounds = jniResp.getAsJsonArray("round_results");
        check("[cov] env_blocks captures missing_jni with signature & caller_offset",
                jniResp.get("ok").getAsBoolean()
                        && hasEnvBlock(jniEnvBlocks, "missing_jni", "com/example/Secret->getFlag()I", 0, true)
                        && jniRounds.get(0).getAsJsonObject().getAsJsonObject("result").get("value").getAsInt() == 1);
        check("[cov] per-round rules tweak unlocks JNI true branch (0x5b8 -> 99) in round 1",
                jniRounds.get(1).getAsJsonObject().getAsJsonObject("result").get("value").getAsInt() == 99
                        && jsonArrayContains(jniResp.getAsJsonArray("hit_block_offsets"), "0x5b8")
                        && jniRounds.get(1).getAsJsonObject().get("new_blocks").getAsInt() > 0);

        // 8. env_blocks: missing_system_property in round 0 -> overridden via env_overrides.props in round 1
        JsonObject propSpec = base("arm64", libc64, "coverage_probe", "__system_property_get", null);
        propSpec.add("inputs", JsonParser.parseString(
                "[{\"tag\":\"missing_prop\",\"args\":[\"ro.cov.test.missing\",{\"type\":\"out_buf\",\"size\":64}]},"
                        + "{\"tag\":\"set_prop\",\"args\":[\"ro.cov.test.missing\",{\"type\":\"out_buf\",\"size\":64}],"
                        + "\"env_overrides\":{\"props\":{\"ro.cov.test.missing\":\"enabled\"}}}]"));
        JsonObject propResp = run(h, propSpec);
        JsonArray propEnvBlocks = propResp.getAsJsonArray("env_blocks");
        JsonArray propRounds = propResp.getAsJsonArray("round_results");
        check("[cov] env_blocks captures missing_system_property & env_overrides.props resolves it",
                propResp.get("ok").getAsBoolean()
                        && hasEnvBlock(propEnvBlocks, "missing_system_property", "ro.cov.test.missing", 0, true)
                        && !hasEnvBlock(propEnvBlocks, "missing_system_property", "ro.cov.test.missing", 1, false)
                        && roundIntResult(propRounds, 0) == 0L
                        && roundIntResult(propRounds, 1) == 7L);

        // 9. ARM32 coverage_probe E2E on libz32.so
        JsonObject arm32Cov = base("arm32", libz32, "coverage_probe", "crc32", null);
        arm32Cov.add("inputs", JsonParser.parseString(
                "[{\"tag\":\"empty\",\"args\":[0,{\"type\":\"null\"},0]},"
                        + "{\"tag\":\"short\",\"args\":[0,{\"type\":\"buffer\",\"value\":\"abc\"},3]},"
                        + "{\"tag\":\"long\",\"args\":[0,{\"type\":\"buffer\",\"value\":\"abcdefghijklmnopqrstuvwxyz0123456789\"},36]}]"));
        JsonObject r32 = run(h, arm32Cov);
        check("[cov arm32] libz32 crc32 batch coverage & snapshot ok",
                r32.get("ok").getAsBoolean()
                        && "full_mem_snapshot".equals(r32.get("snapshot_mode").getAsString())
                        && r32.get("rounds_executed").getAsInt() == 3
                        && r32.get("hit_block_count").getAsInt() >= 3
                        && r32.get("hit_edge_count").getAsInt() >= 2);
    }

    private static boolean jsonArrayContains(JsonArray arr, String target) {
        if (arr == null) return false;
        for (JsonElement el : arr) {
            if (el != null && el.isJsonPrimitive() && target.equals(el.getAsString())) return true;
        }
        return false;
    }

    private static boolean isHexArraySorted(JsonArray arr) {
        long prev = -1L;
        for (JsonElement el : arr) {
            long cur = Long.parseUnsignedLong(el.getAsString().substring(2), 16);
            if (prev >= 0L && Long.compareUnsigned(cur, prev) <= 0) return false;
            prev = cur;
        }
        return true;
    }

    private static long roundIntResult(JsonArray roundResults, int idx) {
        if (roundResults == null || idx >= roundResults.size()) return Long.MIN_VALUE;
        JsonObject ro = roundResults.get(idx).getAsJsonObject();
        if (!ro.has("result") || !ro.get("result").isJsonObject()) return Long.MIN_VALUE;
        JsonObject res = ro.getAsJsonObject("result");
        return res.has("int_value") && !res.get("int_value").isJsonNull() ? res.get("int_value").getAsLong() : Long.MIN_VALUE;
    }

    private static boolean hasEnvBlock(JsonArray envBlocks, String kind, String sigOrPath, int roundIndex, boolean requireCallerOffset) {
        if (envBlocks == null) return false;
        for (JsonElement el : envBlocks) {
            if (el == null || !el.isJsonObject()) continue;
            JsonObject o = el.getAsJsonObject();
            if (kind.equals(o.get("kind").getAsString())
                    && sigOrPath.equals(o.get("signature_or_path").getAsString())
                    && o.get("round_index").getAsInt() == roundIndex) {
                if (requireCallerOffset && (!o.has("caller_offset") || o.get("caller_offset").isJsonNull()
                        || !o.get("caller_offset").getAsString().startsWith("0x"))) {
                    return false;
                }
                return true;
            }
        }
        return false;
    }

    /** Builds a minimal 4KB ARM64 ELF64 .so for coverage_probe E2E tests (branching, .data counter, syscalls, JNI). */
    private static Path buildSyntheticCoverageArm64So(Path dst) throws Exception {
        ByteBuffer buf = ByteBuffer.allocate(0x1000).order(ByteOrder.LITTLE_ENDIAN);

        ByteArrayOutputStream dynstr = new ByteArrayOutputStream();
        dynstr.write(0);
        int offSoName = dynstr.size(); dynstr.write("libcov_synth.so\0".getBytes(StandardCharsets.US_ASCII));
        int offJniOnLoad = dynstr.size(); dynstr.write("JNI_OnLoad\0".getBytes(StandardCharsets.US_ASCII));
        int offBranch = dynstr.size(); dynstr.write("branch_dispatch\0".getBytes(StandardCharsets.US_ASCII));
        int offOpen = dynstr.size(); dynstr.write("open_file_probe\0".getBytes(StandardCharsets.US_ASCII));
        int offUnknownSvc = dynstr.size(); dynstr.write("unknown_syscall_probe\0".getBytes(StandardCharsets.US_ASCII));
        int offCheckEnv = dynstr.size(); dynstr.write("Java_com_example_CovProbe_checkEnv\0".getBytes(StandardCharsets.US_ASCII));
        byte[] dynstrBytes = dynstr.toByteArray();

        // ELF64 header
        buf.position(0);
        buf.put(new byte[]{0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0});
        buf.putShort((short) 3);     // ET_DYN
        buf.putShort((short) 183);   // EM_AARCH64
        buf.putInt(1);
        buf.putLong(0L);
        buf.putLong(0x40L);          // e_phoff
        buf.putLong(0xA00L);         // e_shoff
        buf.putInt(0);
        buf.putShort((short) 64);
        buf.putShort((short) 56);
        buf.putShort((short) 2);
        buf.putShort((short) 64);
        buf.putShort((short) 2);
        buf.putShort((short) 1);

        // PHDR 0: PT_LOAD (0..0x1000 RWX)
        buf.position(0x40);
        buf.putInt(1).putInt(7).putLong(0L).putLong(0L).putLong(0L).putLong(0x1000L).putLong(0x1000L).putLong(0x1000L);
        // PHDR 1: PT_DYNAMIC (0x100..0x180 RW)
        buf.putInt(2).putInt(6).putLong(0x100L).putLong(0x100L).putLong(0x100L).putLong(0x80L).putLong(0x80L).putLong(8L);

        // .dynamic @ 0x100
        buf.position(0x100);
        buf.putLong(4L).putLong(0x1C0L);              // DT_HASH
        buf.putLong(5L).putLong(0x300L);              // DT_STRTAB
        buf.putLong(6L).putLong(0x200L);              // DT_SYMTAB
        buf.putLong(10L).putLong(dynstrBytes.length); // DT_STRSZ
        buf.putLong(11L).putLong(24L);                // DT_SYMENT
        buf.putLong(14L).putLong(offSoName);          // DT_SONAME
        buf.putLong(0L).putLong(0L);

        // SysV DT_HASH @ 0x1C0 (1 bucket -> chain 1..5)
        buf.position(0x1C0);
        buf.putInt(1).putInt(6).putInt(1);
        buf.putInt(0).putInt(2).putInt(3).putInt(4).putInt(5).putInt(0);

        // .dynsym @ 0x200 (6 * 24 bytes = 0x90)
        buf.position(0x200 + 24);
        buf.putInt(offJniOnLoad).put((byte) 0x12).put((byte) 0).putShort((short) 1).putLong(0x400L).putLong(28L);
        buf.putInt(offBranch).put((byte) 0x12).put((byte) 0).putShort((short) 1).putLong(0x440L).putLong(0x58L);
        buf.putInt(offOpen).put((byte) 0x12).put((byte) 0).putShort((short) 1).putLong(0x4C0L).putLong(0x34L);
        buf.putInt(offUnknownSvc).put((byte) 0x12).put((byte) 0).putShort((short) 1).putLong(0x500L).putLong(12L);
        buf.putInt(offCheckEnv).put((byte) 0x12).put((byte) 0).putShort((short) 1).putLong(0x540L).putLong(0x88L);

        // .dynstr @ 0x300
        buf.position(0x300);
        buf.put(dynstrBytes);

        // JNI_OnLoad @ 0x400: increment [base+0x900], return JNI_VERSION_1_6
        buf.position(0x400);
        buf.putInt(0x90000009); // adrp x9, #0
        buf.putInt(0xF944812A); // ldr x10, [x9, #0x900]
        buf.putInt(0x9100054A); // add x10, x10, #1
        buf.putInt(0xF904812A); // str x10, [x9, #0x900]
        buf.putInt(0x528000C0); // mov w0, #6
        buf.putInt(0x72A00020); // movk w0, #1, lsl #16
        buf.putInt(0xD65F03C0); // ret

        // branch_dispatch(x) @ 0x440: inc [base+0x908] -> x10; dispatch x==1 (0x470), 2 (0x480), 3 (0x490), else default
        buf.position(0x440);
        buf.putInt(0x90000009); // adrp x9, #0
        buf.putInt(0xF944852A); // ldr x10, [x9, #0x908]
        buf.putInt(0x9100054A); // add x10, x10, #1
        buf.putInt(0xF904852A); // str x10, [x9, #0x908]
        buf.putInt(0x7100041F); // cmp w0, #1
        buf.putInt(0x540000E0); // b.eq 0x470
        buf.putInt(0x7100081F); // cmp w0, #2
        buf.putInt(0x54000120); // b.eq 0x480
        buf.putInt(0x71000C1F); // cmp w0, #3
        buf.putInt(0x54000160); // b.eq 0x490
        buf.putInt(0x91064140); // add x0, x10, #400
        buf.putInt(0xD65F03C0); // ret
        buf.position(0x470);
        buf.putInt(0x91019140); // add x0, x10, #100
        buf.putInt(0xD65F03C0); // ret
        buf.position(0x480);
        buf.putInt(0x91032140); // add x0, x10, #200
        buf.putInt(0xD65F03C0); // ret
        buf.position(0x490);
        buf.putInt(0x9104B140); // add x0, x10, #300
        buf.putInt(0xD65F03C0); // ret

        // open_file_probe(const char *path) @ 0x4C0: openat(AT_FDCWD, path, 0, 0) -> ret 1 if fd>=0 else 0
        buf.position(0x4C0);
        buf.putInt(0xAA0003E1); // mov x1, x0
        buf.putInt(0x92800C60); // mov x0, #-100 (AT_FDCWD)
        buf.putInt(0xD2800002); // mov x2, #0
        buf.putInt(0xD2800003); // mov x3, #0
        buf.putInt(0xD2800708); // mov x8, #56 (__NR_openat)
        buf.putInt(0xD4000001); // svc #0
        buf.putInt(0xF100001F); // cmp x0, #0
        buf.putInt(0x5400008B); // b.lt 0x4EC
        buf.putInt(0xD2800020); // 0x4E0: mov x0, #1
        buf.putInt(0xD65F03C0); // 0x4E4: ret
        buf.putInt(0xD503201F); // 0x4E8: nop
        buf.putInt(0xD2800000); // 0x4EC: mov x0, #0
        buf.putInt(0xD65F03C0); // 0x4F0: ret

        // unknown_syscall_probe() @ 0x500: mov x8, #9999; svc #0; ret
        buf.position(0x500);
        buf.putInt(0xD284E1E8); // mov x8, #9999
        buf.putInt(0xD4000001); // svc #0
        buf.putInt(0xD65F03C0); // ret

        // Java_com_example_CovProbe_checkEnv(env, cls) @ 0x540
        buf.position(0x540);
        buf.putInt(0xA9BE7BFD); // stp x29, x30, [sp, #-32]!
        buf.putInt(0xA90153F3); // stp x19, x20, [sp, #16]
        buf.putInt(0xAA0003F3); // mov x19, x0
        buf.putInt(0x90000001); // adrp x1, #0
        buf.putInt(0x91200021); // add x1, x1, #0x800 ("com/example/Secret")
        buf.putInt(0xAA1303E0); // mov x0, x19
        buf.putInt(0xF9400269); // ldr x9, [x19]
        buf.putInt(0xF9401929); // ldr x9, [x9, #0x30] (FindClass)
        buf.putInt(0xD63F0120); // blr x9
        buf.putInt(0xAA0003F4); // mov x20, x0
        buf.putInt(0xAA1303E0); // mov x0, x19
        buf.putInt(0xAA1403E1); // mov x1, x20
        buf.putInt(0x90000002); // adrp x2, #0
        buf.putInt(0x91208042); // add x2, x2, #0x820 ("getFlag")
        buf.putInt(0x90000003); // adrp x3, #0
        buf.putInt(0x9120C063); // add x3, x3, #0x830 ("()I")
        buf.putInt(0xF9400269); // ldr x9, [x19]
        buf.putInt(0xF941C529); // ldr x9, [x9, #0x388] (GetStaticMethodID)
        buf.putInt(0xD63F0120); // blr x9
        buf.putInt(0xAA0003E2); // mov x2, x0
        buf.putInt(0xAA1303E0); // mov x0, x19
        buf.putInt(0xAA1403E1); // mov x1, x20
        buf.putInt(0xF9400269); // ldr x9, [x19]
        buf.putInt(0xF9420529); // ldr x9, [x9, #0x408] (CallStaticIntMethod)
        buf.putInt(0xD63F0120); // blr x9
        buf.putInt(0x7100A81F); // cmp w0, #42
        buf.putInt(0x54000080); // b.eq 0x5B8 (0x5A8 + 0x10)
        buf.putInt(0x52800020); // 0x5AC: mov w0, #1
        buf.putInt(0x14000003); // 0x5B0: b 0x5BC
        buf.putInt(0xD503201F); // 0x5B4: nop
        buf.putInt(0x52800C60); // 0x5B8: mov w0, #99
        buf.putInt(0xA94153F3); // 0x5BC: ldp x19, x20, [sp, #16]
        buf.putInt(0xA8C27BFD); // 0x5C0: ldp x29, x30, [sp], #32
        buf.putInt(0xD65F03C0); // 0x5C4: ret

        // String constants @ 0x800, 0x820, 0x830
        buf.position(0x800); buf.put("com/example/Secret\0".getBytes(StandardCharsets.US_ASCII));
        buf.position(0x820); buf.put("getFlag\0".getBytes(StandardCharsets.US_ASCII));
        buf.position(0x830); buf.put("()I\0".getBytes(StandardCharsets.US_ASCII));

        // .shstrtab @ 0x980 + section headers @ 0xA00
        byte[] shstr = "\0.shstrtab\0".getBytes(StandardCharsets.US_ASCII);
        buf.position(0x980);
        buf.put(shstr);
        buf.position(0xA40);
        buf.putInt(1).putInt(3).putLong(0L).putLong(0L).putLong(0x980L).putLong(shstr.length)
                .putInt(0).putInt(0).putLong(1L).putLong(0L);

        Files.write(dst, buf.array());
        return dst.toRealPath();
    }

    /** Zero-image-load micro-execution: ARM64 and ARM32 snippets with pre_state.registers + memory_writes. */
    private static void snippetCheck() {
        UniversalHarness h = new UniversalHarness();
        try {
            // ARM64: ldr x2, [x1]; add x0, x0, x2; str x0, [x3]; ret
            JsonObject s64 = new JsonObject();
            s64.addProperty("action", "snippet");
            s64.addProperty("arch", "arm64");
            s64.addProperty("code_hex", "220040f90000028b600000f9c0035fd6");
            s64.add("pre_state", JsonParser.parseString(
                    "{\"registers\":{\"x0\":\"0x10\",\"x1\":\"0x2000000\",\"x3\":\"0x2000010\"},"
                            + "\"memory_writes\":[{\"address\":\"0x2000000\",\"value_hex\":\"2200000000000000\"}]}"
            ));
            s64.add("read_memory", JsonParser.parseString("[{\"address\":\"0x2000010\",\"size\":8}]"));
            JsonObject r64 = run(h, s64);
            check("[snippet arm64] ok + ret_hex == 0x32",
                    r64.get("ok").getAsBoolean()
                            && "snippet".equals(r64.get("action").getAsString())
                            && "arm64".equals(r64.get("arch").getAsString())
                            && r64.get("instructions_executed").getAsLong() == 4L
                            && "0x32".equals(r64.get("ret_hex").getAsString())
                            && "0x32".equals(r64.getAsJsonObject("registers_out").get("x0").getAsString()));
            JsonArray rm64 = r64.getAsJsonArray("read_memory");
            check("[snippet arm64] read_memory sees stored result",
                    rm64 != null && rm64.size() == 1
                            && "3200000000000000".equals(rm64.get(0).getAsJsonObject().get("data_hex").getAsString()));

            // ARM32: ldr r2, [r1]; add r0, r0, r2; bx lr
            JsonObject s32 = new JsonObject();
            s32.addProperty("action", "snippet");
            s32.addProperty("arch", "arm32");
            s32.addProperty("code_hex", "002091e5020080e01eff2fe1");
            s32.add("pre_state", JsonParser.parseString(
                    "{\"registers\":{\"r0\":\"0x10\",\"r1\":\"0x2000000\"},"
                            + "\"memory_writes\":[{\"address\":\"0x2000000\",\"value_hex\":\"05000000\"}]}"
            ));
            JsonObject r32 = run(h, s32);
            check("[snippet arm32] ok + ret_hex == 0x15",
                    r32.get("ok").getAsBoolean()
                            && "snippet".equals(r32.get("action").getAsString())
                            && "arm32".equals(r32.get("arch").getAsString())
                            && r32.get("instructions_executed").getAsLong() == 3L
                            && "0x15".equals(r32.get("ret_hex").getAsString())
                            && "0x15".equals(r32.getAsJsonObject("registers_out").get("r0").getAsString()));
        } finally {
            h.shutdown();
        }
    }

    private static void e2e(UniversalHarness h, String arch, Path lib) throws Exception {
        boolean is64 = "arm64".equals(arch);
        long crcOff;
        long adlerOff;
        AndroidEmulator emu = is64 ? AndroidEmulatorBuilder.for64Bit().build() : AndroidEmulatorBuilder.for32Bit().build();
        try {
            emu.getMemory().setLibraryResolver(new AndroidResolver(23));
            Module m = emu.loadLibrary(lib.toFile(), false);
            Symbol crc = m.findSymbolByName("crc32", false);
            Symbol adler = m.findSymbolByName("adler32", false);
            crcOff = crc.getAddress() - m.base;
            adlerOff = adler.getAddress() - m.base;
        } finally {
            emu.close();
        }
        String tag = "[" + arch + "] ";
        byte[] data = "hello unidbg harness".getBytes(StandardCharsets.UTF_8);
        CRC32 c = new CRC32();
        c.update(data);
        long expectCrc = c.getValue();

        // 1. Multi-arg ABI (ARM32 Integer boxing) + buffer type + materialized_args
        JsonObject r = run(h, base(arch, lib, "call", "crc32",
                "[0, {\"type\":\"buffer\",\"value\":\"hello unidbg harness\"}, " + data.length + "]"));
        check(tag + "crc32 ok", r.get("ok").getAsBoolean());
        check(tag + "crc32 value", (intValue(r) & 0xFFFFFFFFL) == expectCrc);
        check(tag + "materialized_args", r.has("materialized_args")
                && r.getAsJsonArray("materialized_args").size() == 3
                && r.getAsJsonArray("materialized_args").get(1).getAsJsonObject().has("addr"));

        // 2. Unsupported arg type must fail explicitly
        r = run(h, base(arch, lib, "call", "crc32", "[0, {\"type\":\"bogus\",\"value\":\"x\"}, 1]"));
        check(tag + "unsupported type rejected", !r.get("ok").getAsBoolean()
                && r.get("error").getAsString().contains("Unsupported arg type"));

        // 3. Fault on unmapped pointer must not be ok=true / -1
        r = run(h, base(arch, lib, "call", "crc32", "[0, {\"type\":\"ptr\",\"value\":\"0x10\"}, 64]"));
        check(tag + "fault -> ok=false", !r.get("ok").getAsBoolean());
        // NOTE: no backend=dynarmic fault case here: the upstream dynarmic native lib terminates the JVM on an
        // unmapped read (pre-existing behaviour, reproduced on the unmodified harness).

        // 4. read_memory sees the temp arg block before it is freed
        r = run(h, base(arch, lib, "call", "crc32", "[0, {\"type\":\"hex\",\"value\":\"41424344\"}, 4]"));
        String addr = r.getAsJsonArray("materialized_args").get(1).getAsJsonObject().get("addr").getAsString();
        JsonObject spec = base(arch, lib, "call", "crc32", "[0, {\"type\":\"hex\",\"value\":\"41424344\"}, 4]");
        JsonArray rm = new JsonArray();
        JsonObject rmItem = new JsonObject();
        rmItem.addProperty("address", addr);
        rmItem.addProperty("size", 4);
        rmItem.addProperty("address_space", "runtime_va");
        rm.add(rmItem);
        spec.add("read_memory", rm);
        r = run(h, spec);
        JsonObject read0 = r.getAsJsonArray("memory_reads").get(0).getAsJsonObject();
        check(tag + "read_memory before free", "41424344".equals(
                read0.has("data_hex") && !read0.get("data_hex").isJsonNull() ? read0.get("data_hex").getAsString() : ""));

        // 5. memory_writes + auto_map, then pointer arg into the written page
        String mapAddr = is64 ? "0x7f0000000" : "0x30000000";
        spec = base(arch, lib, "call", "crc32",
                "[0, {\"type\":\"ptr\",\"value\":\"" + mapAddr + "\"}, " + data.length + "]");
        spec.add("memory_writes", JsonParser.parseString("[{\"address\":\"" + mapAddr
                + "\",\"address_space\":\"runtime_va\",\"value\":\"hello unidbg harness\",\"auto_map\":true}]"));
        r = run(h, spec);
        check(tag + "memory_writes auto_map", r.get("ok").getAsBoolean()
                && (intValue(r) & 0xFFFFFFFFL) == expectCrc);

        // 6. pre_state.registers override the length arg -> crc32(0, buf, 0) == 0
        spec = base(arch, lib, "call", "crc32",
                "[0, {\"type\":\"buffer\",\"value\":\"hello unidbg harness\"}, " + data.length + "]");
        spec.add("pre_state", JsonParser.parseString("{\"registers\":{\"" + (is64 ? "x2" : "r2") + "\":\"0\"}}"));
        r = run(h, spec);
        check(tag + "pre_state.registers", r.get("ok").getAsBoolean() && intValue(r) == 0L);

        // 7. native_hooks: replace crc32 with ret_value, tap adler32 with deref
        spec = base(arch, lib, "call", "crc32",
                "[0, {\"type\":\"buffer\",\"value\":\"abc\"}, 3]");
        spec.add("native_hooks", JsonParser.parseString("[{\"address\":\"" + String.format("0x%x", crcOff & ~1L)
                + "\",\"address_space\":\"offset\",\"action\":\"replace\",\"ret_value\":\"0x1234\",\"deref_args\":[1]}]"));
        r = run(h, spec);
        check(tag + "hook replace ret", r.get("ok").getAsBoolean() && intValue(r) == 0x1234L);
        JsonArray evs = r.has("hook_events") ? r.getAsJsonArray("hook_events") : new JsonArray();
        check(tag + "hook_events recorded", evs.size() == 1
                && evs.get(0).getAsJsonObject().getAsJsonArray("ptr_previews").get(0).getAsJsonObject()
                .get("hex").getAsString().startsWith("616263"));

        // 8. batch_oracle: out_buffers via captured buffer + diff_from_row0 + isolation metadata
        String lenHex = is64 ? "0001000000000000" : "00010000";
        int lenSize = is64 ? 8 : 4;
        JsonObject b = base(arch, lib, "batch_oracle", "compress", null);
        String row = "[{\"type\":\"out_buf\",\"size\":256}, {\"type\":\"out_buf\",\"size\":" + lenSize
                + ",\"value_hex\":\"" + lenHex + "\"}, {\"type\":\"buffer\",\"value\":\"%s\"}, %d]";
        JsonArray rows = new JsonArray();
        rows.add(JsonParser.parseString(String.format(row, "aaaaaaaaaaaa", 12)));
        rows.add(JsonParser.parseString(String.format(row, "aaaaaaaaaaaa", 12)));
        rows.add(JsonParser.parseString(String.format(row, "bbbbbbbbbbbb", 12)));
        b.add("batch_args", rows);
        r = run(h, b);
        JsonArray br = r.getAsJsonArray("batch_results");
        check(tag + "batch rows ok", br.size() == 3 && br.get(0).getAsJsonObject().get("ok").getAsBoolean());
        check(tag + "batch out_buffers", br.get(0).getAsJsonObject().has("out_buffers"));
        check(tag + "batch row0 baseline", br.get(0).getAsJsonObject().has("diff_from_row0")
                && br.get(0).getAsJsonObject().getAsJsonObject("diff_from_row0").get("baseline").getAsBoolean());
        check(tag + "batch diff identical row", br.get(1).getAsJsonObject().has("diff_from_row0")
                && !br.get(1).getAsJsonObject().getAsJsonObject("diff_from_row0").get("changed").getAsBoolean()
                && !br.get(1).getAsJsonObject().getAsJsonObject("diff_from_row0").get("out_changed").getAsBoolean()
                && !br.get(1).getAsJsonObject().getAsJsonObject("diff_from_row0").get("ret_changed").getAsBoolean());
        check(tag + "batch diff changed row", br.get(2).getAsJsonObject().getAsJsonObject("diff_from_row0")
                .get("out_changed").getAsBoolean());
        JsonArray dbufs = br.get(2).getAsJsonObject().getAsJsonObject("diff_from_row0").getAsJsonArray("buffers");
        check(tag + "batch diff buffers list", dbufs != null && dbufs.size() == 2
                && dbufs.get(0).getAsJsonObject().get("index").getAsInt() == 0
                && dbufs.get(0).getAsJsonObject().get("differing_bytes").getAsInt() > 0
                && dbufs.get(0).getAsJsonObject().get("first_diff_offset").getAsInt() >= 0);

        check(tag + "batch isolation", r.has("batch_isolation")
                && "snapshot".equals(r.getAsJsonObject("batch_isolation").get("mode").getAsString()));

        // 8b. row 0 faults: later rows must still carry diff_from_row0
        JsonObject bf = base(arch, lib, "batch_oracle", "crc32", null);
        JsonArray frows = new JsonArray();
        frows.add(JsonParser.parseString("[0, {\"type\":\"ptr\",\"value\":\"0x10\"}, 64]"));
        frows.add(JsonParser.parseString("[0, {\"type\":\"buffer\",\"value\":\"abc\"}, 3]"));
        bf.add("batch_args", frows);
        r = run(h, bf);
        JsonArray fbr = r.has("batch_results") ? r.getAsJsonArray("batch_results") : new JsonArray();
        check(tag + "batch diff after faulting row0", fbr.size() == 2
                && !fbr.get(0).getAsJsonObject().get("ok").getAsBoolean()
                && fbr.get(1).getAsJsonObject().get("ok").getAsBoolean()
                && fbr.get(1).getAsJsonObject().has("diff_from_row0")
                && fbr.get(1).getAsJsonObject().getAsJsonObject("diff_from_row0").get("ret_changed").getAsBoolean()
                && !fbr.get(1).getAsJsonObject().getAsJsonObject("diff_from_row0").get("baseline_ok").getAsBoolean());

        // 8c. dump_relocated_data: runtime GOT slots of libz point into loaded libc
        spec = base(arch, lib, "call", "crc32", "[0, {\"type\":\"buffer\",\"value\":\"abc\"}, 3]");
        spec.addProperty("dump_relocated_data", true);
        spec.add("deterministic_env", JsonParser.parseString("true"));
        r = run(h, spec);
        JsonObject ov = r.has("relocation_overlay") ? r.getAsJsonObject("relocation_overlay") : new JsonObject();
        boolean hitsLibc = false;
        if (ov.has("slots")) {
            for (JsonElement se : ov.getAsJsonArray("slots")) {
                JsonObject so = se.getAsJsonObject();
                if (so.has("target_module") && so.get("target_module").getAsString().contains("libc")
                        && so.get("va").getAsString().startsWith("0x") && so.has("target_va")) {
                    hitsLibc = true;
                }
            }
        }
        check(tag + "relocation_overlay", r.get("ok").getAsBoolean() && ov.has("count")
                && ov.get("count").getAsInt() > 0 && ov.get("count").getAsInt() <= 4096
                && ov.has("truncated") && hitsLibc);
        check(tag + "det env on libz call ok", r.get("ok").getAsBoolean()
                && (intValue(r) & 0xFFFFFFFFL) == 0x352441c2L
                && r.has("deterministic_env_applied"));
        spec = base(arch, lib, "unpack", null, null);
        spec.addProperty("dump_relocated_data", true);
        String envOutbox = System.getenv("UNIDBG_OUTBOX_DIR");
        if (envOutbox != null && !envOutbox.isBlank()) {
            spec.addProperty("outbox_dir", envOutbox);
        }
        r = run(h, spec);
        check(tag + "relocation_overlay on unpack", r.has("relocation_overlay")
                && r.getAsJsonObject("relocation_overlay").get("count").getAsInt() > 0);

        // 9. trace normalization
        r = run(h, base(arch, lib, "trace", "adler32", "[1, {\"type\":\"buffer\",\"value\":\"abc\"}, 3]"));
        JsonArray tr = r.has("trace") ? r.getAsJsonArray("trace") : new JsonArray();
        JsonObject t0 = tr.isEmpty() ? new JsonObject() : tr.get(0).getAsJsonObject();
        check(tag + "trace normalized", t0.has("address") && t0.has("bytes_hex")
                && t0.has("mnemonic") && !t0.get("mnemonic").isJsonNull() && t0.has("op_str"));

        // 10. Thumb entry by offset (ARM32 only)
        if (!is64 && (adlerOff & 1L) != 0L) {
            JsonObject th = base(arch, lib, "call", String.format("0x%x", adlerOff & ~1L),
                    "[1, {\"type\":\"buffer\",\"value\":\"abc\"}, 3]");
            th.addProperty("address_space", "offset");
            th.addProperty("thumb", true);
            r = run(h, th);
            check(tag + "thumb entry", r.get("ok").getAsBoolean() && (intValue(r) & 0xFFFFFFFFL) == 0x024d0127L);
        }
    }

    /**
     * P0-5 regression: iOS ARM64 Mach-O memory_writes + auto_map must map unmapped pages safely
     * without hitting MachOLoader.mmap2(MAP_FIXED) IllegalStateException.
     */
    private static void iosMemoryWritesAutoMapCheck(UniversalHarness h, Path root) throws Exception {
        Path iosLibz = extract("ios/7.1/usr/lib/libz.1.dylib", root.resolve("libz_ios.dylib"));
        byte[] data = "hello ios auto_map".getBytes(StandardCharsets.UTF_8);
        CRC32 c = new CRC32();
        c.update(data);
        long expectCrc = c.getValue();

        // 1. Entry-level memory_writes[0].auto_map=true on unmapped high iOS address (mirrors prod 0x11a854000)
        String mapAddr = "0x11a854000";
        JsonObject spec = new JsonObject();
        spec.addProperty("target", iosLibz.toString());
        spec.addProperty("arch", "arm64");
        spec.addProperty("platform", "ios");
        spec.addProperty("action", "call");
        spec.addProperty("entry", "_crc32");
        spec.addProperty("backend", "unicorn2");
        spec.add("args", JsonParser.parseString(
                "[0, {\"type\":\"ptr\",\"value\":\"" + mapAddr + "\"}, " + data.length + "]"));
        spec.add("memory_writes", JsonParser.parseString(
                "[{\"address\":\"" + mapAddr + "\",\"address_space\":\"runtime_va\",\"value\":\"hello ios auto_map\",\"auto_map\":true}]"));
        JsonObject limits = new JsonObject();
        limits.addProperty("timeout_ms", 20_000);
        spec.add("limits", limits);

        JsonObject r = run(h, spec);
        check("[ios arm64] memory_writes[0].auto_map=true ok + crc32 matches",
                r.get("ok").getAsBoolean()
                        && (intValue(r) & 0xFFFFFFFFL) == expectCrc
                        && r.has("memory_writes_applied")
                        && r.getAsJsonArray("memory_writes_applied").get(0).getAsJsonObject()
                        .get("auto_mapped_bytes").getAsLong() > 0L);

        // 2. Top-level auto_map=true propagates to memory_writes entries without per-item auto_map
        String mapAddr2 = "0x11a860000";
        JsonObject specTop = new JsonObject();
        specTop.addProperty("target", iosLibz.toString());
        specTop.addProperty("arch", "arm64");
        specTop.addProperty("platform", "ios");
        specTop.addProperty("action", "call");
        specTop.addProperty("entry", "_crc32");
        specTop.addProperty("backend", "unicorn2");
        specTop.addProperty("auto_map", true);
        specTop.add("args", JsonParser.parseString(
                "[0, {\"type\":\"ptr\",\"value\":\"" + mapAddr2 + "\"}, " + data.length + "]"));
        specTop.add("memory_writes", JsonParser.parseString(
                "[{\"address\":\"" + mapAddr2 + "\",\"address_space\":\"runtime_va\",\"value\":\"hello ios auto_map\"}]"));
        specTop.add("limits", limits);

        JsonObject rTop = run(h, specTop);
        check("[ios arm64] top-level auto_map=true propagates + crc32 matches",
                rTop.get("ok").getAsBoolean() && (intValue(rTop) & 0xFFFFFFFFL) == expectCrc);

        // 3. Unmapped memory_writes without auto_map returns invalid_request (not sample_fault) with clear path hint
        JsonObject specNoMap = new JsonObject();
        specNoMap.addProperty("target", iosLibz.toString());
        specNoMap.addProperty("arch", "arm64");
        specNoMap.addProperty("platform", "ios");
        specNoMap.addProperty("action", "call");
        specNoMap.addProperty("entry", "_crc32");
        specNoMap.addProperty("backend", "unicorn2");
        specNoMap.add("args", JsonParser.parseString(
                "[0, {\"type\":\"ptr\",\"value\":\"" + mapAddr + "\"}, " + data.length + "]"));
        specNoMap.add("memory_writes", JsonParser.parseString(
                "[{\"address\":\"" + mapAddr + "\",\"address_space\":\"runtime_va\",\"value\":\"hello ios auto_map\"}]"));
        specNoMap.add("limits", limits);

        JsonObject rNoMap = run(h, specNoMap);
        String noMapErr = rNoMap.has("error") && !rNoMap.get("error").isJsonNull()
                ? rNoMap.get("error").getAsString() : "";
        check("[ios arm64] unmapped memory_writes without auto_map -> invalid_request + explicit path hint",
                !rNoMap.get("ok").getAsBoolean()
                        && "invalid_request".equals(rNoMap.get("status").getAsString())
                        && noMapErr.contains("memory_writes[0].auto_map=true")
                        && noMapErr.contains("top-level auto_map=true"));

        // 4. Non-16KB-aligned 4KB offset inside unmapped iOS region + read_memory verification
        String unalignedAddr = "0x11a871000";
        JsonObject spec4k = new JsonObject();
        spec4k.addProperty("target", iosLibz.toString());
        spec4k.addProperty("arch", "arm64");
        spec4k.addProperty("platform", "ios");
        spec4k.addProperty("action", "call");
        spec4k.addProperty("entry", "_crc32");
        spec4k.addProperty("backend", "unicorn2");
        spec4k.add("args", JsonParser.parseString(
                "[0, {\"type\":\"ptr\",\"value\":\"" + unalignedAddr + "\"}, " + data.length + "]"));
        spec4k.add("memory_writes", JsonParser.parseString(
                "[{\"address\":\"" + unalignedAddr + "\",\"address_space\":\"runtime_va\",\"value\":\"hello ios auto_map\",\"auto_map\":true}]"));
        spec4k.add("read_memory", JsonParser.parseString(
                "[{\"address\":\"" + unalignedAddr + "\",\"size\":5,\"address_space\":\"runtime_va\"}]"));
        spec4k.add("limits", limits);

        JsonObject r4k = run(h, spec4k);
        JsonObject rm0 = r4k.has("memory_reads") && r4k.getAsJsonArray("memory_reads").size() > 0
                ? r4k.getAsJsonArray("memory_reads").get(0).getAsJsonObject() : new JsonObject();
        check("[ios arm64] 4KB-offset unmapped memory_writes + auto_map + read_memory",
                r4k.get("ok").getAsBoolean()
                        && (intValue(r4k) & 0xFFFFFFFFL) == expectCrc
                        && "68656c6c6f".equals(rm0.has("data_hex") && !rm0.get("data_hex").isJsonNull()
                        ? rm0.get("data_hex").getAsString() : ""));

        // 5. iOS batch_oracle with auto_map=true exercises MemoryMap registration + writable snapshot isolation
        JsonObject specBatch = new JsonObject();
        specBatch.addProperty("target", iosLibz.toString());
        specBatch.addProperty("arch", "arm64");
        specBatch.addProperty("platform", "ios");
        specBatch.addProperty("action", "batch_oracle");
        specBatch.addProperty("entry", "_crc32");
        specBatch.addProperty("backend", "unicorn2");
        specBatch.addProperty("auto_map", true);
        specBatch.add("memory_writes", JsonParser.parseString(
                "[{\"address\":\"" + mapAddr + "\",\"address_space\":\"runtime_va\",\"value\":\"hello ios auto_map\"}]"));
        specBatch.add("batch_args", JsonParser.parseString(
                "[[0, {\"type\":\"ptr\",\"value\":\"" + mapAddr + "\"}, " + data.length + "],"
                        + "[0, {\"type\":\"ptr\",\"value\":\"" + mapAddr + "\"}, 5]]"));
        specBatch.add("limits", limits);
        JsonObject rBatch = run(h, specBatch);
        JsonArray br = rBatch.has("batch_results") ? rBatch.getAsJsonArray("batch_results") : new JsonArray();
        CRC32 c5 = new CRC32();
        c5.update("hello".getBytes(StandardCharsets.UTF_8));
        check("[ios arm64] batch_oracle + top-level auto_map=true + snapshot isolation",
                rBatch.get("ok").getAsBoolean()
                        && br.size() == 2
                        && (intValue(br.get(0).getAsJsonObject()) & 0xFFFFFFFFL) == expectCrc
                        && (intValue(br.get(1).getAsJsonObject()) & 0xFFFFFFFFL) == c5.getValue());
    }

    /**
     * opt69 regression suite covering all Unidbg P0 & P1 root-cause fixes:
     * 1. P0-1: limits.max_instructions normalized to max_insns -> enforces cap & chooses unicorn2 on backend=auto;
     *          conflicting max_insns/max_instructions rejected as invalid_request.
     * 2. P0-4: batch_oracle all-failed -> ok=false, status=batch_failed, analysis_status=failed;
     *          partial -> ok=true, status=partial, analysis_status=partial, ok_rows/failed_rows populated.
     * 3. P0-6: RuleJni unboxes Number/Boolean/Character wrappers without auto-stubbing to 0/false,
     *          guards null JNI handles safely, and setup_calls respects stop_on_setup_error=false on JniFaultException.
     * 4. P1:   SecurityException path traversal classified as invalid_request (not sample_fault);
     *          jni_env on JNI-method entry rejected cleanly as invalid_request.
     */
    private static void opt69Checks(UniversalHarness h, Path root, Path lib64) throws Exception {
        Path synthSo = root.resolve("libopt60_synth.so");
        if (!Files.isRegularFile(synthSo)) {
            synthSo = buildSyntheticOpt60Arm64So(synthSo);
        }

        // 1. P0-1: limits.max_instructions with backend=auto selects unicorn2 and enforces the instruction budget
        JsonObject maxInstrSpec = base("arm64", synthSo, "call", "fast_add", "[35]");
        maxInstrSpec.addProperty("backend", "auto");
        maxInstrSpec.getAsJsonObject("limits").addProperty("max_instructions", 20);
        JsonObject maxInstrResp = run(h, maxInstrSpec);
        check("[opt69 P0-1] limits.max_instructions chooses unicorn2 under backend=auto",
                maxInstrResp.get("ok").getAsBoolean()
                        && "unicorn2".equals(maxInstrResp.get("actual_backend").getAsString())
                        && intValue(maxInstrResp) == 42L
                        && maxInstrResp.get("insns_executed").getAsLong() <= 5L);

        // limits.max_instructions=1 actually hits insn_limit on entry (not silently dropped to 0!)
        JsonObject tightLimitSpec = base("arm64", lib64, "call", "crc32",
                "[0, {\"type\":\"buffer\",\"value\":\"hello world 1234567890\"}, 22]");
        tightLimitSpec.addProperty("backend", "auto");
        tightLimitSpec.getAsJsonObject("limits").addProperty("max_instructions", 2);
        JsonObject tightResp = h.execute(tightLimitSpec);
        check("[opt69 P0-1] limits.max_instructions=2 enforced (status=insn_limit, actual_backend=unicorn2)",
                !tightResp.get("ok").getAsBoolean()
                        && "insn_limit".equals(tightResp.get("status").getAsString())
                        && "unicorn2".equals(tightResp.get("actual_backend").getAsString()));

        // Conflicting limits.max_insns vs limits.max_instructions -> invalid_request
        JsonObject conflictSpec = base("arm64", synthSo, "call", "fast_add", "[1]");
        conflictSpec.getAsJsonObject("limits").addProperty("max_insns", 10);
        conflictSpec.getAsJsonObject("limits").addProperty("max_instructions", 20);
        JsonObject conflictResp = h.execute(conflictSpec);
        check("[opt69 P0-1] conflicting max_insns/max_instructions -> invalid_request",
                !conflictResp.get("ok").getAsBoolean()
                        && "invalid_request".equals(conflictResp.get("status").getAsString()));

        // Snippet conflicting max_insns/max_instructions -> invalid_request
        JsonObject snipConflict = new JsonObject();
        snipConflict.addProperty("action", "snippet");
        snipConflict.addProperty("arch", "arm64");
        snipConflict.addProperty("code_hex", "c0035fd6");
        snipConflict.add("limits", JsonParser.parseString("{\"max_insns\":10,\"max_instructions\":20}"));
        JsonObject snipConflictResp = h.execute(snipConflict);
        check("[opt69 P0-1] snippet conflicting max_insns/max_instructions -> invalid_request",
                !snipConflictResp.get("ok").getAsBoolean()
                        && "invalid_request".equals(snipConflictResp.get("status").getAsString()));

        // 2. P0-4: batch_oracle all-failed -> ok=false, status=batch_failed, analysis_status=failed
        JsonObject allFailBatch = base("arm64", lib64, "batch_oracle", "crc32", null);
        allFailBatch.add("batch_args", JsonParser.parseString(
                "[[0, {\"type\":\"ptr\",\"value\":\"0x10\"}, 64], [0, {\"type\":\"ptr\",\"value\":\"0x20\"}, 64]]"));
        JsonObject allFailResp = h.execute(allFailBatch);
        check("[opt69 P0-4] batch_oracle all-failed -> ok=false, status=batch_failed, analysis_status=failed",
                !allFailResp.get("ok").getAsBoolean()
                        && "batch_failed".equals(allFailResp.get("status").getAsString())
                        && "failed".equals(allFailResp.get("analysis_status").getAsString())
                        && allFailResp.get("total_rows").getAsInt() == 2
                        && allFailResp.get("ok_rows").getAsInt() == 0
                        && allFailResp.get("failed_rows").getAsInt() == 2
                        && allFailResp.get("ok_count").getAsInt() == 0
                        && allFailResp.get("error_count").getAsInt() == 2);

        // Partial batch_oracle (1 failed, 1 ok) -> ok=true, status=partial, analysis_status=partial
        JsonObject partialBatch = base("arm64", lib64, "batch_oracle", "crc32", null);
        partialBatch.add("batch_args", JsonParser.parseString(
                "[[0, {\"type\":\"ptr\",\"value\":\"0x10\"}, 64], [0, {\"type\":\"buffer\",\"value\":\"abc\"}, 3]]"));
        JsonObject partialResp = run(h, partialBatch);
        check("[opt69 P0-4] batch_oracle partial -> ok=true, status=partial, analysis_status=partial",
                partialResp.get("ok").getAsBoolean()
                        && "partial".equals(partialResp.get("status").getAsString())
                        && "partial".equals(partialResp.get("analysis_status").getAsString())
                        && partialResp.get("partial").getAsBoolean()
                        && partialResp.get("ok_rows").getAsInt() == 1
                        && partialResp.get("failed_rows").getAsInt() == 1);

        // 3. P0-6: RuleJni boxed-primitive unboxing & null handle guards
        AndroidEmulator emu = AndroidEmulatorBuilder.for64Bit().build();
        try {
            VM vm = emu.createDalvikVM();
            RuleJni rj = new RuleJni(java.util.Collections.emptyMap(), java.util.Collections.emptyMap(),
                    java.util.Collections.emptyMap(), true);
            BaseVM bvm = (BaseVM) vm;
            DvmObject<?> boxedLong = ProxyDvmObject.createObject(vm, 12345678901234L);
            DvmObject<?> boxedInt = ProxyDvmObject.createObject(vm, 424242);
            DvmObject<?> boxedDouble = ProxyDvmObject.createObject(vm, 3.14159d);
            DvmObject<?> boxedFloat = ProxyDvmObject.createObject(vm, 2.5f);
            DvmObject<?> boxedShort = ProxyDvmObject.createObject(vm, (short) 1234);
            DvmObject<?> boxedByte = ProxyDvmObject.createObject(vm, (byte) 77);
            DvmObject<?> boxedBool = ProxyDvmObject.createObject(vm, Boolean.TRUE);
            DvmObject<?> boxedChar = ProxyDvmObject.createObject(vm, Character.valueOf('Z'));

            check("[opt69 P0-6] RuleJni unboxes Long.longValue()J",
                    rj.callLongMethodV(bvm, boxedLong, "java/lang/Long->longValue()J", null) == 12345678901234L
                            && rj.callLongMethod(bvm, boxedLong, "java/lang/Number->longValue()J", null) == 12345678901234L);
            check("[opt69 P0-6] RuleJni unboxes Integer.intValue()I",
                    rj.callIntMethodV(bvm, boxedInt, "java/lang/Integer->intValue()I", null) == 424242
                            && rj.callIntMethod(bvm, boxedInt, "java/lang/Number->intValue()I", null) == 424242);
            check("[opt69 P0-6] RuleJni unboxes Double/Float/Short/Byte/Boolean/Character",
                    Math.abs(rj.callDoubleMethod(bvm, boxedDouble, "java/lang/Double->doubleValue()D", null) - 3.14159d) < 1e-9
                            && Math.abs(rj.callFloatMethodV(bvm, boxedFloat, "java/lang/Float->floatValue()F", null) - 2.5f) < 1e-6
                            && rj.callShortMethodV(bvm, boxedShort, "java/lang/Short->shortValue()S", null) == (short) 1234
                            && rj.callByteMethodV(bvm, boxedByte, "java/lang/Byte->byteValue()B", null) == (byte) 77
                            && rj.callBooleanMethodV(bvm, boxedBool, "java/lang/Boolean->booleanValue()Z", null)
                            && rj.callBooleanMethod(bvm, boxedBool, "java/lang/Boolean->booleanValue()Z", null)
                            && rj.callCharMethodV(bvm, boxedChar, "java/lang/Character->charValue()C", null) == 'Z');
            DvmObject<?> strObj = rj.callObjectMethodV(bvm, boxedLong, "java/lang/Long->toString()Ljava/lang/String;", null);
            check("[opt69 P0-6] RuleJni boxed toString() & zero missing_jni/auto_stub",
                    strObj != null && "12345678901234".equals(String.valueOf(strObj.getValue()))
                            && rj.getMissingJni().isEmpty()
                            && rj.getAutoStubbedCalls().isEmpty());

            // Null JNI handle guards never throw raw NullPointerException
            long nullLong = rj.callLongMethodV(bvm, null, "java/lang/Long->longValue()J", null);
            DvmObject<?> nullObj = rj.callObjectMethodV(bvm, null, "java/lang/Object->toString()Ljava/lang/String;", null);
            DvmObject<?> nullCtor = rj.newObjectV(bvm, null, "com/example/Foo-><init>()V", null);
            check("[opt69 P0-6] RuleJni guards null dvmObject/dvmClass without NPE",
                    nullLong == 0L && nullObj != null && nullCtor == null);
        } finally {
            emu.close();
        }

        // 3b. P0-6: setup_calls JniFaultException respects stop_on_setup_error=false vs true
        JsonObject setupStopFalse = base("arm64", synthSo, "call", "fast_add", "[35]");
        setupStopFalse.addProperty("stop_on_setup_error", false);
        setupStopFalse.add("setup_calls", JsonParser.parseString(
                "[{\"entry\":\"com/example/Probe->nullMethodFault()Ljava/lang/Object;\",\"call_args\":[]}]"));
        JsonObject setupContResp = run(h, setupStopFalse);
        JsonArray setupResArr = setupContResp.has("setup_results") ? setupContResp.getAsJsonArray("setup_results") : new JsonArray();
        check("[opt69 P0-6] stop_on_setup_error=false continues past setup JniFaultException to main entry",
                setupContResp.get("ok").getAsBoolean()
                        && intValue(setupContResp) == 42L
                        && setupResArr.size() == 1
                        && !setupResArr.get(0).getAsJsonObject().get("ok").getAsBoolean()
                        && "jni_fault".equals(setupResArr.get(0).getAsJsonObject().get("status").getAsString())
                        && setupResArr.get(0).getAsJsonObject().has("fault_detail"));

        JsonObject setupStopTrue = base("arm64", synthSo, "call", "fast_add", "[35]");
        setupStopTrue.addProperty("stop_on_setup_error", true);
        setupStopTrue.add("setup_calls", JsonParser.parseString(
                "[{\"entry\":\"com/example/Probe->nullMethodFault()Ljava/lang/Object;\",\"call_args\":[]}]"));
        JsonObject setupAbortResp = h.execute(setupStopTrue);
        check("[opt69 P0-6] stop_on_setup_error=true aborts on setup JniFaultException",
                !setupAbortResp.get("ok").getAsBoolean()
                        && "jni_fault".equals(setupAbortResp.get("status").getAsString())
                        && setupAbortResp.get("failed_setup_index").getAsInt() == 0);

        // 4. P1: SecurityException path traversal -> invalid_request (not sample_fault)
        JsonObject apkEscSpec = base("arm64", synthSo, "call", "fast_add", "[1]");
        apkEscSpec.addProperty("apk_path", "/etc/passwd");
        JsonObject apkEscResp = h.execute(apkEscSpec);
        check("[opt69 P1] apk_path SecurityException classified as invalid_request",
                !apkEscResp.get("ok").getAsBoolean()
                        && "invalid_request".equals(apkEscResp.get("status").getAsString()));

        // P1: jni_env on JNI method entry rejected as invalid_request with clear explanation
        JsonObject jniEnvSpec = base("arm64", synthSo, "call",
                "com/example/Probe->nullMethodFault()Ljava/lang/Object;", "[{\"type\":\"jni_env\"}]");
        JsonObject jniEnvResp = h.execute(jniEnvSpec);
        check("[opt69 P1] jni_env on JNI method entry -> invalid_request with actionable error",
                !jniEnvResp.get("ok").getAsBoolean()
                        && "invalid_request".equals(jniEnvResp.get("status").getAsString())
                        && jniEnvResp.get("error").getAsString().contains("jni_env"));
    }

    private static JsonObject base(String arch, Path lib, String action, String entry, String argsJson) {
        JsonObject s = new JsonObject();
        s.addProperty("target", lib.toString());
        s.addProperty("arch", arch);
        s.addProperty("platform", "android");
        s.addProperty("action", action);
        s.addProperty("entry", entry);
        s.addProperty("backend", "unicorn2");
        if (argsJson != null) {
            s.add("args", JsonParser.parseString(argsJson));
        }
        JsonObject limits = new JsonObject();
        limits.addProperty("timeout_ms", 20_000);
        s.add("limits", limits);
        return s;
    }

    private static JsonObject run(UniversalHarness h, JsonObject spec) {
        JsonObject r = h.execute(spec);
        if (!r.has("ok") || !r.get("ok").getAsBoolean()) {
            System.out.println("    resp(" + spec.get("action").getAsString() + "): " + truncate(r.toString()));
        }
        return r;
    }

    private static long intValue(JsonObject r) {
        JsonElement res = r.get("result");
        if (res == null || !res.isJsonObject() || !res.getAsJsonObject().has("int_value")
                || res.getAsJsonObject().get("int_value").isJsonNull()) {
            return Long.MIN_VALUE;
        }
        return res.getAsJsonObject().get("int_value").getAsLong();
    }

    private static Path extract(String resource, Path dst) throws Exception {
        try (InputStream in = HarnessE2ETest.class.getClassLoader().getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalStateException("resource missing: " + resource);
            }
            Files.copy(in, dst, StandardCopyOption.REPLACE_EXISTING);
        }
        return dst.toRealPath();
    }

    private static String truncate(String s) {
        return s.length() > 600 ? s.substring(0, 600) + "..." : s;
    }

    private static void check(String name, boolean cond) {
        if (cond) {
            passes++;
            System.out.println("[pass] " + name);
        } else {
            failures++;
            System.out.println("[FAIL] " + name);
        }
    }
}
