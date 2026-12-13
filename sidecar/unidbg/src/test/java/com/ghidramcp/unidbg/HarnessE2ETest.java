package com.ghidramcp.unidbg;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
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
            thumbCheck(h, extract("android/sdk23/lib/libc.so", root.resolve("libc32.so")));
            detCheck(h, "arm64", extract("android/sdk23/lib64/libc.so", root.resolve("libc64.so")));
            detCheck(h, "arm32", extract("android/sdk23/lib/libc.so", root.resolve("libc32.so")));
            opt60Checks(h, root);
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
        spec.addProperty("outbox_dir", lib.getParent().toString());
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
