package com.ghidramcp.unidbg;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.memory.MemRegion;
import com.github.unidbg.spi.LibraryFile;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import org.junit.jupiter.api.Test;
import unicorn.UnicornConst;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Focused JUnit tests for 64-bit Darwin Mach-O {@code __PAGEZERO} effective image base
 * computation, {@code pc_offset}/{@code lr_offset}, and segment {@code file_offset}.
 */
public final class MachoPageZeroImageBaseTest {

    private static final long PAGEZERO_SIZE = 0x100000000L;
    private static final int PROT_NONE = 0;
    private static final int PROT_R = UnicornConst.UC_PROT_READ;
    private static final int PROT_RX = UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC;
    private static final int PROT_RW = UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE;
    private static final int PROT_X = UnicornConst.UC_PROT_EXEC;

    @Test
    void machoPageZeroComputesEffectiveImageBaseAndRelativeOffsets() {
        LibraryFile lf = stubLibrary("TestApp");
        List<MemRegion> regions = List.of(
                new MemRegion(0L, 0L, PAGEZERO_SIZE, PROT_NONE, lf, 0L),
                new MemRegion(PAGEZERO_SIZE, PAGEZERO_SIZE, 0x110000000L, PROT_RX, lf, PAGEZERO_SIZE),
                new MemRegion(0x110000000L, 0x110000000L, 0x118607000L, PROT_RW, lf, 0x110000000L)
        );
        Module mod = new StubModule("TestApp", 0L, 0x118607000L, regions, lf);

        assertEquals(PAGEZERO_SIZE, UniversalHarness.effectiveImageBase(mod));

        JsonObject target = new JsonObject();
        UniversalHarness.addPcLrFields(target, mod, new UniversalHarness.PcLr(0x10365d410L, true, 0x100004000L, true), false);
        assertEquals("0x10365d410", target.get("pc").getAsString());
        assertEquals("0x365d410", target.get("pc_offset").getAsString());
        assertEquals("0x100004000", target.get("lr").getAsString());
        assertEquals("0x4000", target.get("lr_offset").getAsString());

        // Addresses inside unmapped __PAGEZERO must not produce bogus pc_offset / lr_offset
        JsonObject pageZeroPc = new JsonObject();
        UniversalHarness.addPcLrFields(pageZeroPc, mod, new UniversalHarness.PcLr(0x1000L, true, 0L, true), false);
        assertEquals("0x1000", pageZeroPc.get("pc").getAsString());
        assertFalse(pageZeroPc.has("pc_offset"), "__PAGEZERO pc must not emit pc_offset");
        assertFalse(pageZeroPc.has("lr_offset"), "__PAGEZERO lr must not emit lr_offset");

        // Segment file_offset values are normalized relative to effectiveImageBase (not inflated by +0x100000000)
        JsonArray segs = UniversalHarness.extractSegments(mod);
        assertEquals(3, segs.size());
        assertEquals("0x0", segs.get(0).getAsJsonObject().get("vaddr").getAsString());
        assertEquals("0x0", segs.get(0).getAsJsonObject().get("file_offset").getAsString());
        assertEquals("---", segs.get(0).getAsJsonObject().get("perms").getAsString());

        assertEquals("0x100000000", segs.get(1).getAsJsonObject().get("vaddr").getAsString());
        assertEquals("0x0", segs.get(1).getAsJsonObject().get("file_offset").getAsString());
        assertEquals("r-x", segs.get(1).getAsJsonObject().get("perms").getAsString());

        assertEquals("0x110000000", segs.get(2).getAsJsonObject().get("vaddr").getAsString());
        assertEquals("0x10000000", segs.get(2).getAsJsonObject().get("file_offset").getAsString());
        assertEquals("rw-", segs.get(2).getAsJsonObject().get("perms").getAsString());
    }

    @Test
    void machoExecuteOnlyTextAfterPageZeroStillResolvesImageBase() {
        LibraryFile lf = stubLibrary("XomApp");
        List<MemRegion> regions = List.of(
                new MemRegion(0L, 0L, PAGEZERO_SIZE, PROT_NONE, lf, 0L),
                new MemRegion(PAGEZERO_SIZE, PAGEZERO_SIZE, PAGEZERO_SIZE + 0x4000L, PROT_X, lf, PAGEZERO_SIZE),
                new MemRegion(PAGEZERO_SIZE + 0x4000L, PAGEZERO_SIZE + 0x4000L, PAGEZERO_SIZE + 0x8000L, PROT_RW, lf, PAGEZERO_SIZE + 0x4000L)
        );
        Module mod = new StubModule("XomApp", 0L, PAGEZERO_SIZE + 0x8000L, regions, lf);

        assertEquals(PAGEZERO_SIZE, UniversalHarness.effectiveImageBase(mod));
    }

    @Test
    void elfAndNonPageZeroModulesKeepModuleBaseUnchanged() {
        long elfBase = 0x40000000L;
        LibraryFile lf = stubLibrary("libdemo.so");
        List<MemRegion> regions = List.of(
                new MemRegion(elfBase, elfBase, elfBase + 0x10000L, PROT_RX, lf, 0L),
                new MemRegion(elfBase + 0x10000L, elfBase + 0x10000L, elfBase + 0x14000L, PROT_RW, lf, 0x10000L)
        );
        Module mod = new StubModule("libdemo.so", elfBase, 0x14000L, regions, lf);

        assertEquals(elfBase, UniversalHarness.effectiveImageBase(mod));

        JsonObject target = new JsonObject();
        UniversalHarness.addPcLrFields(target, mod, new UniversalHarness.PcLr(elfBase + 0x1234L, true, elfBase + 0x5678L, true), false);
        assertEquals("0x1234", target.get("pc_offset").getAsString());
        assertEquals("0x5678", target.get("lr_offset").getAsString());

        JsonArray segs = UniversalHarness.extractSegments(mod);
        assertEquals(2, segs.size());
        assertEquals("0x0", segs.get(0).getAsJsonObject().get("file_offset").getAsString());
        assertEquals("0x10000", segs.get(1).getAsJsonObject().get("file_offset").getAsString());
    }

    @Test
    void fallbackBehaviorForNullEmptyAndZeroMappedModules() {
        assertEquals(0L, UniversalHarness.effectiveImageBase(null));

        LibraryFile lf = stubLibrary("zero");
        Module emptyMod = new StubModule("zero", 0L, 0x1000L, Collections.emptyList(), lf);
        assertEquals(0L, UniversalHarness.effectiveImageBase(emptyMod));

        Module onlyGuardMod = new StubModule("zero", 0L, PAGEZERO_SIZE,
                List.of(new MemRegion(0L, 0L, PAGEZERO_SIZE, PROT_NONE, lf, 0L)), lf);
        assertEquals(0L, UniversalHarness.effectiveImageBase(onlyGuardMod));

        Module zeroMappedMod = new StubModule("zero", 0L, 0x4000L,
                List.of(new MemRegion(0L, 0L, 0x4000L, PROT_R, lf, 0L)), lf);
        assertEquals(0L, UniversalHarness.effectiveImageBase(zeroMappedMod));
    }

    @Test
    void syntheticArm64MachoWithPageZeroEndToEndMetadataAndFaultOffsets() throws Exception {
        String rootEnv = System.getenv("UNIDBG_FILES_ROOT");
        Path root = (rootEnv != null && !rootEnv.isBlank())
                ? Paths.get(rootEnv).toAbsolutePath()
                : Files.createTempDirectory("unidbg-pagezero-test");
        Files.createDirectories(root);
        Path macho = buildSyntheticArm64PageZeroMacho(root.resolve("synth_pagezero_arm64"));

        UniversalHarness harness = new UniversalHarness();
        try {
            // 1. Successful call into __TEXT at offset 0x4000 (vaddr 0x100004000)
            JsonObject okSpec = new JsonObject();
            okSpec.addProperty("target", macho.toString());
            okSpec.addProperty("arch", "arm64");
            okSpec.addProperty("platform", "ios");
            okSpec.addProperty("action", "call");
            okSpec.addProperty("entry", "0x100004000");
            okSpec.addProperty("address_space", "runtime_va");
            okSpec.addProperty("backend", "unicorn2");
            JsonObject limits = new JsonObject();
            limits.addProperty("timeout_ms", 15_000);
            okSpec.add("limits", limits);

            JsonObject okResp = harness.execute(okSpec);
            assertTrue(okResp.get("ok").getAsBoolean(), "expected ok=true, got: " + okResp);
            assertEquals("0x0", okResp.get("module_base").getAsString());
            assertEquals("0x100000000", okResp.get("image_base").getAsString());
            assertEquals(42L, okResp.getAsJsonObject("result").get("int_value").getAsLong());

            JsonArray segs = okResp.getAsJsonArray("segments");
            boolean sawPageZero = false;
            boolean sawText = false;
            for (int i = 0; i < segs.size(); i++) {
                JsonObject seg = segs.get(i).getAsJsonObject();
                String vaddr = seg.get("vaddr").getAsString();
                String perms = seg.get("perms").getAsString();
                if ("0x0".equals(vaddr) && "---".equals(perms)) {
                    sawPageZero = true;
                    assertEquals("0x0", seg.get("file_offset").getAsString());
                } else if ("0x100000000".equals(vaddr) && perms.contains("x")) {
                    sawText = true;
                    assertEquals("0x0", seg.get("file_offset").getAsString());
                }
            }
            assertTrue(sawPageZero, "expected __PAGEZERO segment in: " + segs);
            assertTrue(sawText, "expected __TEXT segment at 0x100000000 with file_offset=0x0 in: " + segs);

            // 2. Fault in __TEXT at 0x100004010 reports pc relative to image_base (not inflated by +0x100000000)
            JsonObject faultSpec = new JsonObject();
            faultSpec.addProperty("target", macho.toString());
            faultSpec.addProperty("arch", "arm64");
            faultSpec.addProperty("platform", "ios");
            faultSpec.addProperty("action", "call");
            faultSpec.addProperty("entry", "0x100004010");
            faultSpec.addProperty("address_space", "runtime_va");
            faultSpec.addProperty("backend", "unicorn2");
            faultSpec.add("limits", limits);

            JsonObject faultResp = harness.execute(faultSpec);
            assertFalse(faultResp.get("ok").getAsBoolean(), "expected fault response, got: " + faultResp);
            assertEquals("0x0", faultResp.get("module_base").getAsString());
            assertEquals("0x100000000", faultResp.get("image_base").getAsString());
            long faultPc = Long.decode(faultResp.get("pc").getAsString());
            assertTrue(faultPc == 0x100004010L || faultPc == 0x100004014L, "unexpected fault pc: " + faultResp.get("pc"));
            assertEquals("0x" + Long.toHexString(faultPc - PAGEZERO_SIZE), faultResp.get("pc_offset").getAsString());
            assertTrue(faultResp.get("error").getAsString().contains("(offset 0x" + Long.toHexString(faultPc - PAGEZERO_SIZE) + ")"),
                    "expected error message offset relative to image_base, got: " + faultResp.get("error"));
        } finally {
            harness.shutdown();
        }
    }

    /**
     * Builds a minimal valid 64-bit ARM64 Mach-O executable with:
     * - LC_SEGMENT_64 __PAGEZERO (0x0 .. 0x100000000, prot=0)
     * - LC_SEGMENT_64 __TEXT     (0x100000000 .. 0x100008000, fileoff=0, filesize=0x8000, prot=r-x)
     *   - __text at fileoff 0x4000 (vaddr 0x100004000):
     *       +0x00: mov x0, #42 ; ret
     *       +0x10: ldr x0, [xzr] ; ret  (triggers unmapped read fault at 0x100004010)
     */
    private static Path buildSyntheticArm64PageZeroMacho(Path outPath) throws Exception {
        int fileSize = 0x8000;
        byte[] buf = new byte[fileSize];
        ByteBuffer bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN);

        // LC_SEGMENT_64 __PAGEZERO (72 bytes) + LC_SEGMENT_64 __TEXT with 1 section (72 + 80 = 152 bytes)
        int cmdPageZeroSize = 72;
        int cmdTextSize = 72 + 80;
        int sizeOfCmds = cmdPageZeroSize + cmdTextSize;

        // mach_header_64 (32 bytes)
        bb.putInt(0xFEEDFACF);       // MH_MAGIC_64
        bb.putInt(0x0100000C);       // CPU_TYPE_ARM64
        bb.putInt(0);                // CPU_SUBTYPE_ARM64_ALL
        bb.putInt(2);                // MH_EXECUTE
        bb.putInt(2);                // ncmds
        bb.putInt(sizeOfCmds);       // sizeofcmds
        bb.putInt(0x00200000);       // MH_PIE
        bb.putInt(0);                // reserved

        // Load Command 1: LC_SEGMENT_64 (__PAGEZERO)
        bb.putInt(0x19);             // LC_SEGMENT_64
        bb.putInt(cmdPageZeroSize);
        putFixedString(bb, "__PAGEZERO", 16);
        bb.putLong(0L);              // vmaddr
        bb.putLong(PAGEZERO_SIZE);   // vmsize (4 GiB)
        bb.putLong(0L);              // fileoff
        bb.putLong(0L);              // filesize
        bb.putInt(0);                // maxprot
        bb.putInt(0);                // initprot
        bb.putInt(0);                // nsects
        bb.putInt(0);                // flags

        // Load Command 2: LC_SEGMENT_64 (__TEXT) + section_64 (__text)
        bb.putInt(0x19);             // LC_SEGMENT_64
        bb.putInt(cmdTextSize);
        putFixedString(bb, "__TEXT", 16);
        bb.putLong(PAGEZERO_SIZE);   // vmaddr = 0x100000000
        bb.putLong(fileSize);        // vmsize = 0x8000
        bb.putLong(0L);              // fileoff = 0
        bb.putLong(fileSize);        // filesize = 0x8000
        bb.putInt(5);                // maxprot = r-x
        bb.putInt(5);                // initprot = r-x
        bb.putInt(1);                // nsects = 1
        bb.putInt(0);                // flags

        // section_64 (__text)
        putFixedString(bb, "__text", 16);
        putFixedString(bb, "__TEXT", 16);
        bb.putLong(PAGEZERO_SIZE + 0x4000L); // addr = 0x100004000
        bb.putLong(0x4000L);                 // size
        bb.putInt(0x4000);                   // offset
        bb.putInt(2);                        // align (2^2 = 4)
        bb.putInt(0);                        // reloff
        bb.putInt(0);                        // nreloc
        bb.putInt(0x80000400);               // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
        bb.putInt(0);                        // reserved1
        bb.putInt(0);                        // reserved2
        bb.putInt(0);                        // reserved3

        // Code at fileoff 0x4000 (vaddr 0x100004000):
        //   0x100004000: mov x0, #42   (0xd2800540)
        //   0x100004004: ret           (0xd65f03c0)
        bb.position(0x4000);
        bb.putInt(0xD2800540);
        bb.putInt(0xD65F03C0);

        // Faulting code at fileoff 0x4010 (vaddr 0x100004010):
        //   0x100004010: mov x1, #0x10 (0xd2800201)
        //   0x100004014: ldr x0, [x1]  (0xf9400020) — faults reading 0x10 (__PAGEZERO)
        //   0x100004018: ret           (0xd65f03c0)
        bb.position(0x4010);
        bb.putInt(0xD2800201);
        bb.putInt(0xF9400020);
        bb.putInt(0xD65F03C0);

        Files.write(outPath, buf);
        return outPath.toRealPath();
    }

    private static void putFixedString(ByteBuffer bb, String s, int len) {
        byte[] bytes = s.getBytes(StandardCharsets.US_ASCII);
        for (int i = 0; i < len; i++) {
            bb.put(i < bytes.length ? bytes[i] : (byte) 0);
        }
    }

    private static LibraryFile stubLibrary(String name) {
        return new LibraryFile() {
            @Override public String getName() { return name; }
            @Override public String getMapRegionName() { return name; }
            @Override public LibraryFile resolveLibrary(Emulator<?> emulator, String soName) { return null; }
            @Override public ByteBuffer mapBuffer() { return ByteBuffer.allocate(0); }
            @Override public String getPath() { return "/" + name; }
            @Override public long getFileSize() { return 0L; }
        };
    }

    private static final class StubModule extends Module {
        StubModule(String name, long base, long size, List<MemRegion> regions, LibraryFile libraryFile) {
            super(name, base, size, Collections.emptyMap(), regions, libraryFile);
        }

        @Override public Number callFunction(Emulator<?> emulator, long offset, Object... args) { return 0; }
        @Override public Symbol findSymbolByName(String name, boolean withDependencies) { return null; }
        @Override public Symbol findClosestSymbolByAddress(long address, boolean fast) { return null; }
        @Override public int callEntry(Emulator<?> emulator, String... args) { return 0; }
        @Override public String getPath() { return "/" + name; }
        @Override public void registerSymbol(String symbolName, long address) {}
        @Override public int virtualMemoryAddressToFileOffset(long virtualAddress) { return -1; }
    }
}
