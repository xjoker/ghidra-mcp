package com.ghidramcp.unidbg;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.memory.MemRegion;
import com.github.unidbg.spi.LibraryFile;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import unicorn.UnicornConst;

import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Security regression tests for HIGH-04: {@code outbox_dir} canonical root confinement,
 * symlink escape prevention, and non-leakage of host/container absolute paths.
 */
public final class OutboxPathSandboxTest {

    @Test
    void validatePathWithinRootBlocksTraversalRelativeOutsideAndSymlinkEscape(@TempDir Path tempDir) throws Exception {
        Path allowedOutbox = tempDir.resolve("allowed-outbox");
        Path outsideDir = tempDir.resolve("outside-secret");
        Files.createDirectories(allowedOutbox);
        Files.createDirectories(outsideDir);
        Path canonicalOutbox = allowedOutbox.toRealPath();

        // 1. Valid root and valid non-existent subdirectory inside root succeed
        Path rootResolved = UniversalHarness.validatePathWithinRoot(canonicalOutbox.toString(), canonicalOutbox, "outbox_dir");
        assertEquals(canonicalOutbox, rootResolved);

        Path subResolved = UniversalHarness.validatePathWithinRoot(
                canonicalOutbox.resolve("job-sub/nested").toString(), canonicalOutbox, "outbox_dir");
        assertTrue(subResolved.startsWith(canonicalOutbox));

        // 2. Arbitrary outside directory is rejected without leaking canonicalOutbox path in message
        SecurityException outsideEx = assertThrows(
                SecurityException.class,
                () -> UniversalHarness.validatePathWithinRoot(outsideDir.toString(), canonicalOutbox, "outbox_dir"));
        assertFalse(outsideEx.getMessage().contains(canonicalOutbox.toString()),
                "Error message must not leak canonical host path: " + outsideEx.getMessage());

        // 3. Dot-dot traversal escaping root is rejected
        assertThrows(
                SecurityException.class,
                () -> UniversalHarness.validatePathWithinRoot(
                        canonicalOutbox + "/../outside-secret", canonicalOutbox, "outbox_dir"));

        // 4. Relative path is rejected
        assertThrows(
                SecurityException.class,
                () -> UniversalHarness.validatePathWithinRoot("relative/escape", canonicalOutbox, "outbox_dir"));

        // 5. Symlink inside allowedOutbox pointing to outsideDir (both direct and non-existent child!) is rejected
        Path escapeLink = canonicalOutbox.resolve("symlink_escape");
        Files.createSymbolicLink(escapeLink, outsideDir);

        assertThrows(
                SecurityException.class,
                () -> UniversalHarness.validatePathWithinRoot(escapeLink.toString(), canonicalOutbox, "outbox_dir"));
        assertThrows(
                SecurityException.class,
                () -> UniversalHarness.validatePathWithinRoot(
                        escapeLink.resolve("new_child_dir").toString(), canonicalOutbox, "outbox_dir"));
    }

    @Test
    void writeOutboxDumpNeverLeaksHostPathAndRejectsEscapingOutDir(@TempDir Path tempDir) throws Exception {
        Path outboxRoot = Files.createDirectories(tempDir.resolve("host-private-outbox")).toRealPath();
        Path subDir = outboxRoot.resolve("nested");
        byte[] payload = "DUMP_DATA_1234".getBytes(StandardCharsets.UTF_8);

        JsonObject resp = new JsonObject();
        UniversalHarness.writeOutboxDump(resp, outboxRoot, subDir, "libtarget.so", payload);

        String dumpFile = resp.get("dump_file").getAsString();
        String dumpPath = resp.get("dump_path").getAsString();
        assertTrue(dumpFile.endsWith("_libtarget.so.dump.bin"));
        assertEquals("/outbox/nested/" + dumpFile, dumpPath);
        assertFalse(dumpPath.contains(outboxRoot.toString()),
                "dump_path must not leak raw host absolute path: " + dumpPath);
        assertTrue(Files.isRegularFile(subDir.resolve(dumpFile)));

        // Escaping outDir at write time is also blocked (defense-in-depth against TOCTOU)
        Path outside = Files.createDirectories(tempDir.resolve("evil-outside")).toRealPath();
        assertThrows(
                SecurityException.class,
                () -> UniversalHarness.writeOutboxDump(new JsonObject(), outboxRoot, outside, "libtarget.so", payload));
        try (var stream = Files.list(outside)) {
            assertEquals(0L, stream.count(), "Zero files may be written outside outboxRoot");
        }
    }

    @Test
    void executeRejectsEscapingOutboxDirEndToEnd(@TempDir Path tempDir) throws Exception {
        String filesRootEnv = System.getenv("UNIDBG_FILES_ROOT");
        String outboxEnv = System.getenv("UNIDBG_OUTBOX_DIR");
        if (filesRootEnv == null || filesRootEnv.isBlank() || outboxEnv == null || outboxEnv.isBlank()) {
            return;
        }
        Path filesRoot = Files.createDirectories(Paths.get(filesRootEnv).toAbsolutePath());
        Path outboxRoot = Files.createDirectories(Paths.get(outboxEnv).toAbsolutePath()).toRealPath();
        Path lib64 = filesRoot.resolve("libz64_outbox_test.so");
        try (InputStream in = OutboxPathSandboxTest.class.getClassLoader()
                .getResourceAsStream("android/sdk23/lib64/libz.so")) {
            if (in == null) {
                return;
            }
            Files.copy(in, lib64, StandardCopyOption.REPLACE_EXISTING);
        }

        Path evilDir = tempDir.resolve("evil_outbox_write");
        UniversalHarness harness = new UniversalHarness();
        try {
            // 1. Escaping outbox_dir -> invalid_request and evilDir is never created
            JsonObject badSpec = new JsonObject();
            badSpec.addProperty("action", "dump");
            badSpec.addProperty("target", lib64.toRealPath().toString());
            badSpec.addProperty("arch", "arm64");
            badSpec.addProperty("platform", "android");
            badSpec.addProperty("backend", "unicorn2");
            badSpec.addProperty("outbox_dir", evilDir.toAbsolutePath().toString());

            JsonObject badResp = harness.execute(badSpec);
            assertFalse(badResp.get("ok").getAsBoolean());
            assertEquals("invalid_request", badResp.get("status").getAsString());
            assertFalse(badResp.get("error").getAsString().contains(outboxRoot.toString()),
                    "Error must not leak canonical host outbox path");
            assertFalse(Files.exists(evilDir), "Escaping outbox_dir must never be created");

            // 2. Default / virtual "/outbox" writes strictly under canonical UNIDBG_OUTBOX_DIR
            JsonObject okSpec = new JsonObject();
            okSpec.addProperty("action", "dump");
            okSpec.addProperty("target", lib64.toRealPath().toString());
            okSpec.addProperty("arch", "arm64");
            okSpec.addProperty("platform", "android");
            okSpec.addProperty("backend", "unicorn2");
            okSpec.addProperty("outbox_dir", "/outbox");

            JsonObject okResp = harness.execute(okSpec);
            assertTrue(okResp.get("ok").getAsBoolean(), "Expected ok=true, got: " + okResp);
            String dumpFile = okResp.get("dump_file").getAsString();
            String dumpPath = okResp.get("dump_path").getAsString();
            assertEquals("/outbox/" + dumpFile, dumpPath);
            assertFalse(dumpPath.contains(outboxRoot.toString()));
            assertTrue(Files.isRegularFile(outboxRoot.resolve(dumpFile)));

            // 3. C-3d: Bare hex entry without 0x prefix returns invalid_request with actionable '0x' hint
            JsonObject bareHexSpec = new JsonObject();
            bareHexSpec.addProperty("action", "call");
            bareHexSpec.addProperty("target", lib64.toRealPath().toString());
            bareHexSpec.addProperty("arch", "arm64");
            bareHexSpec.addProperty("platform", "android");
            bareHexSpec.addProperty("backend", "unicorn2");
            bareHexSpec.addProperty("entry", "1019febc8");

            JsonObject bareHexResp = harness.execute(bareHexSpec);
            assertFalse(bareHexResp.get("ok").getAsBoolean());
            assertEquals("invalid_request", bareHexResp.get("status").getAsString());
            assertTrue(bareHexResp.get("error").getAsString().contains("0x1019febc8"),
                    "Expected 0x prefix hint in: " + bareHexResp.get("error").getAsString());
        } finally {
            harness.shutdown();
        }
    }

    @Test
    void pieElfGhidraVaPreferredOverOffsetWhenGhidraImageBaseSupplied() {
        long modBase = 0x40000000L;
        long modSize = 0x900000L; // 9 MiB PIE ELF .so
        LibraryFile lf = new LibraryFile() {
            @Override public String getName() { return "libtiny.so"; }
            @Override public String getMapRegionName() { return "libtiny.so"; }
            @Override public LibraryFile resolveLibrary(Emulator<?> emulator, String soName) { return null; }
            @Override public ByteBuffer mapBuffer() { return ByteBuffer.allocate(0); }
            @Override public String getPath() { return "/libtiny.so"; }
            @Override public long getFileSize() { return modSize; }
        };
        List<MemRegion> regions = List.of(
                new MemRegion(modBase, modBase, modBase + modSize,
                        UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC, lf, 0L)
        );
        Module mod = new Module("libtiny.so", modBase, modSize, Collections.emptyMap(), regions, lf) {
            @Override public Number callFunction(Emulator<?> emulator, long offset, Object... args) { return 0; }
            @Override public Symbol findSymbolByName(String name, boolean withDependencies) { return null; }
            @Override public Symbol findClosestSymbolByAddress(long address, boolean fast) { return null; }
            @Override public int callEntry(Emulator<?> emulator, String... args) { return 0; }
            @Override public String getPath() { return "/libtiny.so"; }
            @Override public void registerSymbol(String symbolName, long address) {}
            @Override public int virtualMemoryAddressToFileOffset(long virtualAddress) { return -1; }
        };

        // C-3a: With explicit ghidra_image_base=0x100000 and address_space="auto", Ghidra VA 0x26bef4
        // must resolve to modBase + 0x16bef4 (0x4016bef4), NOT modBase + 0x26bef4!
        assertEquals(0x4016bef4L,
                UniversalHarness.resolveTargetAddressVaForTest(0x26bef4L, mod, "android", "auto", 0x100000L));
        // Small raw offset < 0x100000 still resolves cleanly as module offset
        assertEquals(0x40001234L,
                UniversalHarness.resolveTargetAddressVaForTest(0x1234L, mod, "android", "auto", 0x100000L));
        // Explicit address_space="offset" honors raw offset even >= 0x100000
        assertEquals(0x4026bef4L,
                UniversalHarness.resolveTargetAddressVaForTest(0x26bef4L, mod, "android", "offset", 0x100000L));
    }

    @Test
    void snippetSupportsNonPageAlignedBaseTpidrEl0CanaryAndExecutableMemoryWrites() {
        UniversalHarness harness = new UniversalHarness();
        try {
            // 1. Non-4KB instruction-aligned base_address (0x25b0c0) + default TPIDR_EL0 TLS stack canary
            //    + executable helper placed via memory_writes at 0x3000100:
            //    0x25b0c0: mrs x2, tpidr_el0          (0xd53bd042)
            //    0x25b0c4: ldr x3, [x2, #0x28]        (0xf9401443)  -- stack canary load must NOT fault!
            //    0x25b0c8: adrp x4, #0x1000           (0x90000008 -> 0xb0000004: page(0x25b0c8)+0x1000 = 0x25c000)
            //    0x25b0cc: ldr x4, [x4, #0x80]        (0xf9404084)  -- reads 0x25c080
            //    0x25b0d0: blr x1                     (0xd63f0020)  -- calls helper in memory_writes (RWX!)
            //    0x25b0d4: add x0, x0, x4             (0x8b040000)
            //    0x25b0d8: eor x5, x3, x3             (0xca030065)  -- canary check == 0
            //    0x25b0dc: add x0, x0, x5             (0x8b050000)
            //    0x25b0e0: ret                        (0xd65f03c0)
            // Helper at 0x3000100: mov x0, #0x20 (0xd2800400); ret (0xd65f03c0)
            JsonObject spec = new JsonObject();
            spec.addProperty("action", "snippet");
            spec.addProperty("arch", "arm64");
            spec.addProperty("base_address", "0x25b0c0");
            spec.addProperty("code_hex",
                    "f3031eaa" + "42d03bd5" + "431440f9" + "040000b0" + "844040f9"
                            + "20003fd6" + "0000048b" + "650003ca" + "0000058b" + "fe0313aa" + "c0035fd6");
            spec.add("pre_state", JsonParser.parseString("{\"registers\":{\"x1\":\"0x3000100\"}}"));
            spec.add("memory_writes", JsonParser.parseString(
                    "[{\"address\":\"0x25c080\",\"value_hex\":\"2200000000000000\"},"
                            + "{\"address\":\"0x3000100\",\"value_hex\":\"000480d2c0035fd6\"}]"));

            JsonObject resp = harness.execute(spec);
            assertTrue(resp.get("ok").getAsBoolean(), "Expected snippet ok=true, got: " + resp);
            assertEquals("0x25b0c0", resp.get("base_address").getAsString());
            assertEquals("0x42", resp.get("ret_hex").getAsString());

            // 2. Custom tpidr_el0 override in pre_state.registers works
            JsonObject customTls = new JsonObject();
            customTls.addProperty("action", "snippet");
            customTls.addProperty("arch", "arm64");
            customTls.addProperty("code_hex", "40d03bd5001440f9c0035fd6"); // mrs x0, tpidr_el0; ldr x0, [x0, #0x28]; ret
            customTls.add("pre_state", JsonParser.parseString(
                    "{\"registers\":{\"tpidr_el0\":\"0x2100000\"},"
                            + "\"memory_writes\":[{\"address\":\"0x2100028\",\"value_hex\":\"7856341200000000\"}]}"));
            JsonObject tlsResp = harness.execute(customTls);
            assertTrue(tlsResp.get("ok").getAsBoolean(), "Expected custom tpidr_el0 ok=true, got: " + tlsResp);
            assertEquals("0x12345678", tlsResp.get("ret_hex").getAsString());

            // 3. Non-instruction-aligned base_address (0x25b0c1) is still rejected as invalid_request
            JsonObject unaligned = new JsonObject();
            unaligned.addProperty("action", "snippet");
            unaligned.addProperty("arch", "arm64");
            unaligned.addProperty("base_address", "0x25b0c1");
            unaligned.addProperty("code_hex", "c0035fd6");
            JsonObject badResp = harness.execute(unaligned);
            assertFalse(badResp.get("ok").getAsBoolean());
            assertEquals("invalid_request", badResp.get("status").getAsString());
        } finally {
            harness.shutdown();
        }
    }
}
