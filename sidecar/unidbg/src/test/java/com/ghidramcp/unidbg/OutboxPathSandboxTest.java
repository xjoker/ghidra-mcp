package com.ghidramcp.unidbg;

import com.google.gson.JsonObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;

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
        } finally {
            harness.shutdown();
        }
    }
}
