package com.ghidramcp.unidbg;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Single-concurrency Unix Domain Socket HTTP/1.1 worker server for isolated unidbg containers.
 *
 * <p>Uses Java 21 {@link ServerSocketChannel#open(java.net.ProtocolFamily)} with
 * {@link StandardProtocolFamily#UNIX} — zero native Netty dependencies required.
 */
public class UdsWorkerServer {

    private static final int DEFAULT_MAX_JOBS = 16;
    private static final long DEFAULT_MAX_RSS_MB = 2560L;
    private static final int MAX_BODY_BYTES = 16 * 1024 * 1024;
    private static final int MAX_HEADER_BYTES = 64 * 1024;
    private static final long DEFAULT_TIMEOUT_MS = 25_000L;
    private static final long MAX_TIMEOUT_MS = 120_000L;
    private static final long JOIN_GRACE_MS = 1_500L;
    /** Must mirror UniversalHarness.HALT_GRACE_MS (inner emu_stop -> Runtime.halt grace per backend attempt). */
    private static final long HARNESS_HALT_GRACE_MS = 2_500L;
    private static final int HALT_EXIT_CODE = 70;

    private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();
    private static final Gson HEALTH_GSON = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();

    private final Path socketPath;
    private final int maxJobsPerJvm;
    private final long maxRssMb;
    private final UniversalHarness harness;
    private final AtomicBoolean busy = new AtomicBoolean(false);
    private final AtomicBoolean shuttingDown = new AtomicBoolean(false);
    private final AtomicInteger jobsCompleted = new AtomicInteger(0);
    private final AtomicLong jobSeq = new AtomicLong(0);
    private final long startedAtEpochSec = Instant.now().getEpochSecond();
    private volatile ServerSocketChannel serverChannel;

    public UdsWorkerServer(Path socketPath, int maxJobsPerJvm) {
        this(socketPath, maxJobsPerJvm, parseEnvLong("UNIDBG_MAX_RSS_MB", DEFAULT_MAX_RSS_MB));
    }

    public UdsWorkerServer(Path socketPath, int maxJobsPerJvm, long maxRssMb) {
        this.socketPath = socketPath;
        this.maxJobsPerJvm = Math.max(1, maxJobsPerJvm);
        this.maxRssMb = Math.max(0L, maxRssMb);
        this.harness = new UniversalHarness();
    }

    public static void main(String[] args) throws Exception {
        // Support AppCDS training run during Docker image build
        for (String arg : args) {
            if ("--dry-run-cds".equals(arg)) {
                UniversalHarness warm = new UniversalHarness();
                warm.shutdown();
                GSON.toJson(new JsonObject());
                return;
            }
        }

        Path socketPath = resolveSocketPath();
        int maxJobs = parseEnvInt("MAX_JOBS_PER_JVM", DEFAULT_MAX_JOBS);

        UdsWorkerServer server = new UdsWorkerServer(socketPath, maxJobs);
        Runtime.getRuntime().addShutdownHook(new Thread(server::stop, "uds-shutdown-hook"));
        server.start();
    }

    private static Path resolveSocketPath() {
        String explicit = System.getenv("UNIDBG_SOCKET_PATH");
        if (explicit != null && !explicit.isBlank()) {
            return Paths.get(explicit.trim());
        }
        String hostname = System.getenv("HOSTNAME");
        if (hostname == null || hostname.isBlank()) {
            try {
                hostname = InetAddress.getLocalHost().getHostName();
            } catch (Exception ignored) {
                hostname = "worker";
            }
        }
        return Paths.get("/ipc", hostname + ".sock");
    }

    private static int parseEnvInt(String key, int defaultValue) {
        String raw = System.getenv(key);
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException ignored) {
            return defaultValue;
        }
    }

    private static long parseEnvLong(String key, long defaultValue) {
        String raw = System.getenv(key);
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        try {
            return Long.parseLong(raw.trim());
        } catch (NumberFormatException ignored) {
            return defaultValue;
        }
    }

    /** Returns current Linux process VmRSS in MiB from /proc/self/status, or -1 if unavailable. */
    static long readProcessRssMb() {
        Path procStatus = Paths.get("/proc/self/status");
        if (!Files.isReadable(procStatus)) {
            return -1L;
        }
        try {
            for (String line : Files.readAllLines(procStatus, StandardCharsets.UTF_8)) {
                if (line.startsWith("VmRSS:")) {
                    String[] parts = line.substring(6).trim().split("\\s+");
                    if (parts.length >= 1) {
                        return Long.parseLong(parts[0]) / 1024L;
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return -1L;
    }

    public void start() throws IOException {
        Path parent = socketPath.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.deleteIfExists(socketPath);

        UnixDomainSocketAddress address = UnixDomainSocketAddress.of(socketPath);
        ServerSocketChannel server = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
        server.bind(address);
        this.serverChannel = server;

        System.out.printf(
                "[unidbg-worker] listening on unix://%s (max_jobs=%d, pid=%d)%n",
                socketPath, maxJobsPerJvm, ProcessHandle.current().pid()
        );
        System.out.flush();

        try {
            while (!shuttingDown.get()) {
                SocketChannel client;
                try {
                    client = server.accept();
                } catch (IOException e) {
                    if (shuttingDown.get()) {
                        break;
                    }
                    throw e;
                }
                Thread.ofVirtual().start(() -> handleConnection(client));
            }
        } finally {
            stop();
        }
    }

    public void stop() {
        if (!shuttingDown.compareAndSet(false, true)) {
            return;
        }
        try {
            if (serverChannel != null) {
                serverChannel.close();
            }
        } catch (IOException ignored) {
        }
        harness.shutdown();
        try {
            Files.deleteIfExists(socketPath);
        } catch (IOException ignored) {
        }
    }

    private void handleConnection(SocketChannel client) {
        try (SocketChannel ch = client) {
            HttpHead head = readHttpHeaders(ch);
            if (head == null) {
                return;
            }

            if ("GET".equals(head.method) && "/health".equals(head.path)) {
                JsonObject health = buildHealthResponse();
                writeJsonResponse(ch, 200, "OK", health, HEALTH_GSON);
                return;
            }

            if ("POST".equals(head.method) && "/v1/jobs".equals(head.path)) {
                // Enforce single-job busy guard BEFORE reading or parsing large request bodies
                if (!busy.compareAndSet(false, true)) {
                    JsonObject busyResp = new JsonObject();
                    busyResp.addProperty("ok", false);
                    busyResp.addProperty("status", "busy");
                    busyResp.addProperty("error", "Worker concurrency limit reached (1 active job)");
                    writeJsonResponse(ch, 429, "Too Many Requests", busyResp);
                    return;
                }

                boolean shouldRecycle = false;
                boolean stuckTimeout = false;
                try {
                    byte[] body = readHttpBody(ch, head);
                    JsonObject spec = parseJsonBody(body);
                    if (spec == null) {
                        JsonObject bad = new JsonObject();
                        bad.addProperty("ok", false);
                        bad.addProperty("status", "invalid_request");
                        bad.addProperty("error", "Request body must be a valid JSON object");
                        writeJsonResponse(ch, 400, "Bad Request", bad);
                        return;
                    }

                    long timeoutMs = extractTimeoutMs(spec);
                    long joinDeadlineMs = computeJoinDeadlineMs(spec, timeoutMs);
                    CompletableFuture<JsonObject> execFuture = new CompletableFuture<>();
                    long seq = jobSeq.incrementAndGet();
                    Thread workerThread = Thread.ofPlatform()
                            .name("unidbg-job-" + seq)
                            .daemon(true)
                            .start(() -> {
                                try {
                                    execFuture.complete(harness.execute(spec));
                                } catch (Throwable t) {
                                    execFuture.completeExceptionally(t);
                                }
                            });

                    JsonObject result;
                    try {
                        result = execFuture.get(joinDeadlineMs, TimeUnit.MILLISECONDS);
                    } catch (TimeoutException te) {
                        stuckTimeout = true;
                        workerThread.interrupt();
                        JsonObject timeoutResp = new JsonObject();
                        timeoutResp.addProperty("ok", false);
                        timeoutResp.addProperty("status", "timeout");
                        timeoutResp.addProperty("error", "execution_timeout");
                        writeJsonResponse(ch, 200, "OK", timeoutResp);
                        // Ensure JVM halts shortly after flushing response if native JIT stays hung
                        Thread.ofPlatform().name("unidbg-timeout-halt").daemon(true).start(() -> {
                            try {
                                Thread.sleep(1_200L);
                            } catch (InterruptedException ignored) {
                            }
                            if (!execFuture.isDone()) {
                                Runtime.getRuntime().halt(HALT_EXIT_CODE);
                            }
                        });
                        return;
                    } catch (ExecutionException ee) {
                        Throwable cause = ee.getCause() != null ? ee.getCause() : ee;
                        result = new JsonObject();
                        result.addProperty("ok", false);
                        if (cause instanceof IllegalStateException) {
                            result.addProperty("status", "infra_fault");
                            result.addProperty("infra_fault", true);
                        } else {
                            result.addProperty("status", "sample_fault");
                        }
                        result.addProperty("error", cause.getClass().getSimpleName()
                                + (cause.getMessage() != null ? ": " + cause.getMessage() : ""));
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        result = new JsonObject();
                        result.addProperty("ok", false);
                        result.addProperty("status", "timeout");
                        result.addProperty("error", "execution_interrupted");
                    }

                    writeJsonResponse(ch, 200, "OK", result);

                    int completed = jobsCompleted.incrementAndGet();
                    long rssMb = readProcessRssMb();
                    if (completed >= maxJobsPerJvm || (maxRssMb > 0L && rssMb >= maxRssMb)) {
                        shouldRecycle = true;
                        if (maxRssMb > 0L && rssMb >= maxRssMb) {
                            System.out.printf(
                                    "[unidbg-worker] VmRSS=%d MiB >= UNIDBG_MAX_RSS_MB=%d; scheduling clean native heap recycle%n",
                                    rssMb, maxRssMb
                            );
                            System.out.flush();
                        }
                    }
                } finally {
                    if (!stuckTimeout) {
                        busy.set(false);
                    }
                }

                if (shouldRecycle) {
                    System.out.printf(
                            "[unidbg-worker] reached MAX_JOBS_PER_JVM=%d; exiting cleanly for native heap recycle%n",
                            maxJobsPerJvm
                    );
                    System.out.flush();
                    stop();
                    System.exit(0);
                }
                return;
            }

            JsonObject notFound = new JsonObject();
            notFound.addProperty("ok", false);
            notFound.addProperty("status", "not_found");
            notFound.addProperty("error", "Unsupported endpoint: " + head.method + " " + head.path);
            writeJsonResponse(ch, 404, "Not Found", notFound);

        } catch (IllegalArgumentException e) {
            try {
                JsonObject bad = new JsonObject();
                bad.addProperty("ok", false);
                bad.addProperty("status", "invalid_request");
                bad.addProperty("error", e.getMessage());
                writeJsonResponse(client, 400, "Bad Request", bad);
            } catch (IOException ignored) {
            }
        } catch (IOException ignored) {
        }
    }

    /**
     * Outer watchdog deadline. The harness may run up to two backend attempts (dynarmic, then an automatic
     * unicorn2 retry under backend="auto"), each with its own full timeout_ms watchdog plus inner halt grace.
     * The outer join must outlast all of that, otherwise a legitimate fallback is killed by a premature halt(70).
     */
    static long computeJoinDeadlineMs(JsonObject spec, long timeoutMs) {
        int attempts = mayAutoFallback(spec) ? 2 : 1;
        return attempts * (timeoutMs + HARNESS_HALT_GRACE_MS) + JOIN_GRACE_MS;
    }

    private static boolean mayAutoFallback(JsonObject spec) {
        if (spec == null) {
            return true;
        }
        String backend = "auto";
        try {
            if (spec.has("backend") && !spec.get("backend").isJsonNull()) {
                backend = spec.get("backend").getAsString().trim().toLowerCase(Locale.ROOT);
            }
        } catch (Exception ignored) {
            backend = "auto";
        }
        // Conservative: any "auto" request may fall back; over-estimating only delays the outer backstop,
        // while the inner per-attempt watchdog still enforces timeout_ms.
        return "auto".equals(backend) || backend.isEmpty();
    }

    private static long extractTimeoutMs(JsonObject spec) {
        long timeoutMs = DEFAULT_TIMEOUT_MS;
        if (spec != null && spec.has("limits") && spec.get("limits").isJsonObject()) {
            JsonObject limits = spec.getAsJsonObject("limits");
            if (limits.has("timeout_ms") && !limits.get("timeout_ms").isJsonNull()) {
                try {
                    timeoutMs = limits.get("timeout_ms").getAsLong();
                } catch (Exception ignored) {
                    try {
                        // Mirror the harness, which also accepts hex / string literals for limits
                        String raw = limits.get("timeout_ms").getAsString().trim();
                        timeoutMs = (raw.startsWith("0x") || raw.startsWith("0X"))
                                ? Long.parseUnsignedLong(raw.substring(2), 16)
                                : Long.parseLong(raw);
                    } catch (Exception ignored2) {
                        timeoutMs = DEFAULT_TIMEOUT_MS;
                    }
                }
            }
        }
        return Math.max(500L, Math.min(MAX_TIMEOUT_MS, timeoutMs));
    }

    private static JsonObject parseJsonBody(byte[] body) {
        if (body == null || body.length == 0) {
            return null;
        }
        try {
            var el = JsonParser.parseString(new String(body, StandardCharsets.UTF_8));
            return el.isJsonObject() ? el.getAsJsonObject() : null;
        } catch (JsonParseException e) {
            return null;
        }
    }

    private static HttpHead readHttpHeaders(SocketChannel ch) throws IOException {
        ByteArrayOutputStream raw = new ByteArrayOutputStream();
        ByteBuffer buf = ByteBuffer.allocate(8192);
        int headerEnd = -1;

        while (headerEnd < 0) {
            buf.clear();
            int n = ch.read(buf);
            if (n < 0) {
                return null;
            }
            if (n == 0) {
                continue;
            }
            raw.write(buf.array(), 0, n);
            if (raw.size() > MAX_HEADER_BYTES && headerEnd < 0) {
                headerEnd = findHeaderEnd(raw.toByteArray());
                if (headerEnd < 0) {
                    throw new IllegalArgumentException("HTTP headers exceed limit");
                }
            } else {
                headerEnd = findHeaderEnd(raw.toByteArray());
            }
        }

        byte[] all = raw.toByteArray();
        String headerText = new String(all, 0, headerEnd, StandardCharsets.ISO_8859_1);
        String[] lines = headerText.split("\r\n");
        if (lines.length == 0) {
            return null;
        }
        String[] requestLine = lines[0].split(" ");
        if (requestLine.length < 2) {
            throw new IllegalArgumentException("Malformed HTTP request line");
        }
        String method = requestLine[0].trim().toUpperCase(Locale.ROOT);
        String rawPath = requestLine[1].trim();
        int qIdx = rawPath.indexOf('?');
        String path = qIdx >= 0 ? rawPath.substring(0, qIdx) : rawPath;

        Map<String, String> headers = new HashMap<>();
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon > 0) {
                headers.put(
                        lines[i].substring(0, colon).trim().toLowerCase(Locale.ROOT),
                        lines[i].substring(colon + 1).trim()
                );
            }
        }

        int bodyStart = headerEnd + 4;
        byte[] initialBody;
        if (all.length > bodyStart) {
            initialBody = new byte[all.length - bodyStart];
            System.arraycopy(all, bodyStart, initialBody, 0, initialBody.length);
        } else {
            initialBody = new byte[0];
        }
        return new HttpHead(method, path, headers, initialBody);
    }

    private static byte[] readHttpBody(SocketChannel ch, HttpHead head) throws IOException {
        Map<String, String> headers = head.headers;
        ByteArrayOutputStream bodyBuf = new ByteArrayOutputStream();
        if (head.initialBody.length > 0) {
            bodyBuf.write(head.initialBody);
        }

        String transferEncoding = headers.getOrDefault("transfer-encoding", "").toLowerCase(Locale.ROOT);
        if (transferEncoding.contains("chunked")) {
            return readChunkedBody(ch, bodyBuf.toByteArray());
        }

        int contentLength = 0;
        if (headers.containsKey("content-length")) {
            try {
                contentLength = Integer.parseInt(headers.get("content-length"));
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Invalid Content-Length header");
            }
        }
        if (contentLength < 0 || contentLength > MAX_BODY_BYTES) {
            throw new IllegalArgumentException("Content-Length out of allowed bounds");
        }

        ByteBuffer buf = ByteBuffer.allocate(8192);
        while (bodyBuf.size() < contentLength) {
            buf.clear();
            int n = ch.read(buf);
            if (n < 0) {
                break;
            }
            if (n > 0) {
                int remaining = contentLength - bodyBuf.size();
                bodyBuf.write(buf.array(), 0, Math.min(n, remaining));
            }
        }

        byte[] bodyBytes = bodyBuf.toByteArray();
        if (bodyBytes.length > contentLength) {
            byte[] trimmed = new byte[contentLength];
            System.arraycopy(bodyBytes, 0, trimmed, 0, contentLength);
            bodyBytes = trimmed;
        }
        return bodyBytes;
    }

    private static byte[] readChunkedBody(SocketChannel ch, byte[] initial) throws IOException {
        ByteArrayOutputStream stream = new ByteArrayOutputStream();
        stream.write(initial);
        ByteBuffer buf = ByteBuffer.allocate(8192);
        ByteArrayOutputStream decoded = new ByteArrayOutputStream();
        int cursor = 0;

        while (true) {
            byte[] data = stream.toByteArray();
            int lineEnd = findCrlf(data, cursor);
            while (lineEnd < 0) {
                buf.clear();
                int n = ch.read(buf);
                if (n < 0) {
                    return decoded.toByteArray();
                }
                if (n > 0) {
                    stream.write(buf.array(), 0, n);
                    if (stream.size() > MAX_BODY_BYTES) {
                        throw new IllegalArgumentException("Chunked body exceeds limit");
                    }
                    data = stream.toByteArray();
                    lineEnd = findCrlf(data, cursor);
                }
            }
            String sizeHex = new String(data, cursor, lineEnd - cursor, StandardCharsets.ISO_8859_1).trim();
            int semi = sizeHex.indexOf(';');
            if (semi >= 0) {
                sizeHex = sizeHex.substring(0, semi).trim();
            }
            int chunkSize = Integer.parseInt(sizeHex, 16);
            cursor = lineEnd + 2;
            if (chunkSize == 0) {
                return decoded.toByteArray();
            }
            while (stream.size() < cursor + chunkSize + 2) {
                buf.clear();
                int n = ch.read(buf);
                if (n < 0) {
                    break;
                }
                if (n > 0) {
                    stream.write(buf.array(), 0, n);
                    if (stream.size() > MAX_BODY_BYTES) {
                        throw new IllegalArgumentException("Chunked body exceeds limit");
                    }
                }
            }
            data = stream.toByteArray();
            decoded.write(data, cursor, Math.min(chunkSize, data.length - cursor));
            cursor += chunkSize + 2;
        }
    }

    private static int findHeaderEnd(byte[] data) {
        for (int i = 0; i + 3 < data.length; i++) {
            if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n') {
                return i;
            }
        }
        return -1;
    }

    private static int findCrlf(byte[] data, int start) {
        for (int i = start; i + 1 < data.length; i++) {
            if (data[i] == '\r' && data[i + 1] == '\n') {
                return i;
            }
        }
        return -1;
    }

    JsonObject buildHealthResponse() {
        JsonObject health = new JsonObject();
        health.addProperty("status", "ok");
        health.addProperty("busy", busy.get());
        health.addProperty("jobs_completed", jobsCompleted.get());
        health.addProperty("max_jobs_per_jvm", maxJobsPerJvm);
        long rssMb = readProcessRssMb();
        if (rssMb >= 0L) {
            health.addProperty("rss_mb", rssMb);
        }
        health.addProperty("max_rss_mb", maxRssMb);
        health.addProperty("uptime_seconds", Instant.now().getEpochSecond() - startedAtEpochSec);
        health.addProperty("socket", socketPath.toString());
        UniversalHarness.attachFilesMountHealth(health);
        return health;
    }

    private static void writeJsonResponse(SocketChannel ch, int statusCode, String reason, JsonObject body)
            throws IOException {
        writeJsonResponse(ch, statusCode, reason, body, GSON);
    }

    private static void writeJsonResponse(SocketChannel ch, int statusCode, String reason, JsonObject body, Gson gson)
            throws IOException {
        byte[] payload = gson.toJson(body).getBytes(StandardCharsets.UTF_8);
        String headers = "HTTP/1.1 " + statusCode + " " + reason + "\r\n"
                + "Content-Type: application/json; charset=utf-8\r\n"
                + "Content-Length: " + payload.length + "\r\n"
                + "Connection: close\r\n"
                + "\r\n";
        byte[] headerBytes = headers.getBytes(StandardCharsets.ISO_8859_1);
        ByteBuffer out = ByteBuffer.allocate(headerBytes.length + payload.length);
        out.put(headerBytes);
        out.put(payload);
        out.flip();
        while (out.hasRemaining()) {
            ch.write(out);
        }
    }

    private record HttpHead(String method, String path, Map<String, String> headers, byte[] initialBody) {
    }
}
