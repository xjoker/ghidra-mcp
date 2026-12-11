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
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Single-concurrency Unix Domain Socket HTTP/1.1 worker server for isolated unidbg containers.
 *
 * <p>Uses Java 21 {@link ServerSocketChannel#open(java.net.ProtocolFamily)} with
 * {@link StandardProtocolFamily#UNIX} — zero native Netty dependencies required.
 */
public class UdsWorkerServer {

    private static final int DEFAULT_MAX_JOBS = 32;
    private static final int MAX_BODY_BYTES = 16 * 1024 * 1024;
    private static final int MAX_HEADER_BYTES = 64 * 1024;

    private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();

    private final Path socketPath;
    private final int maxJobsPerJvm;
    private final UniversalHarness harness;
    private final AtomicBoolean busy = new AtomicBoolean(false);
    private final AtomicBoolean shuttingDown = new AtomicBoolean(false);
    private final AtomicInteger jobsCompleted = new AtomicInteger(0);
    private final long startedAtEpochSec = Instant.now().getEpochSecond();
    private volatile ServerSocketChannel serverChannel;

    public UdsWorkerServer(Path socketPath, int maxJobsPerJvm) {
        this.socketPath = socketPath;
        this.maxJobsPerJvm = Math.max(1, maxJobsPerJvm);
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
            HttpRequest req = readHttpRequest(ch);
            if (req == null) {
                return;
            }

            if ("GET".equals(req.method) && "/health".equals(req.path)) {
                JsonObject health = new JsonObject();
                health.addProperty("status", "ok");
                health.addProperty("busy", busy.get());
                health.addProperty("jobs_completed", jobsCompleted.get());
                health.addProperty("max_jobs_per_jvm", maxJobsPerJvm);
                health.addProperty("uptime_seconds", Instant.now().getEpochSecond() - startedAtEpochSec);
                health.addProperty("socket", socketPath.toString());
                writeJsonResponse(ch, 200, "OK", health);
                return;
            }

            if ("POST".equals(req.method) && "/v1/jobs".equals(req.path)) {
                if (!busy.compareAndSet(false, true)) {
                    JsonObject busyResp = new JsonObject();
                    busyResp.addProperty("ok", false);
                    busyResp.addProperty("status", "busy");
                    busyResp.addProperty("error", "Worker concurrency limit reached (1 active job)");
                    writeJsonResponse(ch, 429, "Too Many Requests", busyResp);
                    return;
                }

                boolean shouldRecycle = false;
                try {
                    JsonObject spec = parseJsonBody(req.body);
                    if (spec == null) {
                        JsonObject bad = new JsonObject();
                        bad.addProperty("ok", false);
                        bad.addProperty("status", "invalid_request");
                        bad.addProperty("error", "Request body must be a valid JSON object");
                        writeJsonResponse(ch, 400, "Bad Request", bad);
                        return;
                    }

                    JsonObject result = harness.execute(spec);
                    writeJsonResponse(ch, 200, "OK", result);

                    int completed = jobsCompleted.incrementAndGet();
                    if (completed >= maxJobsPerJvm) {
                        shouldRecycle = true;
                    }
                } finally {
                    busy.set(false);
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
            notFound.addProperty("error", "Unsupported endpoint: " + req.method + " " + req.path);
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

    private static HttpRequest readHttpRequest(SocketChannel ch) throws IOException {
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
        ByteArrayOutputStream bodyBuf = new ByteArrayOutputStream();
        if (all.length > bodyStart) {
            bodyBuf.write(all, bodyStart, all.length - bodyStart);
        }

        String transferEncoding = headers.getOrDefault("transfer-encoding", "").toLowerCase(Locale.ROOT);
        if (transferEncoding.contains("chunked")) {
            byte[] decoded = readChunkedBody(ch, bodyBuf.toByteArray());
            return new HttpRequest(method, path, headers, decoded);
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
        return new HttpRequest(method, path, headers, bodyBytes);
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

    private static void writeJsonResponse(SocketChannel ch, int statusCode, String reason, JsonObject body)
            throws IOException {
        byte[] payload = GSON.toJson(body).getBytes(StandardCharsets.UTF_8);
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

    private record HttpRequest(String method, String path, Map<String, String> headers, byte[] body) {
    }
}
