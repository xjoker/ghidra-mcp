# unidbg-sidecar (Multi-Container Isolated Worker Pool)

Data-driven, zero-per-sample-Java unidbg emulation sidecar for `ghidra-mcp`.
Each worker runs in an isolated, network-less, read-only container and speaks HTTP/1.1 over a shared Unix Domain Socket (`/run/unidbg/<hostname>.sock`).

## Architecture

- **`UdsWorkerServer.java`**: Java 21 `ServerSocketChannel.open(StandardProtocolFamily.UNIX)` HTTP/1.1 server with strict concurrency = 1 (returns `429 Too Many Requests` when busy, `GET /health` always responds immediately). Exits cleanly after `MAX_JOBS_PER_JVM` (default `32`) so native heap is recycled.
- **`UniversalHarness.java`**: Data-driven Android (`.so`) and iOS (`Mach-O`) runner supporting `unpack`, `call`, `batch_oracle`, `dump`, and `trace`. Uses `DynarmicFactory` for fast pure compute and `Unicorn2Factory` for instruction-bounded / traced execution (or automatic fallback). Enforces a watchdog timer (`emu_stop()` + `Runtime.halt(70)` after grace period), computes `.init_array` / `JNI_OnLoad` dirty memory diffs and printable UTF-8 strings, and writes dumps to `/outbox`.
- **`RuleJni.java`**: Declarative `AbstractJni` bridge supporting `const`, `profile_var`, `apk_field`, `byte_array`, and `null` rules, tolerant typed `auto_stub` fallback, and `missing_jni[]` / `auto_stubbed_calls[]` telemetry.
- **`supervisor.py`**: PID-1 supervisor launching the JVM with bounded heap/direct memory and AppCDS (`app.jsa`), cleaning stale sockets and `/tmp/*` on crash/SIGSEGV (exit 139), and automatically restarting cleanly.

## Quick Start & Scaling

Build and launch a pool of 12 isolated worker containers:

```bash
docker compose -f docker-compose.unidbg.yml build
docker compose -f docker-compose.unidbg.yml up -d --scale unidbg-worker=12
```

Mount the shared `unidbg_ipc` volume at `/run/unidbg` (and `/files:ro`, `/outbox:rw`) in your `ghidra-mcp` container, then enable the optional plugin:

```bash
GHIDRA_MCP_UNIDBG_ENABLED=true
GHIDRA_MCP_UNIDBG_SOCKET_DIR=/run/unidbg
GHIDRA_MCP_UNIDBG_FILES_MOUNT=/files
GHIDRA_MCP_UNIDBG_OUTBOX=/outbox
```

## Security Hardening

Every worker container runs with:
- `network_mode: none` (zero egress/ingress network stack)
- `read_only: true` root filesystem + `tmpfs /tmp:size=256m,noexec,nosuid`
- `cap_drop: [ALL]` + `security_opt: [no-new-privileges:true]` + non-root user (`uid 10001`)
- Hard limits: `mem_limit: 2g`, `memswap_limit: 2g`, `cpus: 1.5`, `pids_limit: 64`
- Read-only `/files:ro` binary mount; writable `/outbox` for dumps only

## UDS HTTP API

### `GET /health`

```json
{
  "status": "ok",
  "busy": false,
  "jobs_completed": 4,
  "max_jobs_per_jvm": 32,
  "uptime_seconds": 128,
  "socket": "/run/unidbg/a1b2c3d4e5f6.sock"
}
```

### `POST /v1/jobs` — Declarative JSON Spec & Rule Examples

```json
{
  "target": "/files/libnative.so",
  "arch": "arm64",
  "platform": "android",
  "profile": "pixel7_a13",
  "apk_path": "/files/app.apk",
  "action": "call",
  "entry": "com/example/Signer->sign(Ljava/lang/String;)Ljava/lang/String;",
  "args": ["payload-123"],
  "auto_stub": true,
  "limits": {
    "timeout_ms": 15000,
    "max_insns": 0,
    "max_dump_mb": 32
  },
  "outbox_dir": "/outbox",
  "rules": {
    "android/provider/Settings$Secure->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;": {
      "kind": "profile_var",
      "key": "android_id"
    },
    "android/content/Context->getPackageName()Ljava/lang/String;": {
      "kind": "apk_field",
      "field": "package_name"
    },
    "com/example/Config->isDebug()Z": false,
    "com/example/Crypto->getSalt()[B": {
      "kind": "byte_array",
      "hex": "deadbeef01020304"
    }
  }
}
```
