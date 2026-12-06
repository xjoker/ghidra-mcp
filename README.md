# Ghidra MCP

[简体中文](README.zh-CN.md)

A single-process MCP server for headless reverse engineering. One Python process starts the JVM through PyGhidra, manages persistent Ghidra projects, and exposes 58 task-oriented tools to AI clients.

> The security baseline is Ghidra 12.2 or later. The service runs only as a Streamable HTTP server (there is no stdio mode) and requires a Bearer token; `http://` is accepted only for `localhost` and loopback IPs, while deployments beyond the local host must use HTTPS through a trusted reverse proxy.

## Project status

The project source is licensed under Apache License 2.0. Ghidra, PyGhidra, the MCP SDK, and other third-party components remain under their respective licenses.

This service is intended for controlled headless analysis, not as a multi-tenant sandbox. Ghidra parses untrusted binaries, and an HTTP token holder can invoke analysis and mutation tools. Use an isolated container, a dedicated persistent volume (optionally a read-only input mount), and minimal network access.

## Container image

The repository contains a GitHub Actions workflow that builds `linux/amd64` with `--no-cache` after every push to `main`, publishes versioned and `latest` tags to GHCR, pulls the published digest, and verifies `/health` against the source version and commit.

Once the GHCR package has been published and its visibility is set to public, pull it without authentication:

```bash
docker pull ghcr.io/xjoker/ghidra-mcp:latest
```

GHCR creates new container packages as private by default. A successful workflow alone does not prove anonymous availability; verify it with an unauthenticated pull.

Run the image with persistent projects. Add `-v /absolute/path/to/binaries:/data/input:ro` only if you want to pre-place binaries instead of uploading them:

```bash
docker volume create ghidra-mcp-projects
(
read -rsp 'Ghidra MCP token: ' GHIDRA_MCP_AUTH_TOKEN && echo
export GHIDRA_MCP_AUTH_TOKEN
docker run -d --name ghidra-mcp \
  --platform linux/amd64 \
  -p 127.0.0.1:8765:8765 \
  -e GHIDRA_MCP_PUBLIC_URL=http://127.0.0.1:8765 \
  -e GHIDRA_MCP_AUTH_TOKEN \
  -v ghidra-mcp-projects:/data/projects \
  ghcr.io/xjoker/ghidra-mcp:latest
)
```

The hidden prompt keeps the token value out of shell history. Anyone with Docker daemon access can still inspect container environment variables; restrict daemon access accordingly.

Connect to `http://127.0.0.1:8765/mcp` with `Authorization: Bearer <token>`. The public health endpoint is `http://127.0.0.1:8765/health`.

To build from source, replace `<VERSION>` with the value in the root `VERSION` file:

```bash
docker buildx build \
  --platform linux/amd64 \
  --no-cache \
  --load \
  --build-arg GIT_COMMIT=<full Git commit> \
  --build-arg VERSION=<VERSION> \
  -t ghidra-mcp:<VERSION> .
```

Field names and configuration locations vary by client: configure the `/mcp` URL and the Bearer authorization header. This project does not expose Ghidra GUI automation.

## File transfer

File bytes never travel through MCP. The client asks an MCP tool for a short-lived ticket, then moves the file over plain HTTP with `curl`. Tickets are not the MCP token, and the MCP token is not accepted on `/files/*`.

```bash
# 1. MCP: file_upload_create(filename="app.bin", size_bytes=1234, sha256="<hex>")
#    returns file_id, url, headers and an example command, for instance:
curl -fsS -T ./app.bin -H 'Authorization: Bearer <ticket>' https://mcp.example/files/<file_id>
# 2. MCP: program_open(file_id="<file_id>")
# 3. Download: file_download_create(file_id) returns a GET ticket; then
curl -fsS -OJ -H 'Authorization: Bearer <ticket>' https://mcp.example/files/<file_id>
```

Tickets last `GHIDRA_MCP_TRANSFER_TTL_SECONDS` (default 900), can be retried until they expire, and an upload slot can be filled once (a second upload returns 409). Uploads are capped by `GHIDRA_MCP_MAX_UPLOAD_BYTES`, verified against the declared size and SHA-256, and published atomically. Files live in `files/` under the storage root, so they persist with the projects volume. Stored files keep their sanitized original name (`files/<file_id>/data/<name>`), so Ghidra projects get meaningful names; `file_list` enumerates completed files. There is no automatic cleanup; use `file_delete` (refused while a session is open on the file).

## Improving output, patching and export

| Tool | Purpose |
| --- | --- |
| `function_signature_set` | Apply a C prototype such as `int checkPin(NSString *pin)`; renames the function when the name differs. Unknown type names are rejected by name. |
| `variable_update` | Rename or retype a variable by the name the decompiler shows (`local_18`, `param_1`, `uVar3`). |
| `data_type_define` | Parse C `struct`, `union`, `enum`, `typedef` and function typedef declarations into a category (default `/mcp`); same-name types are replaced. |
| `equate_set` | Name a constant operand (`kSecAttrAccessible...`, errno, ioctl codes). |
| `memory_patch` | Overwrite bytes (`bytes_hex`) or assemble instructions (`assembly`, e.g. `mov w0,#0; ret`), then re-disassemble. Destructive; the result returns `old_bytes` so the patch can be undone. |
| `program_export` | Export `c`, `header`, or the original `binary` with patches applied (`<name>.patched.<ext>`) into file storage; fetch it with `file_download_create`. C export decompiles every function and can be slow; `timeout_seconds` bounds it. |

Every write runs in one Ghidra transaction, is saved, and reports the old and new values.

## IPA import

Upload a decrypted `.ipa` with the normal file transfer flow, then:

| Tool | Purpose |
| --- | --- |
| `ipa_inspect` | Read-only, no Ghidra. Returns app configuration (bundle id, version, minimum OS, URL schemes, queried schemes, ATS, background modes, usage descriptions, entitlements and associated domains from the code signature and `embedded.mobileprovision`) and every Mach-O in the bundle (main executable, frameworks, dylibs, app extensions, watch app) with architectures and per-architecture FairPlay encryption. A top-level `encrypted` flag and warning appear when any component is still encrypted. |
| `ipa_extract` | Copy up to 32 members (paths from `ipa_inspect`) into file storage as new `extracted` files. Each `file_id` works with `program_open` (plus `fat_arch`), `file_download_create` and `file_delete`. |
| `dyld_cache_images` | Read-only apart from linking, no Ghidra. Given an uploaded `dyld_shared_cache_*` base file and optionally its subcache `file_id`s (`subcache_file_ids`), links each subcache beside the base under its original name (idempotent; the name and header UUID must match an entry in the base header), then returns the cache header (arch, platform, OS version, uuid, expected and missing subcaches) plus a paged, `contains`-filterable image list (install path and address). |

`program_open` on the `.ipa` itself fails fast and names the main executable. Members larger than `GHIDRA_MCP_MAX_UPLOAD_BYTES` are refused, as are archives with more than 200,000 entries.

## iOS and Mach-O analysis

`macho_info` summarizes a Mach-O program (CPU type and subtype, platform and minimum OS, dylibs, rpaths, UUID, code-signature entitlements, and whether the binary is still FairPlay-encrypted, `cryptid != 0`). `objc_classes` lists Objective-C classes, protocols and categories with selectors and implementation addresses (on dyld cache images it lists only the image's own classes unless `include_added_components` is set). `objc_xrefs` finds the code that sends a selector, through `__objc_selrefs` and arm64 `objc_msgSend$<selector>` stubs, and the classes and categories that implement it. `swift_types` lists Swift classes, structs, enums, protocols and conformances from Ghidra's Swift metadata parser, with fields, vtable methods and overrides; Ghidra keys types by name, so same-named types from different modules collapse into one. `swift_demangle` demangles a batch of mangled names. `imports_exports_list` pages external libraries, imported symbols and export entry points. `program_info` also reports source languages, whether the Swift demangler is available (`swift_demangler_available`), the Ghidra version that created the project, and `reanalysis_recommended` for projects created before 12.2.

`program_open` accepts optional `language_id`, `compiler_spec_id` and `loader` overrides. A universal (fat) Mach-O must be opened with `fat_arch` (for example `arm64`, `arm64e`, `x86_64`; chosen by CPU subtype); without it the call fails and lists the available slices. Each slice and each override combination gets its own project.

System frameworks (UIKit, Security, libobjc, ...) exist only inside `dyld_shared_cache`. Upload the base file and every subcache listed by `dyld_cache_images` (about 2-5 GB in total; each file is a separate `file_upload_create` ticket), pass the subcache `file_id`s to `dyld_cache_images` until `ready` is true, then `program_open(file_id=<base>, dyld_image="/System/Library/Frameworks/Security.framework/Security")`. The image is imported through Ghidra 12.2's `DyldCacheExtractLoader` with libobjc, constant data, read-only data and text stubs added for better analysis; the project is named `<cache>@<image>`. `dyld_image` is exclusive with `fat_arch`, and a missing subcache or unknown image fails before Ghidra starts. A cache base inside `GHIDRA_MCP_INPUT_ROOT` works with `binary_path` when its subcaches sit beside it.

The image ships the native `swift-demangle` from the pinned Swift 6.4.3 toolchain (about 12 MB: the binary plus `libswiftCore.so`) and sets `GHIDRA_SWIFT_DEMANGLER`, so Ghidra 12.2 demangles Swift symbols during analysis. Outside the image, set `GHIDRA_SWIFT_DEMANGLER` to a `swift-demangle` path; without it Swift names stay mangled and `swift_demangle` reports the missing variable.

## Asynchronous analysis workflow

`program_open(file_id | binary_path, analyze=true)` first creates and persists the base project without analysis, then quickly returns a `program_id`, an `analysis_job_id`, and `queued` status. Poll `analysis_status(analysis_job_id)` until it reaches `completed`, `failed`, `cancelled`, or `interrupted`. Opening with `analyze=false` returns only the program fields; call `analysis_start(program_id)` later when analysis is needed. `analysis_profile` (`fast` by default, or `full`) selects what runs; see "Large apps" below. `analysis_status` also reports live `progress` (current analyzer message, progress, maximum, elapsed seconds) while a job runs.

A client timeout or disconnect does not stop analysis. The persisted `analysis_status` result is the source of truth. `analysis_cancel` is cooperative: queued work is cancelled immediately, while running work first enters `cancelling` and reaches a terminal state after the Ghidra monitor responds. Analysis blocks only the program it analyzes: tools on that program fail fast with `program_busy` (naming the `analysis_job_id`) instead of silently waiting for a client timeout, while tools on every other program keep running; `analysis_status`, `analysis_cancel`, and `/health` always remain available.

An active analysis prevents the corresponding program from closing. Call `analysis_cancel`, wait for a terminal status, then call `program_close`. Streamable HTTP currently uses a single-token, single-tenant model, so connections authenticated with the same token share analysis jobs and status.

## Large apps

Big iOS apps take a long time to analyze, so the server avoids both waiting and repeating work.

- **Fast profile (default).** `program_open(..., analysis_profile="fast")` and `analysis_start(program_id, profile="fast")` run Ghidra's default analyzers minus `Objective-C Message Analyzer`, which measured 71% of the time on a 21.8 MB Swift/ObjC app (1768 of 2474 s; 594 s without it). `profile="full"` runs everything. `analyzers={"<exact name>": false}` toggles single analyzers (unknown names are an error with close matches; `analyzers_list` shows names, state and descriptions). The profile table lives in `src/ghidra_mcp/analyzers.py`, and the profile a program was analyzed with is persisted and shown by `program_info`.
- **On-demand Objective-C messages.** In a fast-analyzed program, `decompile_function` first runs the Objective-C Message Analyzer on that one function (once per function, inside a transaction, persisted) so `objc_msgSend` calls decompile as `Class::selector`. The result carries `objc_messages_resolved`. `analyzer_run(program_id, analyzer, addresses)` does the same for up to 500 functions, or for the whole program as an analysis job when `addresses` is omitted.
- **Parallelism.** Tools run on a pool of `GHIDRA_MCP_TOOL_WORKERS` threads (default 4), analysis jobs on their own pool of `GHIDRA_MCP_ANALYSIS_WORKERS` (default 2; extra jobs stay `queued`). Calls on one program run one at a time, in order; different programs run in parallel. The AI can keep working on program B while program A analyzes.
- **No repeated analysis.** A project is keyed by the SHA-256 of the bytes plus import options (`fat_arch`, `dyld_image`, language, compiler, loader), not by path. Uploading the same bytes again, or re-extracting them from an IPA, reuses the existing project and its analysis: `program_open` returns `already_analyzed` (or the running job), and a project already open in this server comes back as the same `program_id` with `reused: true`. Upgrade a fast analysis with `analysis_start(profile="full")`.
- **Batched Swift demangling.** Upstream Ghidra starts one `swift-demangle` process per Swift symbol. Before analysis the server demangles every Swift symbol in one process and hands the output to a patched `SwiftNativeDemangler` (`docker/ghidra-patch`, built into `Ghidra/patch` in the image); the patched class falls back to the per-symbol process for any name it was not given. The output is byte-for-byte what the per-symbol call prints (checked on all 9,193 Swift names of the 21.8 MB app). On that app the demangling phase of a fast analysis fell from about 360 s to about 10 s, and the whole fast analysis from 871 s to 642 s (amd64 emulated; per-process cost is lower on native Linux, but it still grows with the symbol count). The analysis log ends with how many names were preloaded and how many processes were still started.
- **Memory.** `GHIDRA_MCP_JVM_MAX_HEAP` is `70%` of the container memory by default (`-XX:MaxRAMPercentage`), or an absolute size such as `24g` (`-Xmx`). Peak heap on the 21.8 MB app was about 1.2 GB; each parallel analysis and decompile adds to that, so budget a few GB per concurrent analysis. `program_info.jvm_max_heap_mb` shows the effective maximum.
- **Measure on your server.** `scripts/bench/run.sh <App.ipa>` times import and analysis with the same profiles and Swift batching the server uses, and records per-analyzer times, peak heap and process-start cost; see `scripts/bench/README.md`. The numbers above come from amd64 emulation on Apple Silicon.

## Configuration

Precedence is environment variables > `.env` > TOML > defaults. The default TOML file is `data/config/default.toml`.

| Variable | Default | Purpose |
|---|---:|---|
| `GHIDRA_INSTALL_DIR` | none | Required Ghidra installation directory |
| `GHIDRA_MCP_ANALYSIS_TIMEOUT_SECONDS` | `3600` | Auto-analysis deadline, from 1 to 86400 seconds |
| `GHIDRA_MCP_JVM_MAX_HEAP` | `70%` | JVM maximum heap: a percentage of container memory (`70%`, 1 to 95) or an absolute size (`24g`, `2048m`) |
| `GHIDRA_MCP_TOOL_WORKERS` | `4` | Threads for Ghidra tool calls, 1 to 16; one program is still served one call at a time |
| `GHIDRA_MCP_ANALYSIS_WORKERS` | `2` | Concurrent analysis jobs, 1 to 8; the rest stay `queued` |
| `GHIDRA_MCP_HOST` | `127.0.0.1` | HTTP listen address |
| `GHIDRA_MCP_PORT` | `8765` | HTTP port, from 1 to 65535 |
| `GHIDRA_MCP_PUBLIC_URL` | none | Required root URL seen by clients, also used to build transfer URLs; `http://` is limited to `localhost` and loopback IPs, all other hosts require `https://` |
| `GHIDRA_MCP_STORAGE_ROOT` | `data/projects` | Persistent Ghidra project directory |
| `GHIDRA_MCP_INPUT_ROOT` | none | Optional read-only directory of pre-placed binaries for `program_open(binary_path)`; symlinks cannot escape it |
| `GHIDRA_MCP_AUTH_TOKEN` | none | Required token of at least 32 UTF-8 bytes |

`GHIDRA_MCP_TRANSPORT` was removed; setting it (or `server.transport` in TOML) is a startup error.

The public URL cannot contain a wildcard host, user information, query string, or path prefix. Setting an `https://` public URL only declares and validates the client-facing address; it does not enable native TLS on the backend listener. Keep the backend port reachable only from the trusted reverse-proxy network and never expose it directly to the public Internet. Secrets are accepted only from environment variables or an untracked `.env`; do not put real tokens in TOML, logs, shell history, or Git.

## Documentation

The [GitHub Wiki](https://github.com/xjoker/ghidra-mcp/wiki) contains the detailed English getting-started guide, tool catalog, and operations runbook.

- [Getting started](https://github.com/xjoker/ghidra-mcp/wiki/Getting-started)
- [Tool catalog](https://github.com/xjoker/ghidra-mcp/wiki/Tool-catalog)
- [Operations](https://github.com/xjoker/ghidra-mcp/wiki/Operations)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## Development

The project currently supports source installation and local builds; no PyPI distribution is declared.

```bash
uv sync --locked --extra dev
uv run --locked pytest -m 'not integration' -q
uv run --locked ruff check src tests scripts
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for fixture generation and real Ghidra integration tests.

## License

Project source is available under the [Apache License 2.0](LICENSE). Attribution is recorded in [NOTICE](NOTICE). Third-party components remain under their own licenses.
