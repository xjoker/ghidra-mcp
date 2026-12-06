# Ghidra MCP

[简体中文](README.zh-CN.md)

A single-process MCP server for headless reverse engineering. One Python process starts the JVM through PyGhidra, manages persistent Ghidra projects, and exposes 56 task-oriented tools to AI clients.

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

`program_open(file_id | binary_path, analyze=true)` first creates and persists the base project without analysis, then quickly returns a `program_id`, an `analysis_job_id`, and `queued` status. Poll `analysis_status(analysis_job_id)` until it reaches `completed`, `failed`, `cancelled`, or `interrupted`. Opening with `analyze=false` returns only the program fields; call `analysis_start(program_id)` later when analysis is needed.

A client timeout or disconnect does not stop analysis. The persisted `analysis_status` result is the source of truth. `analysis_cancel` is cooperative: queued work is cancelled immediately, while running work first enters `cancelling` and reaches a terminal state after the Ghidra monitor responds. While analysis owns the single Ghidra worker, other Ghidra tools fail fast with `workspace_busy` instead of silently waiting for a client timeout; `analysis_status`, `analysis_cancel`, and `/health` remain available.

An active analysis prevents the corresponding program from closing. Call `analysis_cancel`, wait for a terminal status, then call `program_close`. Streamable HTTP currently uses a single-token, single-tenant model, so connections authenticated with the same token share analysis jobs and status.

## Configuration

Precedence is environment variables > `.env` > TOML > defaults. The default TOML file is `data/config/default.toml`.

| Variable | Default | Purpose |
|---|---:|---|
| `GHIDRA_INSTALL_DIR` | none | Required Ghidra installation directory |
| `GHIDRA_MCP_ANALYSIS_TIMEOUT_SECONDS` | `3600` | Auto-analysis deadline, from 1 to 86400 seconds |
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
