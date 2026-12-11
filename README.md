# Ghidra MCP

[简体中文](README.zh-CN.md)

A single-process MCP server for headless reverse engineering. One Python process starts the JVM through PyGhidra, manages persistent Ghidra projects, and exposes 66 task-oriented tools to AI clients.

> The security baseline is Ghidra 12.2 or later; older installations are rejected before the JVM starts. The container image bundles Ghidra 12.2 on OpenJDK 25. The service runs only as a Streamable HTTP server (there is no stdio mode) and requires a Bearer token. Both `http://` and `https://` public URLs are accepted for any host.

## Project status

The project source is licensed under Apache License 2.0. Ghidra, PyGhidra, the MCP SDK, and other third-party components remain under their respective licenses.

This service is intended for controlled headless analysis, not as a multi-tenant sandbox. Ghidra parses untrusted binaries, and an HTTP token holder can invoke analysis and mutation tools. Use an isolated container, a dedicated persistent volume (optionally a read-only input mount), and minimal network access.

## Benchmarks: Vanilla Ghidra 12.2 vs Patched Ghidra 12.2

Measured on a 64-vCPU Linux host using the same JDK 25 runtime and the exact same official NSA `Ghidra 12.2` base JARs (`ghidra_12.2_PUBLIC_20261016.zip`), toggling only our overlay jar (`/opt/ghidra/Ghidra/patch/ghidra-mcp-patch.jar`, tracked in [`docker/ghidra-patch/patches.toml`](docker/ghidra-patch/patches.toml)) and JVM/DB tuning (Generational ZGC + configurable `BufferMgr` cache).

| Benchmark / Patch Target | Vanilla Ghidra 12.2 | Patched Ghidra 12.2 | Speedup / Impact |
| :--- | ---: | ---: | :--- |
| **`ConcurrentQ.cancelAllTasks()`** (`50k` queued items, `Generic.jar`) | 2,518.57 ms ($O(N^2)$) | **11.07–11.66 ms** ($O(N)$) | **216–227× faster** *(500k: ~2h → 11.7 ms)* |
| **`SwiftNativeDemangler`** (`200` Swift symbols, `SwiftDemangler.jar`) | 1,109.20 ms *(200 forks)* | **34.19 ms** *(batch preload)*<br>**6.68 ms / 1k** *(`libswiftCore.so`)* | **32.4× faster** *(in-process **>800×**)* |
| **`MemoryMapDB` concurrent queries** (`16` threads × `20k`, PR #10455) | 11,562.48 ms *(global lock)* | **4,096.90 ms** *(volatile cache)* | **2.82× faster** *(incl. JPype overhead)* |
| **Full Index Export** (`FastIndexExporter.java` vs Ghidra API) | 115.87 ms *(400 rows)* / mins *(300k+)* | **42.85 ms** *(400 rows)* / **2.33 s** *(82k rows)* | **2.7× (tiny) → 47–60× (large)** |
| **43 MiB Go ELF `fast` Analysis** (`/usr/bin/containerd`) | **Timed out at 602.9 s** *(127% CPU, hung)* | **79.01 s** *(521.4% peak CPU)* | **>7.6× faster (unblocked)** |
| **32-Way Concurrent `decompile`** (`43 MiB containerd`) | 9.47 s wall *(p95 8.65 s)* | **0.70 s wall** *(p95 614 ms)* | **13.5× wall / 14.1× p95** |
| **3.55 GB DB Memory Footprint** (`233 MiB` Mach-O, `1.09M` fns) | 4 MiB DB cache / 16.7 GiB RSS (G1GC) | **256 MiB+ DB cache / 7.5 GiB RSS** (ZGC) | **-55% RSS / -58% cgroup** |
| **Small 1.26 MiB C ELF Default Analysis** (`/usr/bin/bash`, 2,747 fns) | 50.26 s *(2,747 fns)* | 54.51 s *(2,747 fns)* | **~1.0× parity** *(zero regression)* |

> **Scope note:** Small single-binary C ELFs without Swift/ObjC/concurrency/large-DB bottlenecks stay at ~1.0× parity with identical function counts. The overlay also backports upstream Ghidra stability fixes (`OneShotAnalysisCommand` PR #9911 OOM leak fix, `CallFixupAnalyzer` PR #10394) and isolates single-function decompiler crashes via a circuit breaker in `DecompilerConcurrentQ`.

## Container image

The image is published for `linux/amd64` (the primary target) and `linux/arm64`; both come from one `Dockerfile`, and Docker picks the matching variant of a tag on its own. The repository contains a GitHub Actions workflow that, when a release tag `v<VERSION>` (matching the root `VERSION` file) is pushed, builds each architecture with `--no-cache` on a native runner, checks `/health` on each pushed image, merges them into one multi-arch manifest, verifies the merged candidate, and publishes versioned and `latest` tags to GHCR.

Ghidra 12.2 ships native binaries (decompiler, sleigh, `lzfse`, the GNU demanglers) for x86_64 only. The `linux/arm64` image compiles them from Ghidra's own bundled sources with the Gradle native build that ships in the install (pinned Gradle distribution, SHA-256 checked) in a builder stage, so the arm64 decompiler is native, not emulated. The `linux/amd64` image keeps the shipped binaries unchanged. The Swift demangler is the official swift.org Ubuntu 24.04 toolchain for each architecture, pinned by SHA-256.

**Apple Silicon and other arm64 hosts.** Run the arm64 image in Docker; do not install Ghidra or a JDK on the host. Leave `--platform` off (or pass `--platform linux/arm64`) so Docker runs the native variant; `linux/amd64` on an Apple Silicon Mac runs under emulation and is several times slower. For production numbers, run on amd64.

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
  -p 127.0.0.1:8765:8765 \
  -e GHIDRA_MCP_PUBLIC_URL=http://127.0.0.1:8765 \
  -e GHIDRA_MCP_AUTH_TOKEN \
  -v ghidra-mcp-projects:/data/projects \
  ghcr.io/xjoker/ghidra-mcp:latest
)
```

The hidden prompt keeps the token value out of shell history. Anyone with Docker daemon access can still inspect container environment variables; restrict daemon access accordingly.

Connect to `http://127.0.0.1:8765/mcp` with `Authorization: Bearer <token>`. The public health endpoint is `http://127.0.0.1:8765/health`.

To build from source, replace `<VERSION>` with the value in the root `VERSION` file. Build the architecture you will run (omit `--platform` to build for the Docker host):

```bash
docker buildx build \
  --platform linux/amd64 \
  --no-cache \
  --load \
  --build-arg GIT_COMMIT=<full Git commit> \
  --build-arg VERSION=<VERSION> \
  -t ghidra-mcp:<VERSION> .
# on Apple Silicon or another arm64 host, use --platform linux/arm64 (native, compiles the Ghidra natives)
```

The first arm64 build also compiles the Ghidra natives, which adds a few minutes; later builds reuse the layer cache. `--load` loads one platform at a time; publish both with `docker buildx build --platform linux/amd64,linux/arm64 --push ...` or let the release workflow do it.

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

Tickets last `GHIDRA_MCP_TRANSFER_TTL_SECONDS` (default 900), can be retried until they expire, and an upload slot can be filled once (a second upload returns 409). Uploads are capped by `GHIDRA_MCP_MAX_UPLOAD_BYTES`, verified against the declared size and SHA-256, and published atomically. Files live in `files/` under the storage root, so they persist with the projects volume. Stored files keep their sanitized original name (`files/<file_id>/data/<name>`), so Ghidra projects get meaningful names. There is no automatic cleanup.

### Any file Ghidra loads: IPA, APK, .so, Mach-O, ELF, PE, DEX, raw images

Every stored file gets its format detected from its bytes when the upload completes (files stored before this release are detected on first use): `macho`, `macho_fat` (with its slices), `elf` (class, byte order, machine, `e_type`, OS ABI), `pe` (machine, PE32/PE32+, exe/dll), `dex` (version), `dyld_cache`, the zip family `apk`, `ipa`, `aar`, `jar`, `zip`, or `unknown`.

```bash
# Upload an APK (the same flow works for .ipa, .so, .dylib, .exe, .dex, firmware images)
size=$(stat -c %s app.apk 2>/dev/null || stat -f %z app.apk)
digest=$(shasum -a 256 app.apk | cut -d' ' -f1)
# MCP: file_upload_create(filename="app.apk", size_bytes=$size, sha256="$digest")
curl -fsS -T ./app.apk -H 'Authorization: Bearer <upload ticket>' https://mcp.example/files/<apk_id>
# MCP: file_inspect(file_id="<apk_id>")            -> format apk, native_libraries by ABI, members
# MCP: program_open(file_id="<apk_id>", member="lib/arm64-v8a/libnative.so")
# MCP: program_open(file_id="<ipa_id>", member="Payload/App.app/App", fat_arch="arm64")
# Take members out to download or keep them:
# MCP: archive_extract(file_id="<apk_id>", paths=["lib/arm64-v8a/libnative.so"])  -> <so_id>
# MCP: file_download_create(file_id="<so_id>")
curl -fsS -OJ -H 'Authorization: Bearer <download ticket>' https://mcp.example/files/<so_id>
shasum -a 256 libnative.so   # compare with the sha256 returned by archive_extract
```

| Tool | Purpose |
| --- | --- |
| `file_inspect` | Read-only, no Ghidra. The detected format, the file's source, and a hint for the next call. For zip-family archives, the members that look loadable by their magic (Mach-O, ELF, PE, DEX, dyld caches and nested zips; 4 KiB read per member) with path, size and format, paged with `total` and `next_offset` and filterable by `contains`; the main executable of an IPA; `lib/<abi>/*.so` of an APK or AAR grouped by ABI. |
| `archive_extract` | Copy up to 32 members of an IPA, APK, AAR, JAR or zip into file storage as `extracted` files that record `parent_file_id` and `member`. Idempotent: the same member of the same archive returns the same file (`reused: true`). An unknown member fails and names close matches. |
| `program_loaders` | The load specs Ghidra 12.2's `LoaderService` offers for a file, an archive member or one fat slice: loader class name (pass it as `program_open`'s `loader`), display name, language, compiler spec, `preferred` (listed first) and image base, paged and filterable by `contains`. Raw Binary offers every language. |
| `file_list` | Completed files, newest first, filtered by `kind`, `format`, `parent_file_id` or a name substring; each row has the format summary, size, SHA-256, creation time, parent and member. |
| `file_delete` | Deletes one file. Files extracted from it stay (they are self-contained) and are listed in `children_kept`; `include_children=true` deletes them too. Refused as a whole, deleting nothing, while any of those files backs an open program. |

`program_open(file_id, member=...)` extracts the member (idempotently) and opens it like an upload; `fat_arch` and the other options apply to the member, and content-addressed reuse still works. Results, `program_list` and `program_info` report `source`: `{file_id, member}` for stored files (the archive and member for extracted ones) or `{binary_path}`. An IPA, AAR, JAR or plain zip opened without `member` fails with a hint; an APK without `member` goes to Ghidra's `ApkLoader`, which loads its DEX code.

Raw images have no header. Pick a language with `program_loaders(file_id, contains="AARCH64")`, then `program_open(file_id, language_id="AARCH64:LE:64:v8A", base_address="0x100004000")`. `base_address` selects the Raw Binary loader (`loader="BinaryLoader"`), requires `language_id`, and is part of the project identity, so each base gets its own project.

## Improving output, patching and export

| Tool | Purpose |
| --- | --- |
| `function_signature_set` | Apply a C prototype such as `int checkPin(NSString *pin)`; renames the function when the name differs. Unknown type names are rejected by name. |
| `variable_update` | Rename or retype a variable by the name the decompiler shows (`local_18`, `param_1`, `uVar3`). |
| `data_type_define` | Parse C `struct`, `union`, `enum`, `typedef` and function typedef declarations into a category (default `/mcp`); same-name types are replaced. |
| `equate_set` | Name a constant operand (`kSecAttrAccessible...`, errno, ioctl codes). |
| `memory_patch` | Overwrite bytes (`bytes_hex`) or assemble instructions (`assembly`, e.g. `mov w0,#0; ret`), then re-disassemble. Destructive; the result returns `old_bytes` so the patch can be undone. |
| `program_export` | Export `c`, `header`, the original `binary` with patches applied (`<name>.patched.<ext>`), or `gzf` (the whole Ghidra program with analysis, names, comments and types, `<name>.gzf`) into file storage; fetch it with `file_download_create`. C export decompiles every function and can be slow; `timeout_seconds` bounds it. |

Every write runs in one Ghidra transaction, is saved, and reports the old and new values. **Concurrent write-back safety:** per-program `ProgramLocks` (a Phase-Fair RWLock) strictly serialize concurrent `edit` writes to the same `program_id` in FIFO/phase-fair queue order—safe for 15+ parallel agents writing back simultaneously without corruption or transaction interleaving—while writes to different `program_id`s run in parallel and reads use MVCC snapshot bypass or fair read-phase queuing without starvation.

## IPA import

Upload a decrypted `.ipa` with the normal file transfer flow, then:

| Tool | Purpose |
| --- | --- |
| `ipa_inspect` | Read-only, no Ghidra. Returns app configuration (bundle id, version, minimum OS, URL schemes, queried schemes, ATS, background modes, usage descriptions, entitlements and associated domains from the code signature and `embedded.mobileprovision`) and every Mach-O in the bundle (main executable, frameworks, dylibs, app extensions, watch app) with architectures and per-architecture FairPlay encryption. A top-level `encrypted` flag and warning appear when any component is still encrypted. |
| `dyld_cache_images` | Read-only apart from linking, no Ghidra. Given an uploaded `dyld_shared_cache_*` base file and optionally its subcache `file_id`s (`subcache_file_ids`), links each subcache beside the base under its original name (idempotent; the name and header UUID must match an entry in the base header), then returns the cache header (arch, platform, OS version, uuid, expected and missing subcaches) plus a paged, `contains`-filterable image list (install path and address). |

Open a component with `program_open(file_id=<ipa>, member=<path from ipa_inspect>)`, or copy it out with `archive_extract`. `program_open` on the `.ipa` itself fails fast and names the main executable. Members larger than `GHIDRA_MCP_MAX_UPLOAD_BYTES` are refused, as are archives with more than 200,000 entries.

## iOS and Mach-O analysis

`macho_info` summarizes a Mach-O program (CPU type and subtype, platform and minimum OS, dylibs, rpaths, UUID, code-signature entitlements, and whether the binary is still FairPlay-encrypted, `cryptid != 0`). `objc_classes` lists Objective-C classes, protocols and categories with selectors and implementation addresses (on dyld cache images it lists only the image's own classes unless `include_added_components` is set). `objc_xrefs` finds the code that sends a selector, through `__objc_selrefs` and arm64 `objc_msgSend$<selector>` stubs, and the classes and categories that implement it. `swift_types` lists Swift classes, structs, enums, protocols and conformances from Ghidra's Swift metadata parser, with fields, vtable methods and overrides; Ghidra keys types by name, so same-named types from different modules collapse into one. `swift_demangle` demangles a batch of mangled names. `imports_exports_list` pages external libraries, imported symbols and export entry points. `program_info` also reports source languages, whether the Swift demangler is available (`swift_demangler_available`), the Ghidra version that created the project, and `reanalysis_recommended` for projects created before 12.2.

`program_open` accepts optional `language_id`, `compiler_spec_id` and `loader` overrides (`loader` is a loader class name from `program_loaders`, such as `MachoLoader`). A universal (fat) Mach-O must be opened with `fat_arch` (for example `arm64`, `arm64e`, `x86_64`; chosen by CPU subtype); without it the call fails and lists the available slices. Each slice and each override combination gets its own project.

System frameworks (UIKit, Security, libobjc, ...) exist only inside `dyld_shared_cache`. Upload the base file and every subcache listed by `dyld_cache_images` (about 2-5 GB in total; each file is a separate `file_upload_create` ticket), pass the subcache `file_id`s to `dyld_cache_images` until `ready` is true, then `program_open(file_id=<base>, dyld_image="/System/Library/Frameworks/Security.framework/Security")`. The image is imported through Ghidra 12.2's `DyldCacheExtractLoader` with libobjc, constant data, read-only data and text stubs added for better analysis; the project is named `<cache>@<image>`. `dyld_image` is exclusive with `fat_arch`, and a missing subcache or unknown image fails before Ghidra starts. A cache base inside `GHIDRA_MCP_INPUT_ROOT` works with `binary_path` when its subcaches sit beside it.

The image ships the native `swift-demangle` from the pinned Swift 6.4.3 toolchain (about 12 MB: the binary plus `libswiftCore.so`) and sets `GHIDRA_SWIFT_DEMANGLER`, so Ghidra 12.2 demangles Swift symbols during analysis. Outside the image, set `GHIDRA_SWIFT_DEMANGLER` to a `swift-demangle` path; without it Swift names stay mangled and `swift_demangle` reports the missing variable.

## Android APK and native libraries

Upload an `.apk` with the normal file transfer flow, then:

| Tool | Purpose |
| --- | --- |
| `apk_inspect` | Read-only, no Ghidra. Decodes the binary `AndroidManifest.xml` in pure Python (bounded; a corrupt manifest is reported as `manifest_error` and the rest of the report is still returned) and returns package, version, min/target SDK, `debuggable`, `allowBackup`, effective `usesCleartextTraffic`, `networkSecurityConfig`, permissions, application class, application `meta-data`, and every activity, service, receiver and provider with its `exported` flag (and why: explicit, intent filter or legacy provider default), permission, process and full intent filters. It also lists native libraries per ABI (size, stored or compressed, SHA-256 prefix), `classes*.dex` header counts, signing evidence (v1 `META-INF` signer files, v2/v3 signing-block presence; no certificate validation) and split APK hints. |
| `elf_info` | Read-only. ELF class, byte order, machine, `e_type`, SONAME, `DT_NEEDED`, RPATH/RUNPATH, build-id, the Android ident note (API level, NDK version), compiler strings, protections (PIE, NX, RELRO none/partial/full, `BIND_NOW`, stack canary, FORTIFY, text relocations, RWX segments, stripped), `DT_INIT`/`DT_FINI` and the `init_array`/`fini_array`/`preinit_array` entries resolved to function names from the relocated image, program headers, sections with size and entropy, dynamic import/export counts and packer hints (missing section headers, high-entropy code, almost no imports, RWX, UPX marker, entry outside code). |
| `jni_natives` | Read-only. Static `Java_*` exports decoded per the JNI name-mangling rules (`_1`, `_2`, `_3`, `_0xxxx`) into Java class, method and argument types (the argument list only for `__` long names); `JNI_OnLoad`/`JNI_OnUnload`; and dynamically registered `JNINativeMethod` tables found by scanning initialized memory for `{name, signature, fnPtr}` triples whose strings parse as a method descriptor, with each entry's implementation and function, plus the code that references the table and the first call after it (normally `RegisterNatives`). Tables built on the stack or heap at run time are not found. |
| `jni_apply_types` | Writes, one transaction, saved, idempotent. Defines `JNIEnv`, `JavaVM`, `JNINativeInterface` (236 slots in the order of the JNI specification up to JNI 24), `JNIInvokeInterface`, `JNINativeMethod`, `jvalue` and the `j*` types under `/JNI`, then sets prototypes: `Java_*` exports with the decoded arguments, `JNI_OnLoad`/`JNI_OnUnload`, and registered implementations with their signature-derived prototype (default `FUN_` names become `jni_<method>_<address>`). Thunks are skipped. Afterwards the decompiler shows `(*(*env)->FindClass)(env, ...)` instead of `(**(code **)(*param_1 + 0x30))(...)`. |

Open a library with `program_open(file_id=<apk>, member=lib/arm64-v8a/libfoo.so)`, wait for analysis, then call `elf_info`, `jni_natives` and `jni_apply_types`. Static exports whose names carry no `__` argument list (and so no argument types) are typed as `(JNIEnv *env, jobject thiz)`; static and instance methods cannot be told apart from the name, so the second parameter is always `jobject`.

## Asynchronous analysis workflow

`program_open(file_id | binary_path, analyze=true)` first creates and persists the base project without analysis, then quickly returns a `program_id`, an `analysis_job_id`, and `queued` status. Poll `analysis_status(analysis_job_id)` until it reaches `completed`, `failed`, `cancelled`, or `interrupted`. Opening with `analyze=false` returns only the program fields; call `analysis_start(program_id)` later when analysis is needed. `analysis_profile` (`fast` by default, or `full`) selects what runs; see "Large apps" below. `analysis_status` also reports live `progress` (current analyzer message, progress, maximum, elapsed seconds) while a job runs.

A client timeout or disconnect does not stop analysis. The persisted `analysis_status` result is the source of truth. `analysis_cancel` is cooperative: queued work is cancelled immediately, while running work first enters `cancelling` and reaches a terminal state after the Ghidra monitor responds. Analysis blocks only the program it analyzes: tools on that program fail fast with `program_busy` (naming the `analysis_job_id`) instead of silently waiting for a client timeout, while tools on every other program keep running; `analysis_status`, `analysis_cancel`, and `/health` always remain available.

An active analysis prevents the corresponding program from closing. Call `analysis_cancel`, wait for a terminal status, then call `program_close`. Streamable HTTP currently uses a single-token, single-tenant model, so connections authenticated with the same token share analysis jobs and status.

## Large apps

Big iOS apps take a long time to analyze, so the server avoids both waiting and repeating work.

- **Fast profile (default).** `program_open(..., analysis_profile="fast")` and `analysis_start(program_id, profile="fast")` run Ghidra's default analyzers minus `Objective-C Message Analyzer`, which measured 71% of the time on a 21.8 MB Swift/ObjC app (1768 of 2474 s; 594 s without it). `profile="full"` runs everything. `analyzers={"<exact name>": false}` toggles single analyzers (unknown names are an error with close matches; `analyzers_list` shows names, state and descriptions). The profile table lives in `src/ghidra_mcp/analyzers.py`, and the profile a program was analyzed with is persisted and shown by `program_info`.
- **On-demand Objective-C messages.** In a fast-analyzed program, `decompile_function` first runs the Objective-C Message Analyzer on that one function (once per function, inside a transaction, persisted) so `objc_msgSend` calls decompile as `Class::selector`. The result carries `objc_messages_resolved`. `analyzer_run(program_id, analyzer, addresses)` does the same for up to 500 functions, or for the whole program as an analysis job when `addresses` is omitted.
- **Parallelism.** Tools (including `program_open` imports) run on a pool of `GHIDRA_MCP_TOOL_WORKERS` threads, analysis jobs on their own pool of `GHIDRA_MCP_ANALYSIS_WORKERS` (extra jobs stay `queued`). Ghidra imports and analyzes one program on about one core, so the defaults scale with the CPUs the process may use: half of them for tools (4 to 16) and a quarter for analysis (2 to 8). A single large binary does not get faster on more cores; several programs (an IPA's frameworks, an APK's ABIs) analyze side by side. Calls on one program run one at a time, in order; different programs run in parallel. The AI can keep working on program B while program A analyzes.
- **No repeated analysis.** A project is keyed by the SHA-256 of the bytes plus import options (`fat_arch`, `dyld_image`, language, compiler, loader, `base_address`), not by path. Uploading the same bytes again, or extracting them again from an archive, reuses the existing project and its analysis: `program_open` returns `already_analyzed` (or the running job), and a project already open in this server comes back as the same `program_id` with `reused: true`. Upgrade a fast analysis with `analysis_start(profile="full")`.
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
| `GHIDRA_MCP_TOOL_WORKERS` | CPUs ÷ 2, 4 to 16 | Threads for Ghidra tool calls, 1 to 16; one program is still served one call at a time |
| `GHIDRA_MCP_ANALYSIS_WORKERS` | CPUs ÷ 4, 2 to 8 | Concurrent analysis jobs, 1 to 8; the rest stay `queued` |
| `GHIDRA_MCP_HOST` | `127.0.0.1` | HTTP listen address |
| `GHIDRA_MCP_PORT` | `8765` | HTTP port, from 1 to 65535 |
| `GHIDRA_MCP_PUBLIC_URL` | none | Required root URL seen by clients, also used to build transfer URLs; `http://` or `https://`, any host |
| `GHIDRA_MCP_STORAGE_ROOT` | `data/projects` | Persistent Ghidra project directory |
| `GHIDRA_MCP_INPUT_ROOT` | none | Optional read-only directory of pre-placed binaries for `program_open(binary_path)`; symlinks cannot escape it |
| `GHIDRA_MCP_AUTH_TOKEN` | none | Required token of at least 32 UTF-8 bytes |
| `GHIDRA_MCP_TRANSFER_TTL_SECONDS` | `900` | Lifetime of file transfer tickets and unfinished upload slots, from 60 to 86400 seconds |
| `GHIDRA_MCP_MAX_UPLOAD_BYTES` | `4294967296` | Largest single upload (and the most `archive_extract` or `program_open(member=...)` copies out of an archive in one call), from 1 byte to 64 GiB |
| `GHIDRA_SWIFT_DEMANGLER` | set in the image | Path to a native `swift-demangle`; without it Swift names stay mangled. Read from the environment only |

The public URL cannot contain a wildcard host, user information, query string, or path prefix. The server itself speaks plain HTTP; an `https://` public URL only declares the address clients use and needs a TLS reverse proxy in front. With `http://`, the Bearer token and transfer tickets cross the network unencrypted. Secrets are accepted only from environment variables or an untracked `.env`; do not put real tokens in TOML, logs, shell history, or Git.

`GHIDRA_MCP_TRANSPORT` and `GHIDRA_MCP_MAX_WORKERS` (`server.transport` and `server.max_workers` in TOML) were removed; setting either is a startup error. Use `GHIDRA_MCP_TOOL_WORKERS` and `GHIDRA_MCP_ANALYSIS_WORKERS` instead of `GHIDRA_MCP_MAX_WORKERS`.

Errors returned to MCP clients never show host paths. Messages that ghidra-mcp words itself echo only what the client sent (a `binary_path`, a `program_id`, an address); any other error whose text looks like an absolute path, or names the configured Ghidra, storage or input root, reaches the client as `<ErrorType>：错误详情包含服务端路径，已对客户端隐去，完整信息见服务端日志`, and the full text is logged on `ghidra_mcp.server`.

## Saving, backup and restore

Every write is saved in its own transaction, and a finished analysis is saved with the program. Ghidra projects live under `GHIDRA_MCP_STORAGE_ROOT` (the `/data/projects` volume in the container) and are keyed by the file's SHA-256, so opening the same bytes again after a restart reopens the analyzed project instead of importing it again. An analysis that is still running when the server stops is recorded as `interrupted` and starts over.

- **One program.** `program_export(program_id, format="gzf")` packs the program into a Ghidra packed file; download it with `file_download_create`. To restore, upload it with a name ending in `.gzf` (Ghidra's `GzfLoader` requires the suffix) and call `program_open(file_id)`. The recorded analysis profile travels with it, so `analyze=true` returns `already_analyzed`.
- **The whole volume.** `scripts/projects_volume.sh backup <container> <archive.tar.gz>` stops the container (the server saves and closes every program), archives the volume with the image's own `tar`, and starts the container again. `scripts/projects_volume.sh restore <container> <archive.tar.gz>` replaces the volume's contents with the archive and starts the container.

## Shutdown

The server shuts down on SIGTERM (including `docker stop`) and when the HTTP transport returns. uvicorn first shuts down gracefully: it stops accepting connections and lets open requests finish. Then running analysis jobs are cancelled and recorded as `interrupted` (start them again with `analysis_start` after the restart), running tool calls finish, and `close_all` tries to save and close every open program before the storage-root lock is released. The process exits with status 143 after SIGTERM. Replies to calls that were still running when the transport closed are not delivered, but those calls run to completion before `close_all`. A second SIGTERM during the drain is logged and ignored.

The drain has no time limit, so give `docker stop -t` (or your orchestrator's grace period) enough time for the longest tool call you expect, such as a C export or a large `analyzer_run`. SIGKILL after the grace period interrupts the drain; work that was not saved by then is lost.

Saving on shutdown is best effort, not a guarantee:

- If `close_all` raises during shutdown, for example because a program cannot be saved, the server logs a traceback and the process exits with status 1. `close_all` still tries every other open program, but a program that failed is not saved.
- For roughly the first one to two seconds after the JVM starts, the JVM still handles SIGTERM itself: the process exits at once, with no drain and no `close_all`. The exit status is usually 143, but the JVM can also crash while it is still starting and abort with status 134 (SIGABRT), leaving an `hs_err_pid*.log` file in the working directory. The JVM starts during the first `program_open`, so no program is open yet in that window.
- SIGINT and SIGHUP do not run this shutdown. Once the JVM has started, the JVM handles them and the process exits with status 130 (SIGINT) or 129 (SIGHUP) without `close_all`. Before the JVM starts, SIGHUP kills the process at once; SIGINT stops uvicorn and then runs `close_all` with no program open. Stop the server with SIGTERM.

## Documentation

The [GitHub Wiki](https://github.com/xjoker/ghidra-mcp/wiki) contains the detailed English getting-started guide, tool catalog, and operations runbook.

- [Getting started](https://github.com/xjoker/ghidra-mcp/wiki/Getting-started)
- [Tool catalog](https://github.com/xjoker/ghidra-mcp/wiki/Tool-catalog)
- [Operations](https://github.com/xjoker/ghidra-mcp/wiki/Operations)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## Development

The project currently supports source installation and local builds; no PyPI distribution is declared. Requirements: Python 3.11–3.13 (`.python-version` pins 3.12), Ghidra 12.2+ with JDK 25+, `uv`, and a writable project directory.

```bash
uv sync --locked --extra dev
uv run --locked pytest -m 'not integration' -q
uv run --locked ruff check src tests scripts
```

Continuous integration: every pull request and every push to `main` runs the unit and contract tests and `ruff check` on Python 3.11, 3.12 and 3.13 (`.github/workflows/ci.yml`). A daily job (`apt-pin-check.yml`) checks that the Dockerfile's pinned runtime apt packages are still installable and turns red when Ubuntu publishes an update. CI installs `uv` from `tools/uv-requirements.txt`, which pins one version by hash. A release is a `v<VERSION>` tag on a commit of `main`: the release workflow tests the source, builds the image and runs the container end-to-end test with a read-only token, then refuses to publish unless `VERSION` is newer than every published version, and promotes the digest to `<VERSION>` and `latest` only after it passes `/health`.

See [CONTRIBUTING.md](CONTRIBUTING.md) for fixture generation and real Ghidra integration tests.

## License

Project source is available under the [Apache License 2.0](LICENSE). Attribution is recorded in [NOTICE](NOTICE). Third-party components remain under their own licenses.
