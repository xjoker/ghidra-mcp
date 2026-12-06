# Changelog

## 20261205.1

Platform
- Upgraded the container to Ghidra 12.2 (`ghidra_12.2_PUBLIC_20261016.zip`, SHA-256 pinned) on OpenJDK 25, which Ghidra 12.2 requires. Installations older than 12.2 are rejected before JVM startup.
- Upgraded PyGhidra to 3.2.0 (bundled with Ghidra 12.2), JPype1 to 1.8.1, the MCP SDK to 1.30.0, and pytest to 9.2.0.
- Removed the stdio transport. The service always runs Streamable HTTP; a leftover `GHIDRA_MCP_TRANSPORT` or `server.transport` fails at startup. `GHIDRA_MCP_INPUT_ROOT` is now optional.
- The container image is built for `linux/amd64` (primary) and `linux/arm64` from one Dockerfile. Ghidra 12.2 ships natives for x86_64 only, so the arm64 image compiles the decompiler, sleigh, `lzfse` and the GNU demanglers from Ghidra's bundled sources with the install's own Gradle native build (Gradle distribution pinned by SHA-256), and installs them under `os/linux_arm_64`; the amd64 image keeps the shipped binaries. The Swift demangler is the official swift.org Ubuntu 24.04 toolchain per architecture, each pinned by SHA-256, and `JAVA_HOME` follows the architecture. Apple Silicon runs the native arm64 image in Docker instead of emulated amd64: one fast analysis of the 21.8 MB Swift/ObjC app took 285 s there against 642 s emulated amd64 (different CPU, single run).
- Release publishing builds each architecture on a native runner (`ubuntu-latest`, `ubuntu-24.04-arm`), pushes it by digest, health-checks each pushed digest, and merges both into one multi-arch manifest before the existing verify-and-promote steps. The release test job and a new `Container build` workflow (pull requests that touch the image, and `main`) build the image and run the container end-to-end test on both architectures. `scripts/check_apt_pins.py` and the scheduled apt pin check verify the runtime pins on both architectures.
- HTTP bearer tokens are declared not RFC 8707 resource-bound, keeping current authentication behavior ahead of the MCP SDK 3.0 default change.

File transfer
- Files move over HTTP, never through MCP. `file_upload_create` and `file_download_create` issue short-lived tickets for `PUT`/`GET /files/{file_id}`; the MCP bearer token is not accepted there. Uploads can declare size and SHA-256, are written atomically, and keep their sanitized original name. Downloads support `Range`.
- Added `file_list` and `file_delete`, plus `GHIDRA_MCP_TRANSFER_TTL_SECONDS` and `GHIDRA_MCP_MAX_UPLOAD_BYTES`.
- Unfinished upload slots expire with the ticket TTL and are swept at startup and on each new upload; at most 256 can be pending. An upload whose ticket expires mid-stream is aborted. Total disk use is bounded only by the volume, so size `/data/projects` accordingly.
- `program_open` takes exactly one of `file_id` or `binary_path`; `binary_path` requires an input root.

Any Ghidra-supported file
- Stored files record a byte-detected `format` (`macho`, `macho_fat` with slices, `elf` with class, byte order, machine, `e_type` and OS ABI, `pe` with machine and PE32/PE32+, `dex` with version, `dyld_cache`, `apk`, `ipa`, `aar`, `jar`, `zip`, `unknown`) when an upload completes or a file is extracted or exported. Files stored earlier are detected on first read, without rewriting `meta.json`. Extracted files also record `parent_file_id` and `member`.
- Added `file_inspect` (format, source, next-step hint; for zip-family archives the members that look loadable by magic, paged, plus an IPA's main executable and an APK's or AAR's `lib/<abi>/*.so` by ABI) and `program_loaders` (the load specs of Ghidra 12.2's `LoaderService` for a file, member or fat slice: loader class name, display name, language, compiler spec, `preferred`, image base). The default catalog has 60 tools.
- **Contract change:** `ipa_extract` is replaced by `archive_extract(file_id, paths)`, which works for IPA, APK, AAR, JAR and zip, records `parent_file_id`/`member`, is idempotent (the same member returns the same file with `reused: true`), and names close matches for an unknown member. Its rows add `format` and `reused`.
- `program_open` (contract version 6) takes `member` to open an archive member (extracted idempotently, then opened like an upload; `fat_arch` still applies, content-addressed reuse still works) and `base_address` for raw images, passed as the Raw Binary loader's base address (`-loader-baseAddr`). `base_address` implies `loader="BinaryLoader"`, requires `language_id`, and joins the project identity only when set, so existing project keys are unchanged. Opening an IPA, AAR, JAR or zip without `member` fails with a hint; an APK without `member` goes to Ghidra's `ApkLoader`.
- `program_open`, `program_list` and `program_info` (contract version 4) report `source`: `{file_id, member}` for stored files (the archive and member for extracted ones) or `{binary_path}`.
- **Contract change:** `file_list` takes `kind`, `format`, `parent_file_id` and `contains` filters and returns `{total, offset, next_offset, files}`; each row adds `format`, `parent_file_id` and `member`. `file_delete` takes `include_children` and returns `{deleted: [...], children_kept: [...]}`: deleting an archive keeps its extracted files unless asked, and a delete that would remove a file backing an open program is refused as a whole. `file_download_create` also returns `kind`.

Large apps
- Concurrency is per program. The global analysis lock is gone: tools on different programs run in parallel on a pool of `GHIDRA_MCP_TOOL_WORKERS` threads (default 4), calls on one program run one at a time in order, and analysis jobs run on their own pool of `GHIDRA_MCP_ANALYSIS_WORKERS` (default 2; the rest stay `queued`). Only the program being analyzed rejects tools, with `program_busy` naming the `analysis_job_id`; `workspace_busy` is replaced by it. Each program may have one active job (the journal's one-active index is now per program). Tool definitions carry a `scope` (`program` or `workspace`) instead of the handler sniffing arguments.
- Analysis profiles. `program_open` (contract version 5) takes `analysis_profile` (`fast` default, `full`); `analysis_start` (version 3) takes `profile` and `analyzers`. `fast` disables only `Objective-C Message Analyzer`, which measured 1768 of 2474 s on a 21.8 MB Swift/ObjC app. The profile and pending-ObjC state are persisted and shown by `program_info` (version 3).
- `decompile_function` (version 2) resolves Objective-C messages on demand for fast-analyzed programs (once per function, persisted) and returns `objc_messages_resolved`. Added `analyzers_list` and `analyzer_run` (functions synchronously, or the whole program as a job); the default catalog has 58 tools. `analysis_status` (version 3) reports live `progress`, and job status gains `profile`.
- Projects are content-addressed: identity is the SHA-256 of the bytes plus import options, not the path. Re-uploading the same bytes or re-extracting from an IPA reuses the project and its analysis (`program_open` returns `already_analyzed`), and a project already open returns the same `program_id` with `reused: true`. Existing path-keyed projects no longer match; each is imported and analyzed once more under its content key (old project folders can be deleted).
- Added `GHIDRA_MCP_JVM_MAX_HEAP` (default `70%` of container memory, or an absolute size such as `24g`), `GHIDRA_MCP_TOOL_WORKERS` and `GHIDRA_MCP_ANALYSIS_WORKERS`. The JVM now starts through PyGhidra's launcher with the heap argument; `program_info` reports `jvm_max_heap_mb`.
- Swift symbols are demangled in one batch before analysis instead of one `swift-demangle` process per symbol. The image builds a patched `SwiftNativeDemangler` into `Ghidra/patch` (`docker/ghidra-patch`) that reads the preloaded output and falls back to the per-symbol process for anything else. On the 21.8 MB app, 9,193 names take 0.11 s in one process against 26.9 ms per process (amd64 emulated), with byte-identical output; through the server the demangling phase fell from about 360 s to about 10 s and the fast analysis from 871 s to 642 s.
- Added `scripts/bench/` to measure import and analysis on the deployment server with the server's own profiles and Swift batching (IPA, fat or thin Mach-O input; per-analyzer times, peak heap, process-start cost).

Analysis and iOS
- `program_open` (contract version 3) accepts `language_id`, `compiler_spec_id`, `loader`, and `fat_arch`. Universal Mach-O files require an explicit slice (arm64 and arm64e are distinct), and each slice or override gets its own project.
- Added `macho_info` (header, platform and SDK, dylibs, rpaths, UUID, FairPlay `cryptid` warning, entitlements), `imports_exports_list`, and `objc_classes` (classes with superclass, including external ones such as `NSObject`, methods with implementation addresses, protocols, categories).
- `program_info` (contract version 2) reports source languages detected by Ghidra 12.2, selected program options, the creating Ghidra version, and `reanalysis_recommended`.
- `analysis_status`, `analysis_start`, and `analysis_cancel` (contract version 2) return a bounded `log_tail` of the Ghidra analysis log.
- Added write-side reverse-engineering tools: `function_signature_set` (C prototype, renames when the name differs), `variable_update` (rename/retype by decompiler variable name), `data_type_define` (C declarations into a category), `equate_set`, `memory_patch` (bytes or assembly, re-disassembles; destructive), and `program_export` (`c`, `header`, or the original `binary` with patches, via file storage). Data type arguments of `data_type_apply` and `variable_update` now also accept type expressions such as `int` or `char *`.
- Raised the default tool cap from 40 to 64; the default catalog had 52 tools before dyld support.
- Added IPA import: `ipa_inspect` (app configuration, URL schemes, ATS, entitlements, provisioning profile, and every Mach-O component with per-architecture FairPlay `cryptid` flags) and `ipa_extract` (copies members into file storage as `extracted` files that `program_open` accepts). `program_open` on an IPA fails fast with a hint naming the main executable.
- Added dyld_shared_cache support for system frameworks. `dyld_cache_images` links uploaded subcaches beside the base file (validated by file name and header UUID), reports missing subcaches, and lists images with paging and a `contains` filter. `program_open` (contract version 4) takes `dyld_image` to import one image through `DyldCacheExtractLoader` with libobjc, constant data, read-only data and text stubs enabled; the default catalog has 53 tools.
- Raised the default analysis timeout from 300 to 3600 seconds and the maximum from 3600 to 86400. Analysis runs as a background job, and a real framework from the dyld cache (libobjc) needs about 10 minutes.
- Swift support. The image ships the native `swift-demangle` (Swift 6.4.3 for Ubuntu 24.04, URL and SHA-256 pinned, signature verified at pin time) with `libswiftCore.so` only, about 12 MB, and sets `GHIDRA_SWIFT_DEMANGLER`, so Ghidra 12.2 demangles Swift symbols. `program_info` reports `swift_demangler_available`.
- Added `swift_types` (classes, structs, enums, protocols and conformances from Ghidra's Swift metadata, with fields, vtable methods and overrides; read-only), `swift_demangle` (batch of up to 500 names through the shipped demangler), and `objc_xrefs` (call sites of an Objective-C selector through `__objc_selrefs` and `objc_msgSend$` stubs, plus its implementations). The default catalog has 56 tools.
- `objc_classes` on dyld cache images lists only the image's own classes by default; `include_added_components` brings back the added libobjc and other components. Categories merged into a class by the linker have no entry of their own; their methods appear on the class.

Android native libraries
- Added `apk_inspect` (control lane, no JVM): decodes the binary `AndroidManifest.xml` with a bounded pure-Python decoder (every chunk bounds-checked; node, depth, string and attribute limits; a corrupt manifest becomes `manifest_error` while the rest of the report is still returned; attribute names resolved through resource IDs so scrambled string pools still work) and reports package, versions, SDK levels, `debuggable`, `allowBackup`, effective `usesCleartextTraffic`, `networkSecurityConfig`, permissions, application class and `meta-data`, all components with `exported` (and its source: explicit, intent filter or legacy provider default) and intent filters, native libraries per ABI (size, stored or compressed, SHA-256 prefix), `classes*.dex` counts, v1 signer files and v2/v3 signing-block presence (no certificate validation) and split APK hints. The decoder is checked against a manifest compiled by the Android SDK's `aapt2` (`tests/fixtures`).
- Added `elf_info`: ELF header, SONAME, `DT_NEEDED`, RPATH/RUNPATH, build-id, the Android ident note (API level, NDK version), compiler strings, protections (PIE, NX, RELRO none/partial/full, `BIND_NOW`, stack canary, FORTIFY, text relocations, RWX, stripped), `DT_INIT`/`DT_FINI` and init/fini/preinit array entries resolved to function names from the relocated program, sections with size and entropy, dynamic import and export counts and packer hints. Errors clearly on non-ELF programs.
- Added `jni_natives`: static `Java_*` exports decoded per the JNI name-mangling rules (overloads, `_1 _2 _3 _0xxxx` escapes), `JNI_OnLoad`/`JNI_OnUnload`, and dynamically registered `JNINativeMethod` tables found by scanning initialized memory for pointer triples (name, JNI signature, code), with the code that references each table and the first call after it (normally `RegisterNatives`).
- Added `jni_apply_types` (writes, one transaction, idempotent): defines `JNIEnv`, `JavaVM`, `JNINativeInterface` (236 slots in the order of the JNI specification up to JNI 24, checked slot by slot against the JDK 25 header and the NDK's header), `JNIInvokeInterface`, `JNINativeMethod`, `jvalue` and the `j*` types under `/JNI` (own declarations, no third-party header), and sets prototypes for `Java_*` exports, `JNI_OnLoad`/`JNI_OnUnload` and registered implementations. `GetEnv` and `AttachCurrentThread` take `JNIEnv **`, so the decompiler types the local that receives the environment. Thunks are skipped because a prototype would land on a function others may share. The decompiler then prints `(*(*env)->FindClass)(env, ...)` instead of `(**(code **)(*param_1 + 0x30))(...)`. The default catalog has 64 tools.
- `file_inspect`'s hint for an APK now points at `apk_inspect`, `elf_info` and `jni_natives`. The bounded zip member reader moved from `ipa.py` to `archives.read_member`.

CI
- Fixed the publish workflow's schema-digest step and added a container test for the ticketed upload, analysis, and download flow.

Merged from main (20261019.1, 20261019.2 and the unreleased work after them)
- CI: pull requests and pushes to `main` run the tests and `ruff check` on Python 3.11–3.13 (`ci.yml`); releases are published only from `v<VERSION>` tags on `main`, after the source tests and a container end-to-end test, and only when `VERSION` is newer than every published version; a daily `apt-pin-check.yml` run checks the runtime apt pins.
- Runtime apt pins moved to the packages this image runs: `openjdk-25-jre-headless=25.0.5.1+2-1~24.04.1`, `python3.12=3.12.3-1ubuntu0.18` and `python3.12-venv=3.12.3-1ubuntu0.18` (main's OpenJDK 21 and 3.12.3-1ubuntu0.17 pins no longer resolved, which turned the daily check red). Build stages, including `ghidra-patch`, stay unpinned.
- Security: `uv` is pinned to 0.13.13 by hash in `tools/uv-requirements.txt` (fixes the advisory for uv < 0.13.4), and `certifi` is upgraded to 2026.11.20 in `uv.lock` (advisory for certifi < 2026.10.18). `pyyaml` joins the dev dependencies for the workflow tests. `requires-python` stays `<3.14`.
- Errors that reach MCP clients no longer show host paths, now also for this branch's tools. A missing Ghidra installation, an unreadable or invalid `application.properties`, an input path outside `GHIDRA_MCP_INPUT_ROOT` and a missing input binary return path-free messages (a missing binary echoes the path the client sent) and log the paths on `ghidra_mcp.runtime`. Any other error whose text looks like a host path or names a configured root reaches the client as `<ErrorType>：错误详情包含服务端路径，已对客户端隐去，完整信息见服务端日志`, with the full text logged on `ghidra_mcp.server`. The check is deliberately conservative: a foreign error containing an `http(s)://` URL or a Ghidra category path such as `/Demangler/foo` is hidden the same way. Clients that match on the old error text need updating.
- The minimum-version error names Ghidra 12.2.0 and why: the dyld_shared_cache import options and Swift analysis this server uses, plus the 12.1.3 security fixes (GP-7064 path traversal in XML `*.bytes` import, GP-7061 ELF import regression).
- SIGTERM (including `docker stop`) now drains before exit: uvicorn shuts down gracefully, analysis jobs are cancelled and recorded as `interrupted`, running tool calls finish, `close_all` saves and closes every program, and the process exits with status 143. Previously the JVM's own SIGTERM handler ended the process without `close_all`. A second SIGTERM during the drain is ignored; the drain has no time limit. Saving on shutdown is best effort (see the Shutdown section in the README for the JVM start-up window, SIGINT and SIGHUP). `close_all` also no longer runs beside tool calls still running on other workers.
- The JVM starts on a short-lived helper thread that detaches before it ends, so a JVM-owned thread can no longer block process exit. Every thread that calls into Java (the tool pool, the analysis pool, and the control pool, which cancels analysis monitors) sets the system class loader (`GhidraClassLoader`) as its Java context class loader before each call, so Java code that uses the context class loader without a null check works, and Java threads Ghidra starts from them inherit it.
- A program-level tool call cancelled on the client side now keeps its program's turn until its worker call actually finishes, so a cancelled call can no longer overlap the next call on the same program. When an event loop is closed while one of its calls waits for a turn, the turn passes to the next caller instead of staying held.
- `server.max_workers` and `GHIDRA_MCP_MAX_WORKERS` from 20261019.2's worker pool are replaced by `ghidra.tool_workers` / `GHIDRA_MCP_TOOL_WORKERS` and `ghidra.analysis_workers` / `GHIDRA_MCP_ANALYSIS_WORKERS`; setting the old names is a startup error that names the new ones. Main's shared-read program gates are replaced by this branch's per-program FIFO turns, so calls on one program run one at a time, reads included.
- The stdio-only parts of main's shutdown work (the interruptible stdin reader and exit on stdin EOF) are not carried over; the service is HTTP-only.

## 20261019.2

- **Breaking change for self-hosted installations:** raised the minimum supported Ghidra version from 12.1.2 to 12.1.3. `ghidra-mcp` now refuses to start the JVM against Ghidra 12.1.2 or older and reports the detected version, the installation directory, the minimum version, and the reason. Ghidra 12.1.3 fixed a potential path-traversal vulnerability when importing XML `*.bytes` files (GP-7064) and an ELF importer regression introduced in 12.1.2 that could fail when processing the dynamic GNU hash table and symbol table (GP-7061). Upgrade Ghidra and point `GHIDRA_INSTALL_DIR` at the new installation before upgrading `ghidra-mcp`.
- Upgraded the Ghidra bundled in the container image from 12.1.2 to the official 12.1.4 release (`ghidra_12.1.4_PUBLIC_20260921.zip`, SHA-256 `ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db`). Ghidra 12.1.4 also fixes a potential `DomainObjectLockedException` (GP-7190), potential stack overflows in the OMF and PE loaders (GP-7173, GP-7205), and stops loading libraries whose location a binary specifies with a UNC path (GP-7176).

## 20261019.1

- Security: upgraded `mcp` 1.28.1 → 1.30.0 to fix GHSA-84m7-p3x7-pcfv / CVE-2026-59951 (stateful Streamable HTTP sessions were never reclaimed, allowing unbounded memory growth), and raised the minimum supported `mcp` to 1.30.
- Security: upgraded the transitive dependencies `pyjwt` 2.13.0 → 2.15.1 and `cryptography` 49.0.0 → 50.0.2 to clear published advisories.
- Explicitly set `AuthSettings.validate_token_resource=False` for the static Bearer token verifier; behavior is unchanged and the new `mcp` deprecation warning is silenced.
- Behavior change from the `mcp` 1.30 defaults in Streamable HTTP mode: request bodies larger than 4 MiB are rejected with HTTP 413, stateful sessions with no request in flight for 30 minutes are closed (an open GET stream keeps a session alive; requests to an expired session get HTTP 404 and the client must initialize again), and at most 10,000 sessions are kept at once (new sessions beyond that get HTTP 503). ghidra-mcp does not override these defaults.
- Capped `requires-python` at `<3.14` because `pyghidra` 3.1.0 pins `JPype1==1.5.2`, which publishes no CPython 3.14 wheels; supported versions are Python 3.11–3.13, and `.python-version` pins local development to 3.12.

## 20260722.6

- Moved detailed user documentation to the GitHub Wiki and made the remaining repository documentation English-first.
- Removed the clean-room charter and obsolete development-stage specification, source, and verification documents.
- Added a task-oriented Wiki with getting-started, tool catalog, and operations pages.

## 20260722.5

- Added a GHCR publication workflow pinned to exact action commits. Pushes to `main` build `linux/amd64` without cache, publish version and `latest` tags, and verify health metadata against the remote digest.
- Made the English README the primary entry point and added an independent Chinese README.
- Added Python package metadata for the README, project links, issue tracker, and container image.

## 20260722.4

- Licensed original project code under Apache License 2.0 and included the standard license and `xjoker` attribution in source archives, wheels, and container images.
- Added public contribution and security-reporting policies and MCP client configuration examples.
- Removed hard-coded release versions from documentation.

## 20260722.3

- Added standard MCP `ToolAnnotations` to tool contracts and included them in the schema digest.
- Marked `program_close` as a non-idempotent mutation that removes the active session while preserving save-first behavior and keeping the session open when saving fails.
- Upgraded the development test dependency to pytest 9.1.1 to resolve a medium-severity temporary-directory advisory.

## 20260722.2

- Made `instructions_list` report requested and effective start addresses and skipped byte counts, with optional strict start validation.
- Made `function_get` distinguish function-body membership from unassigned addresses and added `function_body_add` for confirmed detached continuation ranges.
- Added bounded pseudo-disassembly to `references_list` for direct references into undefined control-flow-flattening code islands, including coverage, source, and confidence metadata.
- Made `control_flow_graph` distinguish static default flow from analyzer-inferred computed flow.
- Added tool contract versions to the schema digest so clients can detect incompatible response changes.

## 20260722.1

- Implemented a single-process PyGhidra MCP server from an empty Git history.
- Added 34 program, navigation, analysis, inspection, and transactional mutation tools.
- Added local stdio and Bearer-authenticated Streamable HTTP transports.
- Added layered configuration, persistent projects, health metadata, and a non-root `linux/amd64` image.
- Added original symbolic, stripped, and control-flow-heavy ELF fixtures with real Ghidra tests.
- Set Ghidra 12.1.2 as the security baseline and reject unknown or older installations before JVM startup.
- Added native Ghidra undo on save failure, bounded decompilation output, cancellable analysis deadlines, and strict HTTP input/public-URL boundaries.
