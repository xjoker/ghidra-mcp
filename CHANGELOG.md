# Changelog

## 20261205.1

Platform
- Upgraded the container to Ghidra 12.2 (`ghidra_12.2_PUBLIC_20261016.zip`, SHA-256 pinned) on OpenJDK 25, which Ghidra 12.2 requires. Installations older than 12.2 are rejected before JVM startup.
- Upgraded PyGhidra to 3.2.0 (bundled with Ghidra 12.2), JPype1 to 1.8.1, the MCP SDK to 1.30.0, and pytest to 9.2.0.
- Removed the stdio transport. The service always runs Streamable HTTP; a leftover `GHIDRA_MCP_TRANSPORT` or `server.transport` fails at startup. `GHIDRA_MCP_INPUT_ROOT` is now optional.
- HTTP bearer tokens are declared not RFC 8707 resource-bound, keeping current authentication behavior ahead of the MCP SDK 3.0 default change.

File transfer
- Files move over HTTP, never through MCP. `file_upload_create` and `file_download_create` issue short-lived tickets for `PUT`/`GET /files/{file_id}`; the MCP bearer token is not accepted there. Uploads can declare size and SHA-256, are written atomically, and keep their sanitized original name. Downloads support `Range`.
- Added `file_list` and `file_delete`, plus `GHIDRA_MCP_TRANSFER_TTL_SECONDS` and `GHIDRA_MCP_MAX_UPLOAD_BYTES`.
- Unfinished upload slots expire with the ticket TTL and are swept at startup and on each new upload; at most 256 can be pending. An upload whose ticket expires mid-stream is aborted. Total disk use is bounded only by the volume, so size `/data/projects` accordingly.
- `program_open` takes exactly one of `file_id` or `binary_path`; `binary_path` requires an input root.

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

CI
- Fixed the publish workflow's schema-digest step and added a container test for the ticketed upload, analysis, and download flow.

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
