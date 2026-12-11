# Ghidra MCP

[English](README.md)

面向 headless 逆向分析的单进程 MCP 服务。Python 进程通过 PyGhidra 启动 JVM、管理持久化 Ghidra 项目，并向 AI 客户端暴露 66 个任务导向工具。

> 安全支持基线是 Ghidra 12.2+，更低版本会在启动 JVM 前被拒绝。容器镜像内置 Ghidra 12.2（OpenJDK 25）。服务只以 Streamable HTTP 运行（没有 stdio 模式），必须配置 Bearer token。公开 URL 可以是 `http://` 或 `https://`，不限主机。

## 项目状态

项目原创代码采用 Apache License 2.0。Ghidra、PyGhidra、MCP SDK 及其他第三方组件继续适用各自许可证。

本服务适合受控环境中的 headless 静态分析，不是多租户沙箱。Ghidra 会解析不受信任二进制，HTTP token 持有者可以调用分析和写入工具。部署时应使用隔离容器、独立持久卷（可选只读输入挂载）和最小网络权限。

## 性能基线：原版 Ghidra 12.2 vs 补丁版 Ghidra 12.2

在 64 vCPU Linux 宿主机、相同 JDK 25 与同一份官方 NSA `Ghidra 12.2` 基础 JAR（`ghidra_12.2_PUBLIC_20261016.zip`）上，仅切换本项目补丁层（`/opt/ghidra/Ghidra/patch/ghidra-mcp-patch.jar`，清单见 [`docker/ghidra-patch/patches.toml`](docker/ghidra-patch/patches.toml)）与 JVM/DB 调优（Generational ZGC + 可配 `BufferMgr` 缓存）的纯引擎 A/B 实测结果：

| 测试项 / 对应补丁 | 原版 Ghidra 12.2 | 补丁版 Ghidra 12.2 | 实测提升 |
| :--- | ---: | ---: | :--- |
| **`ConcurrentQ.cancelAllTasks()`**（50,000 任务，`Generic.jar`） | 2,518.57 ms ($O(N^2)$) | **11.07–11.66 ms** ($O(N)$) | **216×–227×** *（500k：~2 小时 → 11.7 ms）* |
| **`SwiftNativeDemangler`**（200 个符号，`SwiftDemangler.jar`） | 1,109.20 ms *（200 次子进程）* | **34.19 ms** *（批量预载）*<br>**6.68 ms / 1,000 符号** *（`libswiftCore.so`）* | **32.4×** *（进程内 **>800×**）* |
| **`MemoryMapDB` 16 线程并发查询**（320,000 次，PR #10455） | 11,562.48 ms *（全局锁重建）* | **4,096.90 ms** *（`volatile` 无锁视图）* | **2.82×** *（含 JPype 桥接开销）* |
| **全程序索引导出**（`FastIndexExporter.java` vs 原生 API） | 115.87 ms *（400 条）* / 分钟级 *（30 万+）* | **42.85 ms** *（400 条）* / **2.33 s** *（8.2 万条）* | **2.7×（小表）→ 47×–60×（大表）** |
| **43 MiB Go ELF `fast` 自动分析**（`/usr/bin/containerd`） | **602.9 s 超时卡死** *（127% 单核）* | **79.01 s 完成** *（峰值 521.4% CPU）* | **>7.6× 且消除卡死** |
| **32 路并发反编译**（43 MiB `containerd`） | Wall 9.47 s *（p95 8.65 s）* | **Wall 0.70 s** *（p95 614 ms）* | **Wall 13.5× / p95 14.1×** |
| **3.55 GB DB 常驻内存**（233 MiB Mach-O / 1.09M 函数） | 4 MiB DB 缓存 / 16.7 GiB RSS（G1GC） | **256 MiB+ DB 缓存 / 7.5 GiB RSS**（ZGC） | **RSS -55% / cgroup -58%** |
| **小型 1.26 MiB C ELF 默认分析**（`/usr/bin/bash`，2,747 函数） | 50.26 s *（2,747 函数）* | 54.51 s *（2,747 函数）* | **~1.0× 持平** *（零回归）* |

> **说明**：无 Swift/ObjC、无高并发、无大库缓存抖动的小型 C 程序保持 ~1.0× 持平且函数识别数完全一致。补丁层同时回移了上游 Ghidra 稳定性修复（`OneShotAnalysisCommand` PR #9911 内存泄漏修复、`CallFixupAnalyzer` PR #10394）并在 `DecompilerConcurrentQ` 中隔离单函数反编译崩溃。

## 容器镜像

镜像发布 `linux/amd64`（主要目标）和 `linux/arm64` 两个架构，由同一个 `Dockerfile` 构建，拉取同一个 tag 时 Docker 会自动选择匹配的架构。仓库包含 GitHub Actions 发布流程：推送与根目录 `VERSION` 文件一致的发版 tag `v<VERSION>` 时，在各架构的原生 runner 上以 `--no-cache` 分别构建，对推送后的每个镜像核验 `/health`，合并为一个多架构 manifest 并核验合并后的候选，再向 GHCR 推送版本标签和 `latest`。

Ghidra 12.2 只随包提供 x86_64 的原生程序（反编译器、sleigh、`lzfse`、GNU demangler）。`linux/arm64` 镜像在构建阶段用安装包自带的 Gradle 原生构建（固定 Gradle 发行包并校验 SHA-256）从 Ghidra 自带源码编译它们，所以 arm64 上的反编译器是原生的，不是模拟的；`linux/amd64` 镜像沿用随包提供的二进制，不做改动。Swift demangler 使用 swift.org 为各架构发布的 Ubuntu 24.04 官方工具链，以 SHA-256 固定。

**Apple Silicon 与其他 arm64 主机。** 在 Docker 里运行 arm64 镜像，不要在宿主机安装 Ghidra 或 JDK。不要加 `--platform`（或写 `--platform linux/arm64`），让 Docker 运行原生变体；在 Apple Silicon 上用 `linux/amd64` 会走模拟，慢数倍。要得到生产环境的数字，请在 amd64 上运行。

首次发布并把 GHCR package 可见性设为 public 后，可匿名拉取：

```bash
docker pull ghcr.io/xjoker/ghidra-mcp:latest
```

GHCR 新建容器 package 默认可能是 private。Workflow 成功不等于已经能匿名下载，必须再用未登录环境执行 `docker pull` 验证。

启动服务：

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
  -v /absolute/path/to/binaries:/data/input:ro \
  ghcr.io/xjoker/ghidra-mcp:latest
)
```

隐藏输入可避免 token 值进入 shell history。拥有 Docker daemon 权限的用户仍可查看容器环境变量，因此必须限制 daemon 访问。

客户端连接 `http://127.0.0.1:8765/mcp` 并发送 `Authorization: Bearer <token>`。公开健康检查位于 `http://127.0.0.1:8765/health`。

从源码构建时，把 `<VERSION>` 替换为根目录 `VERSION` 文件的值，并构建你要运行的架构（省略 `--platform` 即构建 Docker 宿主机的架构）：

```bash
docker buildx build \
  --platform linux/amd64 \
  --no-cache \
  --load \
  --build-arg GIT_COMMIT=<完整 Git commit> \
  --build-arg VERSION=<VERSION> \
  -t ghidra-mcp:<VERSION> .
# Apple Silicon 或其他 arm64 主机改用 --platform linux/arm64（原生构建，会编译 Ghidra 原生程序）
```

首次构建 arm64 还要编译 Ghidra 原生程序，多花几分钟，之后会复用层缓存。`--load` 一次只能载入一个架构；同时发布两个架构用 `docker buildx build --platform linux/amd64,linux/arm64 --push ...`，或交给发布流程。

不同客户端的字段名和配置位置可能不同：配置 `/mcp` URL 和 Bearer header 即可。本项目不暴露 Ghidra GUI 自动化。服务只以 Streamable HTTP 运行，没有 stdio 模式。

## 文件传输

文件字节不经过 MCP：客户端先调用 MCP 工具获取短期票据，再用 `curl` 通过普通 HTTP 传输。票据不是 MCP token，`/files/*` 也不接受 MCP token。

```bash
# 1. MCP：file_upload_create(filename="app.bin", size_bytes=1234, sha256="<hex>")
#    返回 file_id、url、headers 和示例命令，例如：
curl -fsS -T ./app.bin -H 'Authorization: Bearer <票据>' https://mcp.example/files/<file_id>
# 2. MCP：program_open(file_id="<file_id>")
# 3. 下载：file_download_create(file_id) 返回 GET 票据，然后
curl -fsS -OJ -H 'Authorization: Bearer <票据>' https://mcp.example/files/<file_id>
```

票据有效期为 `GHIDRA_MCP_TRANSFER_TTL_SECONDS`（默认 900 秒），期内可重试；上传槽位只能成功填充一次（再次上传返回 409）。上传受 `GHIDRA_MCP_MAX_UPLOAD_BYTES` 限制，并按声明的大小与 SHA-256 校验，原子发布。文件保存在存储根目录下的 `files/`，随项目卷持久化。存储的文件保留净化后的原文件名（`files/<file_id>/data/<name>`），因此 Ghidra 项目名有意义。没有自动清理。

### Ghidra 能加载的任何文件：IPA、APK、.so、Mach-O、ELF、PE、DEX、原始镜像

每个存储文件在上传完成时按字节识别格式（本版本之前存储的文件在首次使用时识别）：`macho`、`macho_fat`（含各切片）、`elf`（位数、字节序、机器、`e_type`、OS ABI）、`pe`（机器、PE32/PE32+、exe/dll）、`dex`（版本）、`dyld_cache`，zip 家族的 `apk`、`ipa`、`aar`、`jar`、`zip`，或 `unknown`。

```bash
# 上传 APK（.ipa、.so、.dylib、.exe、.dex、固件镜像流程相同）
size=$(stat -c %s app.apk 2>/dev/null || stat -f %z app.apk)
digest=$(shasum -a 256 app.apk | cut -d' ' -f1)
# MCP：file_upload_create(filename="app.apk", size_bytes=$size, sha256="$digest")
curl -fsS -T ./app.apk -H 'Authorization: Bearer <上传票据>' https://mcp.example/files/<apk_id>
# MCP：file_inspect(file_id="<apk_id>")            -> 格式 apk、按 ABI 分组的原生库、成员列表
# MCP：program_open(file_id="<apk_id>", member="lib/arm64-v8a/libnative.so")
# MCP：program_open(file_id="<ipa_id>", member="Payload/App.app/App", fat_arch="arm64")
# 要下载或保留成员时先取出：
# MCP：archive_extract(file_id="<apk_id>", paths=["lib/arm64-v8a/libnative.so"])  -> <so_id>
# MCP：file_download_create(file_id="<so_id>")
curl -fsS -OJ -H 'Authorization: Bearer <下载票据>' https://mcp.example/files/<so_id>
shasum -a 256 libnative.so   # 与 archive_extract 返回的 sha256 比对
```

| 工具 | 用途 |
| --- | --- |
| `file_inspect` | 只读，不启动 Ghidra。返回识别出的格式、文件来源与下一步提示。zip 家族压缩包另返回按魔数判定可加载的成员（Mach-O、ELF、PE、DEX、dyld 缓存与嵌套 zip；每个成员只读 4 KiB），含路径、大小与格式，带 `total` 与 `next_offset` 分页，可用 `contains` 过滤；IPA 另返回主可执行文件；APK 或 AAR 另返回按 ABI 分组的 `lib/<abi>/*.so`。 |
| `archive_extract` | 把 IPA、APK、AAR、JAR 或 zip 中最多 32 个成员复制为存储中的 `extracted` 文件，并记录 `parent_file_id` 与 `member`。幂等：同一压缩包的同一成员返回同一个文件（`reused: true`）。成员不存在时报错并给出相近的成员名。 |
| `program_loaders` | Ghidra 12.2 的 `LoaderService` 为一个文件、压缩包成员或胖二进制切片给出的加载规格：加载器类名（原样作为 `program_open` 的 `loader`）、显示名、语言、编译器规格、`preferred`（排在前面）与镜像基址，可分页、可用 `contains` 过滤。Raw Binary 会列出全部语言。 |
| `file_list` | 已完成的文件，从新到旧，可按 `kind`、`format`、`parent_file_id` 或文件名子串过滤；每行含格式摘要、大小、SHA-256、创建时间、来源压缩包与成员。 |
| `file_delete` | 删除一个文件。从它提取的文件自成一体，会保留并列在 `children_kept` 中；`include_children=true` 时一并删除。其中任一文件仍有程序会话打开时整体拒绝，不删除任何文件。 |

`program_open(file_id, member=...)` 先幂等地提取该成员，再像普通上传一样打开；`fat_arch` 等选项作用于该成员，按内容复用项目照常生效。结果、`program_list` 与 `program_info` 返回 `source`：存储文件为 `{file_id, member}`（提取所得的文件指回压缩包与成员），输入根目录的文件为 `{binary_path}`。IPA、AAR、JAR 或普通 zip 不带 `member` 打开会报错并给出提示；APK 不带 `member` 时交给 Ghidra 的 `ApkLoader`，载入其 DEX 代码。

原始镜像没有头部。先用 `program_loaders(file_id, contains="AARCH64")` 选语言，再 `program_open(file_id, language_id="AARCH64:LE:64:v8A", base_address="0x100004000")`。`base_address` 选用 Raw Binary 加载器（`loader="BinaryLoader"`），必须同时给 `language_id`，并计入项目身份，不同基址各有独立项目。

## 改进输出、补丁与导出

| 工具 | 用途 |
| --- | --- |
| `function_signature_set` | 应用 C 原型，如 `int checkPin(NSString *pin)`；名称不同时一并重命名。未知类型名会被点名拒绝。 |
| `variable_update` | 按反编译器显示的名称（`local_18`、`param_1`、`uVar3`）重命名或重设变量类型。 |
| `data_type_define` | 把 C 的 `struct`、`union`、`enum`、`typedef` 和函数 typedef 声明解析进指定目录（默认 `/mcp`），同名类型被替换。 |
| `equate_set` | 给常量操作数命名（`kSecAttrAccessible...`、errno、ioctl 编号）。 |
| `memory_patch` | 用字节（`bytes_hex`）或汇编（`assembly`，如 `mov w0,#0; ret`）改写内存并重新反汇编。破坏性操作，返回 `old_bytes` 以便还原。 |
| `program_export` | 导出 `c`、`header`、带补丁的原始 `binary`（`<name>.patched.<ext>`），或 `gzf`（整个 Ghidra 程序，含分析结果、命名、注释与类型，`<name>.gzf`）到文件存储，再用 `file_download_create` 取回。C 导出会反编译全部函数，可能很慢，由 `timeout_seconds` 限制。 |

每次写入都在单个 Ghidra 事务中完成并保存，同时返回修改前后的值。**并发写回安全：**服务端为每个 `program_id` 维护独立的 Phase-Fair RWLock（`ProgramLocks`），同一 `program_id` 上的并发 `edit` 写回严格按 FIFO/阶段公平队列串行落盘（支持 15+ 并行 Agent 同时写回而无数据库损坏或事务交错），不同 `program_id` 的写入完全并行，只读查询则通过 MVCC 快照免锁直读或阶段公平排队执行，不会被写队列饿死。

## IPA 导入

用常规文件传输流程上传已解密的 `.ipa`，然后：

| 工具 | 用途 |
| --- | --- |
| `ipa_inspect` | 只读，不启动 Ghidra。返回应用配置（bundle id、版本、最低系统、URL scheme、queried schemes、ATS、后台模式、权限用途描述，以及来自代码签名与 `embedded.mobileprovision` 的 entitlements 与 associated domains），以及包内每个 Mach-O（主可执行文件、框架、dylib、App 扩展、Watch 应用）的架构与各架构的 FairPlay 加密状态；任一组件仍被加密时顶层给出 `encrypted` 与警告。 |
| `dyld_cache_images` | 除链接子缓存外只读，不启动 Ghidra。输入已上传的 `dyld_shared_cache_*` 基础文件，以及可选的子缓存 `file_id` 列表（`subcache_file_ids`）；把每个子缓存以原文件名链接到基础文件旁（幂等；文件名与头部 UUID 必须与基础头部的某个条目一致），返回缓存头部（架构、平台、系统版本、uuid、要求的与缺失的子缓存），以及可分页、可用 `contains` 过滤的镜像列表（安装路径与地址）。 |

用 `program_open(file_id=<ipa>, member=<ipa_inspect 给出的路径>)` 打开组件，或用 `archive_extract` 取出组件。对 `.ipa` 本身调用 `program_open` 会立即失败并指出主可执行文件。大于 `GHIDRA_MCP_MAX_UPLOAD_BYTES` 的成员与超过 20 万个条目的压缩包会被拒绝。

## iOS 与 Mach-O 分析

`macho_info` 汇总 Mach-O 程序的 CPU 类型与子类型、平台与最低系统版本、依赖库、rpath、UUID、代码签名中的 entitlements，以及二进制是否仍被 FairPlay 加密（`cryptid != 0`）。`objc_classes` 列出 Objective-C 类、协议与分类及其选择子和实现地址（dyld 缓存镜像默认只列本镜像自己的类，设置 `include_added_components` 才包含一并导入的组件）。`objc_xrefs` 通过 `__objc_selrefs` 与 arm64 的 `objc_msgSend$<selector>` 桩找出发送某个选择子的代码，以及实现它的类与分类。`swift_types` 基于 Ghidra 的 Swift 元数据解析列出 Swift 的 class、struct、enum、协议与协议遵循，含字段、vtable 方法与重写；Ghidra 以类型名为键，不同模块的同名类型会合并为一个。`swift_demangle` 批量还原重整名。`imports_exports_list` 分页列出外部库、导入符号与导出入口。`program_info` 还会返回源语言、Swift demangler 是否可用（`swift_demangler_available`）、创建项目的 Ghidra 版本，以及对 12.2 之前创建的项目给出 `reanalysis_recommended`。

`program_open` 支持可选的 `language_id`、`compiler_spec_id` 和 `loader` 覆盖（`loader` 是 `program_loaders` 给出的加载器类名，如 `MachoLoader`）。通用（胖）Mach-O 必须用 `fat_arch`（如 `arm64`、`arm64e`、`x86_64`，按 CPU 子类型区分）打开；未指定时调用失败并列出可用切片。每个切片和每种覆盖组合各有独立项目。

系统框架（UIKit、Security、libobjc 等）只存在于 `dyld_shared_cache` 中。上传基础文件和 `dyld_cache_images` 列出的全部子缓存（合计约 2 到 5 GB，每个文件各用一张 `file_upload_create` 票据），把子缓存的 `file_id` 传给 `dyld_cache_images` 直到 `ready` 为 true，再调用 `program_open(file_id=<基础文件>, dyld_image="/System/Library/Frameworks/Security.framework/Security")`。镜像经 Ghidra 12.2 的 `DyldCacheExtractLoader` 导入，并带入 libobjc、常量数据、只读数据与文本桩以改善分析；项目名为 `<缓存名>@<镜像名>`。`dyld_image` 与 `fat_arch` 互斥，子缓存缺失或镜像不存在会在启动 Ghidra 前报错。基础文件位于 `GHIDRA_MCP_INPUT_ROOT` 内且子缓存在其旁边时，也可用 `binary_path`。

镜像内置固定版本 Swift 6.4.3 工具链中的原生 `swift-demangle`（约 12 MB：可执行文件加 `libswiftCore.so`）并设置 `GHIDRA_SWIFT_DEMANGLER`，因此 Ghidra 12.2 分析时会还原 Swift 符号。镜像之外请把 `GHIDRA_SWIFT_DEMANGLER` 设为 `swift-demangle` 的路径；未设置时 Swift 名称保持重整状态，`swift_demangle` 会报告缺少该变量。

## Android APK 与原生库

按常规文件传输流程上传 `.apk` 后：

| 工具 | 用途 |
| --- | --- |
| `apk_inspect` | 只读，不启动 Ghidra。用纯 Python 解码二进制 `AndroidManifest.xml`（有界；清单损坏时在 `manifest_error` 里说明原因，其余字段照常返回），返回包名、版本、最低与目标 SDK、`debuggable`、`allowBackup`、按规则解析后的 `usesCleartextTraffic`、`networkSecurityConfig`、权限、应用类、application 下的 `meta-data`，以及每个 activity、service、receiver、provider 的 `exported`（附来源：显式、intent-filter 推断或 provider 旧版默认）、权限、进程与完整 intent-filter；另有按 ABI 分组的原生库（大小、是否未压缩存储、SHA-256 前缀）、`classes*.dex` 头部计数、签名证据（v1 的 `META-INF` 签名文件，v2/v3 签名块是否存在；不校验证书）与拆分 APK 线索。 |
| `elf_info` | 只读。ELF 位数、字节序、机器、`e_type`、SONAME、`DT_NEEDED`、RPATH/RUNPATH、build-id、Android 标识注记（API 级别、NDK 版本）、编译器串、保护措施（PIE、NX、RELRO none/partial/full、`BIND_NOW`、栈保护、FORTIFY、文本重定位、RWX 段、是否 strip）、`DT_INIT`/`DT_FINI` 与 `init_array`/`fini_array`/`preinit_array` 各项（取自重定位后的映像并还原为函数名）、程序头、带大小与熵的节、动态导入导出符号数，以及加壳提示（节头缺失、代码熵过高、几乎没有导入、RWX、UPX 标记、入口点在代码之外）。 |
| `jni_natives` | 只读。按 JNI 名称转义规则（`_1`、`_2`、`_3`、`_0xxxx`）把静态 `Java_*` 导出还原为 Java 类、方法与参数类型（只有带 `__` 的长名才有参数列表）；`JNI_OnLoad`/`JNI_OnUnload`；以及动态注册的 `JNINativeMethod` 表：在已初始化内存里扫描 `{name, signature, fnPtr}` 三元组（字符串须是合法方法描述符），给出每项的实现与函数，以及引用该表的代码和其后第一条调用（通常是 `RegisterNatives`）。运行时才在栈或堆上拼出的表找不到。 |
| `jni_apply_types` | 写入，单个事务，已保存，幂等。在 `/JNI` 下定义 `JNIEnv`、`JavaVM`、`JNINativeInterface`（按 JNI 规范顺序共 236 个槽，到 JNI 24）、`JNIInvokeInterface`、`JNINativeMethod`、`jvalue` 与 `j*` 类型，再设置原型：带解码参数的 `Java_*` 导出、`JNI_OnLoad`/`JNI_OnUnload`，以及按签名得到原型的动态注册实现（默认的 `FUN_` 名改为 `jni_<方法>_<地址>`）。跳转桩（thunk）会被跳过。之后反编译器显示 `(*(*env)->FindClass)(env, ...)`，而不是 `(**(code **)(*param_1 + 0x30))(...)`。 |

用 `program_open(file_id=<apk>, member=lib/arm64-v8a/libfoo.so)` 打开库，等分析完成后依次调用 `elf_info`、`jni_natives`、`jni_apply_types`。名称里没有 `__` 参数列表的静态导出（于是没有参数类型）只会被标成 `(JNIEnv *env, jobject thiz)`；静态方法与实例方法无法从名称区分，第二个参数一律是 `jobject`。

## 异步分析流程

`program_open(file_id | binary_path, analyze=true)` 会先同步建立并持久化基础项目，然后快速返回 `program_id`、`analysis_job_id` 和 `queued` 状态。之后轮询 `analysis_status(analysis_job_id)`，直到状态进入 `completed`、`failed`、`cancelled` 或 `interrupted`。以 `analyze=false` 打开时只返回程序信息；也可稍后调用 `analysis_start(program_id)`。`analysis_profile`（默认 `fast`，或 `full`）决定运行哪些分析器，见下文“大型应用”；任务运行时 `analysis_status` 还会返回实时 `progress`（当前分析器消息、进度、最大值、已运行秒数）。

客户端请求超时或断线不代表分析停止，持久化的 `analysis_status` 才是状态真相源。`analysis_cancel` 是协作式取消：排队任务会立即取消，运行中的任务先进入 `cancelling`，待 Ghidra monitor 响应后进入终态。分析只阻塞被分析的那一个程序：该程序上的工具会快速返回 `program_busy`（指明 `analysis_job_id`），不会静默排队到客户端超时；其他程序上的工具照常运行；`analysis_status`、`analysis_cancel` 和 `/health` 始终可用。

活跃分析期间不能关闭对应程序。需要关闭时，先调用 `analysis_cancel`，轮询到终态，再调用 `program_close`。Streamable HTTP 当前是单 token、单租户服务；使用同一 token 的连接共享分析任务和状态。

## 大型应用

大型 iOS 应用分析耗时很长，服务既不让 AI 干等，也不重复做同样的工作。

- **fast 档位（默认）。** `program_open(..., analysis_profile="fast")` 与 `analysis_start(program_id, profile="fast")` 运行 Ghidra 默认分析器，但关闭 `Objective-C Message Analyzer`。实测在 21.8 MB 的 Swift/ObjC 应用上它占 71% 的时间（2474 秒中的 1768 秒；关闭后 594 秒）。`profile="full"` 运行全部分析器；`analyzers={"<精确名称>": false}` 逐个开关（未知名称报错并列出相近名称；`analyzers_list` 查看名称、状态与说明）。档位表集中在 `src/ghidra_mcp/analyzers.py`，程序按哪个档位分析会被持久化并由 `program_info` 返回。
- **按需解析 Objective-C 消息。** 以 fast 分析的程序，`decompile_function` 在反编译某个函数前先对该函数运行 Objective-C Message Analyzer（每个函数一次，事务内完成并持久化），`objc_msgSend` 调用因此显示为 `类::选择子`；结果带 `objc_messages_resolved`。`analyzer_run(program_id, analyzer, addresses)` 可对最多 500 个函数批量执行；省略 `addresses` 时作为分析任务对整个程序运行。
- **并行。** 工具（含 `program_open` 的导入）跑在 `GHIDRA_MCP_TOOL_WORKERS` 个线程的线程池，分析任务跑在独立的 `GHIDRA_MCP_ANALYSIS_WORKERS` 线程池（多出的任务保持 `queued`）。Ghidra 导入与分析单个程序大约只用一个核，所以默认值随进程可用的 CPU 数变化：工具取一半（4 到 16），分析取四分之一（2 到 8）。单个大二进制不会因核多而变快；多个程序（IPA 的各个框架、APK 的各个 ABI）可以同时分析。同一程序的调用按顺序一次一个，不同程序并行；程序 A 分析时 AI 可以继续操作程序 B。
- **不重复分析。** 项目身份是字节的 SHA-256 加导入选项（`fat_arch`、`dyld_image`、语言、编译器、loader、`base_address`），与路径无关。同样的字节再次上传或从压缩包再次提取，会复用已有项目及其分析：`program_open` 返回 `already_analyzed`（或正在运行的任务）；本服务已打开该项目时返回同一个 `program_id` 并带 `reused: true`。用 `analysis_start(profile="full")` 把 fast 分析补成 full。
- **批量还原 Swift 符号。** 上游 Ghidra 为每个 Swift 符号启动一个 `swift-demangle` 进程。服务在分析前用一个进程还原全部 Swift 符号，把输出交给打过补丁的 `SwiftNativeDemangler`（`docker/ghidra-patch`，镜像构建时放进 `Ghidra/patch`）；补丁类遇到没有预载的名字仍照旧启动进程。批量输出与逐个调用逐字节相同（在 21.8 MB 应用的全部 9,193 个 Swift 名字上核对过）。在该应用上，fast 分析中的 Swift 还原阶段从约 360 秒降到约 10 秒，整个 fast 分析从 871 秒降到 642 秒（amd64 模拟环境；原生 Linux 上单个进程更便宜，但成本仍随符号数线性增长）。分析日志末尾会写明预载了多少名字、仍启动了多少进程。
- **内存。** `GHIDRA_MCP_JVM_MAX_HEAP` 默认是容器内存的 `70%`（`-XX:MaxRAMPercentage`），也可写绝对值如 `24g`（`-Xmx`）。21.8 MB 应用的峰值堆约 1.2 GB；每个并行分析或反编译都会增加占用，按每个并发分析预留数 GB。`program_info.jvm_max_heap_mb` 显示实际最大堆。
- **在自己的服务器上实测。** `scripts/bench/run.sh <App.ipa>` 用与服务相同的档位和 Swift 批量还原，量导入与分析耗时，并记录各分析器耗时、峰值堆和进程启动代价，见 `scripts/bench/README.md`。上面的数字来自 Apple Silicon 上模拟 amd64。

## 配置

优先级为环境变量 > `.env` > TOML > 默认值。默认 TOML 位于 `data/config/default.toml`。

| 环境变量 | 默认值 | 说明 |
|---|---:|---|
| `GHIDRA_INSTALL_DIR` | 无 | Ghidra 安装目录；必填 |
| `GHIDRA_MCP_ANALYSIS_TIMEOUT_SECONDS` | `3600` | 自动分析期限，范围 1–86400 秒 |
| `GHIDRA_MCP_JVM_MAX_HEAP` | `70%` | JVM 最大堆：容器内存的百分比（`70%`，1–95）或绝对值（`24g`、`2048m`） |
| `GHIDRA_MCP_TOOL_WORKERS` | CPU 数 ÷ 2，4–16 | Ghidra 工具调用线程数，范围 1–16；同一程序仍一次只服务一个调用 |
| `GHIDRA_MCP_ANALYSIS_WORKERS` | CPU 数 ÷ 4，2–8 | 并发分析任务数，范围 1–8；其余保持 `queued` |
| `GHIDRA_MCP_HOST` | `127.0.0.1` | HTTP 监听地址 |
| `GHIDRA_MCP_PORT` | `8765` | HTTP 端口，范围 1–65535 |
| `GHIDRA_MCP_PUBLIC_URL` | 无 | 必填，客户端实际访问的根 URL，也用于生成传输 URL；`http://` 或 `https://`，不限主机 |
| `GHIDRA_MCP_STORAGE_ROOT` | `data/projects` | Ghidra 项目持久化目录 |
| `GHIDRA_MCP_INPUT_ROOT` | 无 | 可选，预置二进制的只读目录，供 `program_open(binary_path)` 使用，符号链接不能越界 |
| `GHIDRA_MCP_AUTH_TOKEN` | 无 | 必填，MCP token，至少 32 个 UTF-8 字节 |
| `GHIDRA_MCP_TRANSFER_TTL_SECONDS` | `900` | 文件传输票据有效期，范围 60–86400 秒（TOML `[transfer] ttl_seconds`） |
| `GHIDRA_MCP_MAX_UPLOAD_BYTES` | `4294967296` | 单文件上传上限（也是 `archive_extract` 或 `program_open(member=...)` 单次调用可从压缩包复制出的最大总量），范围 1 字节–64 GiB（TOML `[transfer] max_upload_bytes`） |
| `GHIDRA_SWIFT_DEMANGLER` | 镜像内已设置 | 原生 `swift-demangle` 的路径；未设置时 Swift 名称保持重整形式。只从环境变量读取 |

`GHIDRA_MCP_TRANSPORT` 与 `GHIDRA_MCP_MAX_WORKERS`（TOML 的 `server.transport` 与 `server.max_workers`）已移除，设置任何一个都会导致启动失败。`GHIDRA_MCP_MAX_WORKERS` 请改用 `GHIDRA_MCP_TOOL_WORKERS` 与 `GHIDRA_MCP_ANALYSIS_WORKERS`。

公开 URL 不能包含 wildcard host、用户信息、查询参数或路径前缀。服务本身只说明文 HTTP；`https://` 公开 URL 只声明客户端使用的地址，前面需要 TLS 反向代理。用 `http://` 时，Bearer token 与传输票据以明文经过网络。敏感值只从环境变量或未跟踪 `.env` 读取；不要把真实 token 写入 TOML、日志、命令历史或 Git。

返回给 MCP 客户端的错误不会出现宿主机路径。ghidra-mcp 自己措辞的错误只回显客户端传入的内容（`binary_path`、`program_id`、地址等）；其他错误的文本只要像绝对路径，或包含配置的 Ghidra、存储或输入根目录，客户端就只会收到 `<错误类型>：错误详情包含服务端路径，已对客户端隐去，完整信息见服务端日志`，完整文本记录在 `ghidra_mcp.server` 日志中。

## 保存、备份与恢复

每次写入都在各自的事务里保存，分析完成后也随程序保存。Ghidra 项目放在 `GHIDRA_MCP_STORAGE_ROOT`（容器里是 `/data/projects` 卷），按文件的 SHA-256 建立，因此重启后再打开同样的字节会直接打开已分析的项目，不会重新导入。服务停止时仍在运行的分析记为 `interrupted`，需要重新开始。

- **单个程序。** `program_export(program_id, format="gzf")` 把程序打包成 Ghidra 打包文件，用 `file_download_create` 下载。恢复时以 `.gzf` 结尾的文件名上传（Ghidra 的 `GzfLoader` 要求这个后缀），再 `program_open(file_id)`。已记录的分析档位随文件一起恢复，所以 `analyze=true` 会返回 `already_analyzed`。
- **整个卷。** `scripts/projects_volume.sh backup <容器> <archive.tar.gz>` 先停止容器（服务保存并关闭所有程序），用镜像自带的 `tar` 打包卷，再启动容器。`scripts/projects_volume.sh restore <容器> <archive.tar.gz>` 用归档替换卷的内容并启动容器。

## 关闭

服务器在收到 SIGTERM（包括 `docker stop`）或 HTTP 传输正常返回时关闭。uvicorn 先优雅关闭：不再接受新连接，并让已在处理的请求结束。随后正在运行的分析任务被取消并记为 `interrupted`（重启后可用 `analysis_start` 重新开始），正在运行的工具调用运行完毕，再执行 `close_all` 尝试保存并关闭所有已打开的程序，最后释放存储根目录锁。SIGTERM 后进程以状态码 143 退出。传输关闭时仍在运行的调用的回复不会再送达，但这些调用会在 `close_all` 之前运行完毕。排空期间再次收到的 SIGTERM 只记日志，然后被忽略。

排空没有时间上限，请给 `docker stop -t`（或编排系统的宽限期）留出足够时间，覆盖预期最长的工具调用（例如 C 导出或大范围的 `analyzer_run`）。宽限期过后的 SIGKILL 会打断排空，届时尚未存盘的工作会丢失。

关闭时的存盘是尽力而为，不是保证：

- 如果关闭时 `close_all` 抛出异常（例如某个程序无法存盘），服务器会记录 traceback，进程以状态码 1 退出。`close_all` 仍会尝试其余所有已打开的程序，但失败的程序不会存盘。
- JVM 启动后大约最初一到两秒内，SIGTERM 仍由 JVM 自己处理：进程立即退出，不排空，也不执行 `close_all`。退出码通常是 143，但 JVM 也可能在启动过程中崩溃并 abort，以状态码 134（SIGABRT）退出，并在工作目录留下一个 `hs_err_pid*.log` 文件。JVM 在第一次 `program_open` 时启动，因此这段时间内还没有已打开的程序。
- SIGINT 和 SIGHUP 不走这套关闭流程。JVM 启动后由 JVM 处理它们，进程以状态码 130（SIGINT）或 129（SIGHUP）退出，不执行 `close_all`。JVM 启动前，SIGHUP 会立即杀死进程；SIGINT 会先停止 uvicorn，再在没有已打开程序的情况下执行 `close_all`。请用 SIGTERM 停止服务器。

## 文档

项目的详细文档以英文为主，统一维护在 [GitHub Wiki](https://github.com/xjoker/ghidra-mcp/wiki)：

- [快速开始](https://github.com/xjoker/ghidra-mcp/wiki/Getting-started)
- [工具目录](https://github.com/xjoker/ghidra-mcp/wiki/Tool-catalog)
- [运维指南](https://github.com/xjoker/ghidra-mcp/wiki/Operations)
- [贡献指南](CONTRIBUTING.md)
- [安全政策](SECURITY.md)

## 开发

当前只支持源码安装和本地构建，尚未声明 PyPI 发布渠道。前置条件：Python 3.11–3.13（`.python-version` 固定为 3.12）、Ghidra 12.2+ 与 JDK 25+、`uv` 和可写的项目目录。

```bash
uv sync --locked --extra dev
uv run --locked pytest -m 'not integration' -q
uv run --locked ruff check src tests scripts
```

持续集成：每个 pull request 和每次推送到 `main` 都会在 Python 3.11、3.12、3.13 上运行单元与契约测试和 `ruff check`（`.github/workflows/ci.yml`）。每日任务（`apt-pin-check.yml`）检查 Dockerfile 中固定版本的运行时 apt 包是否仍可安装，Ubuntu 发布更新后它会变红。CI 从 `tools/uv-requirements.txt` 安装按哈希固定版本的 `uv`。发布即在 `main` 的提交上打 `v<VERSION>` 标签：发布工作流先用只读 token 测试源码、构建镜像并运行容器端到端测试，再确认 `VERSION` 比所有已发布版本都新，否则拒绝发布；候选镜像通过 `/health` 校验后才把 digest 提升为 `<VERSION>` 和 `latest`。

夹具生成与真实 Ghidra 集成测试见 [贡献指南](CONTRIBUTING.md)。

## 许可证

项目原创代码采用 [Apache License 2.0](LICENSE)，归属声明见 [NOTICE](NOTICE)。第三方组件适用各自许可证。
