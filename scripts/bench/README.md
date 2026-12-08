# 服务器基准测试

在真正部署的 Linux x86_64 服务器上，量 ghidra-mcp 分析一个 iOS 应用的原生耗时。开发机上的数字来自 Apple Silicon 模拟 amd64，进程启动慢约 6 倍、JVM 也更慢，不能代表服务器。

镜像也有原生 arm64 构建，在 Apple Silicon 上直接用它（`docker build --platform linux/arm64 -t ghidra-mcp:arm64 .`，再给 `run.sh` 加 `--image ghidra-mcp:arm64`），不再经过模拟，适合日常对比前后改动。但 CPU 与服务器不同，生产数字仍要在 amd64 上量；`host.txt` 里的 `image:` 一行记录了镜像架构，不要把两种架构的数字混在一起比较。参考：同一个 21.8 MB 应用（9,127 个 Swift 名字）的 fast 档位，在 Apple Silicon 上用原生 arm64 镜像（`--cpus 8 --memory 16g`）跑一次是 285 秒，而模拟 amd64 是 642 秒；这是不同的 CPU，只跑了一次，只能说明量级。

脚本走服务同一套代码：同样的 `fast`/`full` 档位、同样的 Swift 批量还原、同样的 JVM 堆参数。它不启动 MCP 服务，只直接调用这些代码，所以量到的是 Ghidra 分析本身，不含 HTTP 往返。

## 步骤

1. 把这个分支的代码放到服务器上（`git clone` 后 `git checkout feat/ghidra-12.2-http-transfer`，或用 `git bundle` 拷过去）。
2. 在服务器上构建镜像：

   ```bash
   docker build -t ghidra-mcp:bench .
   ```

3. 对一个应用跑 fast 档位（默认取 IPA 的主可执行文件、胖二进制的 arm64 切片）：

   ```bash
   scripts/bench/run.sh /path/to/App.ipa
   ```

   加 `--full` 会在 fast 之后再跑一次 full 档位。full 在大应用上可能要数小时，确认有时间再加。

   其他参数：`--cpus N`（默认全部核心）、`--memory 16g`、`--arch arm64`、`--member Payload/X.app/Frameworks/Y.framework/Y`（分析 IPA 里的某个框架）、`--image IMG`。

4. 结果在当前目录的 `bench-results/<时间>-<文件名>/`：

   - `host.txt`：CPU 型号、核数、内存、Docker 版本、镜像 ID。
   - `<名字>.fast.json`：导入、分析耗时，函数数，峰值堆，Swift 符号数与还原代价。
   - `<名字>.fast.task_times.txt`：Ghidra 每个分析器的耗时。
   - `fast.log`：完整输出。

   结果里有文件名、SHA-256、分析日志末尾，可能包含应用的符号名，但不包含二进制内容。

## 怎么看

- `analysis_s` 是自动分析的墙钟时间；`task_times.txt` 说明时间花在哪个分析器。
- `swift_demangle_per_call_ms` 与 `spawn_true_ms` 是这台机器上启动一次进程的代价；`swift_per_call_estimate_s` 估算没有批量还原时 Swift 阶段要多久，`swift_batch_s` 是批量还原实际用时。
- `jvm_processors` 是 JVM 看到的核数；Ghidra 对单个程序的自动分析基本是单线程，多出的核用于同时分析其他程序。
- `heap_peak_mb` 用来估算 `GHIDRA_MCP_JVM_MAX_HEAP` 和容器内存：每个并发分析大约需要这么多。
