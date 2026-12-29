# KindProbe 架构与工程交接文档 (HANDOFF)

## 主线交接（2026-12-28）

### 分支与发布状态

- `v0.3.1` 发布基线为 `d3b734b`。CSV/TSV 修复、ZIP 优化和 v1 语料评测随该版本发布。 [变更日志](../../CHANGELOG.md#031---2026-12-28)
- `v0.3.1` 的 Windows x64、Linux x64 和 macOS ARM64 发布包及对应 SHA-256 校验文件已上线。 [GitHub Release](https://github.com/vusiif/KindProbe/releases/tag/v0.3.1)
- `v0.3.2` 已于 2026-12-28 从 `c3d10d8` 正式发布。变更包含 ZIP 去重优化、v2 语料扩充及三平台严格检查。 [变更日志](../../CHANGELOG.md#032---2026-12-28) · [GitHub Release](https://github.com/vusiif/KindProbe/releases/tag/v0.3.2)
- v2 语料和夹具生成器随 `b7e1ea9` 进入本地 `main`。另有 `.cargo_home/` 和两份本地未跟踪任务书。

### 已合入主线的维护改动

- `bdedb79` 建立文件识别语料基线，22 份内容覆盖 58 个用例，包括原名、无后缀、错后缀和预算对照。 [语料基线](../../research/file-corpus-baseline-v1.md)
- `eb5bb3b` 修复含引号的 CSV/TSV，支持引号内的分隔符、双引号转义和跨行字段。原先识别为 `txt` 的 CSV 在三个文件名场景下均识别为 `csv`。 [文本回归测试](../../tests/test_text_extended.rs)
- `6f263aa` 和 `18431f8` 记录容器对照及大 ZIP 分阶段计时。8,500 项样本的中央目录扫描占预检耗时的 92%–95%。 [容器复测](../../research/container-io-recheck-2026-12-27.md) · [分阶段报告](../../research/large-zip-stage-profile-2026-12-27.md)
- `2aa4e32` 合并 ZIP/OPC 干净路径判定的两遍扫描。1,210 组输入与旧判定一致。同一份 8,500 项 ZIP 的 Windows Release 路径 P95 从 5.95 ms 降到 4.85 ms，8 轮均下降。EPUB 对照的无提示 Reader P50 增加约 0.25 µs。 [优化复测](../../research/zip-opc-path-fast-path-2026-12-27.md)

### 验收证据

- 发布提交 `d3b734b` 的 Windows、Linux、macOS CI 和安全审计均通过。三平台 Release 构建、冒烟和发布也通过。 [主线 CI](https://github.com/vusiif/KindProbe/actions/runs/52137198546) · [发布工作流](https://github.com/vusiif/KindProbe/actions/runs/52137608586)
- 维护版候选 `2aa4e32` 的 Windows 和 Ubuntu WSL 本地验收均通过 283 项全目标测试、5 项文档测试、58 个语料用例、格式检查和严格 Clippy。Ubuntu Release 另通过版本号、单文件 JSON、并行 JSONL 和二进制标准输入冒烟。
- Windows 上用 `v0.3.1` 验证了 58 个 v1 用例和 70 个 v2 用例。v2 新增 PowerShell CSV/TSV 和两份多语言、多层目录 ZIP，12 个新增用例全部符合预期。 [v2 结果与复测命令](../../research/file-corpus-baseline-v2.md)
- Windows 同进程 Release 对照中，8,500 项多语言 ZIP 路径 P95 的配对中位降幅为 12.29%，v2 的 96 项深目录 ZIP 为 7.05%。EPUB 未复现上一轮的亚微秒增量，五份样本在两个入口上的识别报告和 I/O 计数一致。 [v2 ZIP 复测](../../research/zip-opc-corpus-v2-recheck-2026-12-28.md)
- 单遍判定上线后，两份 8,500 项 ZIP 的条目扫描仍占已测预检时段的 92%–96%。两次去重合计占抽样阶段的 51%–56%，规范化名称全部借用。三套 Release 构建的路径识别报告和 I/O 计数一致。 [名称处理耗时](../../research/zip-cd-name-cost-2026-12-28.md)
- 去重优化用一次查找处理干净 ZIP 名称。Windows Release 路径 P95 在两份 8,500 项干净名称样本上分别下降 16.9% 和 14.1%，7,438 个显式目录项的样本下降 5.0%。七份样本在路径和 Reader 上的识别报告和 I/O 计数一致。 [无埋点对照](../../research/zip-clean-name-lookup-2026-12-28.md)
- 去重优化提交 `c0c7156` 的 Windows、Linux、macOS CI 和安全审计均通过。 [运行记录](https://github.com/vusiif/KindProbe/actions/runs/52148301467)
- v2 评测的 `--strict` 已接入三平台 CI 配置。Windows 和 Linux WSL 都通过 70 个用例。Windows 再验证了六类结果偏差均以退出码 1 报告，同时保留完整 JSON。 [语料运行说明](../../research/file-corpus-baseline-v2.md)
- `18c9490` 的 Windows、Linux 和 macOS CI 都通过 v2 严格评测的 70 个用例。 [运行记录](https://github.com/vusiif/KindProbe/actions/runs/52204979250)
- v2 新增 Info-ZIP 和 .NET 生成的显式目录 ZIP，以及 Pandoc 从同一份原稿导出的 EPUB 和 ODT。Windows 的 Debug 和 Release 严格评测均通过 82 个用例。四份新夹具和清单均已核对。 [扩充结果](../../research/file-corpus-baseline-v2.md)
- `50debb2` 的 Windows、Linux 和 macOS CI 严格评测均通过 82 个 v2 用例，安全审计通过。 [三平台 CI](https://github.com/vusiif/KindProbe/actions/runs/52207615154)
- `v0.3.2` 本地 Windows 通过 285 项全目标测试、5 项文档测试、格式检查和严格 Clippy。Windows x64 和 Linux x64（WSL）Release 包均验证了 SHA-256，解包后二进制通过版本号、DOCX JSON、并行 JSONL、二进制标准输入及 v1 58 项、v2 82 项严格评测。Linux 上用发布流程的 AWK 脚本确认了候选发布说明可以正常提取。
- `c3d10d8` 的 Windows、Linux、macOS CI 各通过 82 个 v2 用例，安全审计通过。 [三平台 CI](https://github.com/vusiif/KindProbe/actions/runs/52283749761)
- `v0.3.2` 标签对应的 Windows x64、Linux x64、macOS ARM64 Release 构建和冒烟全部通过，发布页的三个归档和三个 SHA-256 文件齐全。下载后的三个归档均与发布页的校验值一致。 [发布工作流](https://github.com/vusiif/KindProbe/actions/runs/52327181341)

### 主线复测

- 用 `python scripts/evaluate_file_corpus.py --suite v2 --strict` 复测 88 个用例。 [运行说明](../../research/file-corpus-baseline-v2.md)
- Release 工作流在三个平台打包前用各自的 Release 二进制跑 v2 严格检查。发布任务依赖整个构建矩阵。Windows 本地通过 82 个用例，注入一个偏差时返回退出码 1。Linux 本机复测遇到 WSL 启动错误 `0x800705aa`。GitHub Actions 三平台 Release 运行待验证。 [Release 配置](../../.github/workflows/release.yml)
- v2 已加入 Excel 和 PowerPoint 原生导出的 XLS 和 PPT。`6179e23` 的 Windows、Linux 和 macOS CI 各通过 88 个用例，安全审计通过。 [语料报告](../../research/file-corpus-baseline-v2.md) · [三平台 CI](https://github.com/vusiif/KindProbe/actions/runs/52333742544)
- 已建立固定混合负载的 Release 基线，覆盖 12 份 ZIP、EPUB、ODT、OOXML、CFB 和文本输入。Windows 的混合 P95 为 144 和 157 µs，WSL tmpfs 为 126 和 123 µs。同一 Linux 二进制在 `/mnt/c` 上的路径延迟另行记录。全部环境的源读取量和 Seek 一致，PPT 占这组输入源读取量约 75%。 [混合基准](../../research/mixed-corpus-baseline-2026-12-29.md)
- Windows 剖析发现，PPT 的 8 B 文档头探针读入了整个 203,187 B 的流。4 KiB 流缓冲原型把该样本的源读取量从 217,011 B 降至 17,920 B，八轮路径 P95 的配对中位降幅为 25.9%，并通过 v2 严格评测的 88 个用例。小读取预算下，PPT 和 XLS 的检查状态或诊断发生变化。原型处于实验阶段，下一步先明确这些预算结果的兼容性要求。 [CFB 分阶段报告](../../research/cfb-office-stream-profile-2026-12-29.md)

## 历史交接

### 2026-12-25 通用文件识别

基于 main 的 506f8aa 在本地工作区完成四项工作，改动待提交。

- 新增 --jsonl-report。复用单文件 JSON v1 报告，串行与并行输出均按输入顺序检查扩展名错配和截断 ZIP。
- 新增 --stdin。使用 8 MiB 输入缓冲上限；触顶且尚未观察到 EOF 会返回 limited 和退出码 3。
- 加入六份使用实际导出器生成的受控样本，并核对清单、哈希、三类 API 以及改名样本的 CLI 结果。生产语料准确率仍待测量。
- 主线采用 CFB 预检头部复用、符合条件的 EPUB 直读及 ZIP 中央目录尾部复用。部分重叠仅在额外读取会超过源读取预算时复用，完整重叠直接解析缓存。

Windows 本机通过 269 项全目标测试、5 项文档测试、格式检查、Clippy 和导出样本校验。Linux 和 macOS 尚未复测。

五轮交替 Windows Release 对照中，无扩展名小 ZIP 的读取量由 387 B 降到 332 B，EPUB 读取调用由 26 降到 5，512 KiB DOC 由 58 降到 39。接近 1 MiB 中央目录的 ZIP 读取量一致，路径 P95 的轮次中位数约为 6.79 → 7.45 ms。CFB 尾延迟在复测中波动，尚无稳定下降证据。

以下为历史交接记录。


> **单一真实信源 (Single Source of Truth - SSOT)**  
> **更新时间**：2026-11-21  
> **当前版本**：v0.1.0 (后缀架构治理完成)  
> **远端分支**：`origin/main` (当前提交待推送)

---

## 1. [已完成] (Completed)

### 1.1 后缀独立诊断系统重构 (`src/extension/`)
彻底治理了“后缀数量爆炸”与“两处重复维护”的架构隐患：
- **拆分与瘦身**：将原 177 行扁平单文件 `src/extension.rs` 重构为模块化子系统：
  - `src/extension/mod.rs` (~50 行)：实现轻量核心诊断逻辑与 Fast-Path 机制。
  - `src/extension/registry.rs` (~160 行)：维护严格按 ASCII 升序排列的扩展名二分索引表 `SORTED_EXTENSION_REGISTRY`，提供 $O(\log N)$ 的 `find_registered_format` 检索函数。
- **Fast-Path 性能优化**：优先与当前报告中的 `report.accepted_extensions`（通常仅 1~3 个元素）进行本地匹配，命中即返回 `Match`，彻底绕过全局大表检索。
- **二分查找防退化**：发生后缀不一致时，采用原生 `binary_search_by` 执行 $O(\log N)$ 检索，彻底杜绝线性遍历开销。
- **防乱序自校验测试**：新增内置单元测试 `test_registry_is_strictly_sorted_without_duplicates`，在编译构建期自动化保障表内元素的单调严格递增，杜绝未来手误破坏二分特性。

### 1.2 全品类格式能力矩阵 (已突破 60+ 种格式)
| 类别 | 已支持的具体格式与深度验证逻辑 |
|---|---|
| **办公文档** | **OOXML 家族** (`docx`, `xlsx`, `pptx`, `docm`, `xlsm`, `pptm`)；**CFB 家族** (`doc`, `xls`, `ppt`)；**ODF 家族** (`odt`, `ods`, `odp`)；`pdf`；`chm` |
| **图像设计** | `png`, `jpeg`, `gif`, `bmp`, `webp`, `psd`, `tiff` (II*/MM*), `ico`, `cur` |
| **音视频媒体** | `mp4`, `mov`, `webm`, `mkv`, `wav`, `mp3`, `flac`, `ogg`, `aac`, `aiff`, `mid` |
| **压缩归档** | `zip`, `7z`, `rar`, `tar`, `gzip`, `bzip2`, `xz`, `zstd` |
| **二进制执行** | `elf`, `pe`, `wasm`, `macho`, `class` |
| **字体电子书** | `epub`, `mobi`, `ttf`, `otf`, `woff`, `woff2` |
| **数据库转储** | `sqlite3`, `pcap`, `pcapng`, `parquet`, `avro` |
| **虚拟化镜像** | `qcow2`, `vmdk`, `vhd`, `vhdx`, `iso` |
| **结构化文本** | `json`, `xml`, `html`, `yaml`, `toml`, `csv`, `tsv`, `txt` |
| **软件包分发** | `deb`, `rpm`, `crx`, `apk`, `ipa`, `jar` |

---

## 2. [当前状态] (Current State)

- **编译构建**：`cargo build` 成功。
- **代码质量与静态检查**：`cargo clippy --all-targets` **0 Error**。
- **集成测试基线**：全量 `cargo test` **110 / 110 全部通过 (PASS)**（覆盖 20 个集成测试套件 + 扩展名排序自检单元测试，耗时 ~1.1 秒）。
- **Git 仓库状态**：准备提交并推送。

---

## 3. [待办与建议] (Blockers & Next Steps)

- **阻碍 (Blockers)**：无 (None)。
- **后续优化建议**：
  1. 引入 Criterion 基准测试评估各格式微秒级开销与二分查找时延；
  2. 既有旧模块逐步迁移入声明式表。
