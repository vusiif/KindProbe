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

### PRONOM 对照与压缩率调研（2026-12-29）

- 本地 `main` 的 `b4f0554` 已提交 CFB 剖析报告及交接更新，比 `origin/main` 领先一个提交。本轮为调研，当前交接更新待提交。
- PRONOM V125 有 2,571 个 PUID、1,682 个原始名称。统一大小写和名称中的版本号，再人工合并明确的同族别名后得到 1,621 组。按“至少有一种版本可由对应探测器识别”的口径，首轮核对出 317 组（19.6%），其中 14 组已有证据表明只覆盖部分版本或变体。另有 39 组已核对缺少专门识别、266 组候选待核对、999 组尚未建立映射。19.6% 是这轮对照确认的下限。共享扩展名及识别到父容器均不计入子格式覆盖。 [PRONOM V125](https://pronom.nationalarchives.gov.uk/releases/v125)
- 有效的 BMP 和 TGA 在原名、无后缀、错后缀下实测均为 `unknown`。源码对照还发现 XLSB、Outlook MSG、Visio VSD/VSDX、OneNote 和 iWork 缺少专门识别，ASCII DXF／FBX 和二进制 STL 与已支持的另一种序列化形式应分别评估。
- 从 `b4f0554` 本地构建的 Windows Release 通过 v2 严格评测 88/88，覆盖 32 份独立输入和 22 个预期格式 ID。额外用 FFmpeg 生成 15 份媒体样本并以三种文件名运行，PNG、JPEG、GIF、WebP、TIFF、MP4、MOV、MKV、WebM、AVI、FLAC、MP3、WAV 的 39 个用例均正确，另外 6 个是上述 BMP、TGA 缺口。这些为受控样本的通过率，尚无可代表全格式或真实流量的准确率。
- 压缩率可作为独立的元数据检查。ZIP 中央目录已有条目声明的原始与压缩大小，可汇总有效载荷，同时单列整个归档大小。`multilingual.zip` 的原始条目合计 256 B、压缩载荷 279 B、整个归档 1,089 B。图片和视频可报告相对明确像素基线的大小比，或报告比特率。实测 PNG 的 RGB8 基线为 4,608 B，文件 250 B。生成的 H.264 视频以 YUV420p 8-bit、48 帧为基线，原始像素 4,147,200 B，视频包载荷 56,478 B，约 73.4∶1。这些指标与 SeedArc 对文件再压缩可省多少空间是不同问题。 [ZIP 预检](../../src/detectors/zip_ooxml/cd_check.rs#L370) · [PNG 规范](https://www.w3.org/TR/png-3/) · [ffprobe 文档](https://www.ffmpeg.org/ffprobe.html)
- 逐族对照、V125 XML、生成的媒体和复测 JSON 留在本地 `.sandbox-test/pronom-v125/`。继续时从 `crosswalk.tsv` 的待核对行入手，`audit.py` 和 `review.py` 可重新生成表格，`corpus-v2.json` 和 `media-results.json` 保留识别证据。V125 XML SHA-256 为 `c7c328dd0e131947667e9b94294c5d47e0b6ec8ec3040b7fd542ac605ecc6ec5`。

### 高价值格式缺口补齐与静态规则校准（2026-12-29，已提交 `948e7d5`）

- **新增格式支持**：
  - **BMP**（[bmp.rs](../../src/detectors/images/bmp.rs)）：`BM` + 保留位全 0 + DIB 头尺寸（12/40/52/56/64/108/124）+ 宽高/planes/bpp/compression 结构校验，避免 ASCII `"BM..."` 误报。
  - **TGA**（[tga.rs](../../src/detectors/images/tga.rs)）：18 B 头严格校验 + TGA 2.0 尾签名 `TRUEVISION-XFILE.\0`（支持流式尾部 seek 且仅在合法头后触发）及无尾标未压缩 TGA 1.0 精确尺寸自洽校验。
  - **PSB / BigTIFF**（[registry.rs](../../src/detectors/rules/registry.rs)）：支持 Photoshop Large Document (`8BPS` v2) 及小端/大端 BigTIFF (`II+\0` / `MM\0+`, offset_size=8, reserved=0, ifd>=16)。
  - **XLSB**（[schemas.rs](../../src/detectors/zip_ooxml/schemas.rs)、[xml.rs](../../src/detectors/zip_ooxml/xml.rs)）：支持 OPC ZIP + `application/vnd.ms-excel.sheet.binary.macroEnabled.main` + 流式校验 `xl/workbook.bin` 首个 BIFF12 记录 `BrtBeginBook` (`0x83 0x01 0x00`)。
  - **分类折叠保护**：[format_table.rs](../../src/classify/format_table.rs) 保持 563 项冻结表不变，将 `bmp`/`tga`/`psb`/`bigtiff` 显式折叠为 `None`（回退为 `OtherCompressible`），防止误落入 `"text"`。
- **静态规则校准与防误报加固**：修复 `pro_tools_session_pts`、`claris_works_cwk`、`quark_xpress_qxd`、`ecw_compressed`、`dted_elevation`、`pea`、`zpaq` 与 PRONOM V125 权威字节签名对齐；`dex` 补齐 `040`/`041`；`pbm`/`pgm`/`ppm` 补齐 ASCII `P1`–`P3` 与 CRLF/空白校验；`cpg` 限短字符集防正文误报；重建 `static_index.rs`（787 条规则）并更新 `extension/registry.rs`（1,412 项，`hlp` 指向 `hlp`）；修正 `README.md` 中 `xar!` 的描述。
- **验证结论**：Windows 本地通过 `cargo fmt --check`、`cargo clippy --all-targets --all-features -- -D warnings`、全量 `cargo test --all-targets` 与 `cargo test --doc`（共 **295 项测试 / 62 套件全绿**，含新增 [test_format_gaps_and_rule_fixes.rs](../../tests/test_format_gaps_and_rule_fixes.rs)）、`evaluate_file_corpus.py --suite v2 --strict` **88/88**，以及 `.sandbox-test/pronom-v125/media/` 全部 **45/45** FFmpeg 真实媒体样本（BMP/TGA 原名/无后缀/错后缀 6/6 全过）。

### 面向压缩工具的编码与存储事实模块（2026-12-29，已提交 `9c8999d`）

- **新增 `src/facts/` 子系统**（[mod.rs](../../src/facts/mod.rs)、[zip_archive.rs](../../src/facts/zip_archive.rs)、[archive_stream.rs](../../src/facts/archive_stream.rs)、[image.rs](../../src/facts/image.rs)、[video.rs](../../src/facts/video.rs)），在 [lib.rs](../../src/lib.rs) 导出 `inspect_encoding_facts_bytes` / `_reader` / `_path` / `_with_core` 与 `RecompressibilityHint`，在 [main.rs](../../src/main.rs) 新增 `--facts`（支持 `--json`）：
  - **ZIP 家族**：支持 ZIP64 EOCD 与 extra field `0x0001`，按 `stored_bytes` / `deflate_compressed_bytes` / `other_compressed_bytes` / `encrypted_bytes` 精确分账并计算千分比 `payload_ratio_permille`。
  - **单流归档**：覆盖 `tar` / `gzip`（尾部 ISIZE hint）/ `zstd`（RFC 8878 Frame_Content_Size）/ `xz` / `bzip2` / `7z`（NextHeader 编码标记）/ `rar`（RAR4/RAR5 加密头标记）。
  - **图片**：覆盖 `bmp` / `tga` / `png` / `jpeg`（支持跨 4 KiB 跳超大 APPn/EXIF 段解析 SOF 区分 Baseline/Progressive/Arithmetic/Lossless 与分量数）/ `gif` / `webp` / `tiff` / `bigtiff`（解析首个 IFD `Compression` tag）/ `avif` / `heic` / `heif` / `jxl`，产出像素基线与千分比。
  - **视频**：覆盖 `mp4`/`mov`/`m4a`/`m4b`/`3gp`/`3g2`（跳 `mdat` 定位 `moov` 提取 `mvhd`/`tkhd`/`stsd` 音视频编码与时长码率）、`mkv`/`webm`（EBML `Info`+`Tracks`）、`avi`（`hdrl`/`avih`/`strl`），显式标记 `has_uncompressed_video` 与 `has_uncompressed_audio`。
- **验证结论**：Windows 本地通过 `cargo fmt --check`、严格 Clippy、全量测试与文档测试（**301 项测试 / 63 套件全绿**，含新增 [test_encoding_facts.rs](../../tests/test_encoding_facts.rs)）、`v2 --strict` **88/88**，以及 16 份真实 FFmpeg 图片/视频与 ZIP/DOCX 样本 `--facts --json` 实测。

### CFB 4 KiB 流缓冲优化与 PPT 预算修复（2026-12-29，已提交 `55646c7`）

- **改动**：
  - [src/detectors/cfb/mod.rs](../../src/detectors/cfb/mod.rs)：将 `CompoundFile::open(header_reader)` 切换为 `cfb::OpenOptions::new().max_buffer_size(4096).open_with(header_reader)`，避免 8 B/16 B 流头探针触发默认 1 MiB 整段预读。
  - [src/detectors/cfb/ppt.rs](../../src/detectors/cfb/ppt.rs)：修复读取 `Current User` 流时若触发 `budget_handle` 超限被 `if let Ok(...)` 静默吞掉的缺陷，确保预算耗尽时严格标记 `Inspection::Limited` + `budget.source_read_exceeded` 且不误确认 `ppt`。
  - [tests/test_cfb_extended.rs](../../tests/test_cfb_extended.rs)：新增 256 KiB PPT / 128 KiB XLS 源读取上限回归测试与 4/8/16/64 KiB 小预算边界回归测试。
- **验证结论**：
  - `cargo fmt --check`、`cargo clippy --all-targets --all-features -- -D warnings`、全量 `cargo test --all-targets` + `cargo test --doc`（**303 项测试 / 63 套件全绿**）、`v2 --strict` **88/88** 全过。
  - Release 混合基准（`scripts/benchmark_mixed_corpus.py`）：12 份混合负载平均源读取从 **24,086 B** 降至 **6,558.42 B（总读取降 72.8%）**；`powerpoint-field-log.ppt` 读取 `217,011 → 17,920 B (-91.7%)`，`excel-field-log.xls` 读取 `21,996 → 10,752 B (-51.1%)`，混合 P95 为 `141 µs`（轮次范围 `109–163 µs`）。

### 第二批高价值格式补齐（2026-12-29，已提交 `4885301`）

- **CFB 扩展办公格式**（[office_extra.rs](../../src/detectors/cfb/office_extra.rs)、[cfb/mod.rs](../../src/detectors/cfb/mod.rs)）：
  - **Outlook `.msg` / `.oft`**（`msg`）：单遍 `comp.walk()` 识别 `/__properties_version1.0` + 伴生存储（`__substg1.0_`/`__recip_version1.0_`/`__attach_version1.0_`/`__nameid_version1.0`），并校验 MS-OXMSG 2.4.1 前 8 字节保留全 0。
  - **旧版 Visio `.vsd` / `.vss` / `.vst`**（`vsd`）：校验 `/VisioDocument` 流头 `Visio (TM) Drawing\r\n\0`。
  - **加密 OOXML（MS-OFFCRYPTO）**（`ooxml_encrypted`）：识别 `/EncryptionInfo`（`VersionMajor`/`VersionMinor ∈ 2..=4`）+ `/EncryptedPackage`，发出 `cfb.document_encrypted` 告警，兼容 `.docx`/`.xlsx`/`.pptx`/`.docm`/`.xlsm`/`.pptm`/`.xlsb` 扩展名匹配。
- **ZIP/OOXML 扩展**（[opc.rs](../../src/detectors/zip_ooxml/opc.rs)、[cd_check.rs](../../src/detectors/zip_ooxml/cd_check.rs)、[schemas.rs](../../src/detectors/zip_ooxml/schemas.rs)、[zip_ooxml/mod.rs](../../src/detectors/zip_ooxml/mod.rs)）：
  - 新增 Visio `.vsdx`/`.vstx`/`.vssx`（`vsdx`）与宏启用 `.vsdm`/`.vstm`/`.vssm`（`vsdm`），支持 Visio 2010 relationship + `<VisioDocument>` 根元素与 2012 命名空间校验。
  - 新增 Excel/PowerPoint 宏加载项 `.xlam` → `xlsm`、`.ppam` → `pptm`，并补齐所有 `OoxmlFormatKind` 的模板/加载项 `accepted_extensions`。
- **媒体与 3D/CAD 序列化补齐**：
  - **RF64 WAV**（[riff.rs](../../src/detectors/media/riff.rs)）：支持 `RF64` + `WAVE` 超大 WAV（`sig.rf64.header`，扩展名 `wav`/`wave`/`rf64`），标准 `RIFF` WAV 行为不变。
  - **Ogg Opus**（[registry.rs](../../src/detectors/rules/registry.rs)）：校验 Ogg v0 BOS 页内 `OpusHead` 识别为 `opus`（`container_id = "ogg"`），同时保留截断前缀 `Og` 的候选为 `ogg`；在 [format_table.rs](../../src/classify/format_table.rs) 中将 `opus` 折叠至 `ogg`（`Compressed`）。
  - **ASCII FBX**（[models.rs](../../src/detectors/rules/generated/models.rs)、[engine.rs](../../src/detectors/rules/engine.rs)）：支持 `; FBX <digit>` 文本 FBX 并在分类表中折叠至 `"text"`（`SourceText`）。
  - **ASCII DXF**（[text/mod.rs](../../src/detectors/text/mod.rs)）：支持可选 `999` 注释组后接 `0/SECTION` + `2/(HEADER|CLASSES|TABLES|BLOCKS|ENTITIES|OBJECTS)`，识别为 `dxf`（`category = "cad"`）。
  - **Binary STL**（[models_bin.rs](../../src/detectors/models_bin.rs)、[slice.rs](../../src/detectors/slice.rs)、[stream.rs](../../src/detectors/stream.rs)）：校验非 `solid ` 头、合法三角面数、首面 12 个有限浮点与非全零顶点及精确文件长度 `84 + 50 * facet_count`，Slice 与 Stream 路径一致。
- **元数据与索引一致性**：同步补齐 [tables.rs](../../src/model/tables.rs)（含 `xlsb`/`vsdx`/`vsdm`/`msg`/`vsd`/`ooxml_encrypted` 的 `DetectionCore` 静态映射与证据码）、[fast_path.rs](../../src/detectors/fast_path.rs)、重建 [static_index.rs](../../src/detectors/rules/static_index.rs)（789 条规则）与 [extension/registry.rs](../../src/extension/registry.rs)（1,423 项）。
- **验证结论**：Windows 本地通过 `cargo fmt --check`、严格 Clippy、全量 `cargo test --all-targets` + `cargo test --doc`（**310 项测试全绿**，含新增 [test_batch2_formats.rs](../../tests/test_batch2_formats.rs)）、`v2 --strict` **88/88**。

### 音频编码事实与 `--batch --facts` 批处理（2026-12-29，已提交 `86a17f2`）

- **新增 `src/facts/audio.rs`**（[audio.rs](../../src/facts/audio.rs)、[facts/mod.rs](../../src/facts/mod.rs)、[lib.rs](../../src/lib.rs)）：导出 `AudioEncoding`、`AudioEncodingFacts` 与 `EncodingDetail::Audio`，有界解析 8 大音频家族：
  - **WAV / RF64 WAV**：解析 `ds64`（支持 >4 GiB 64 位 `dataSize`）、`fmt `（含 `WAVE_FORMAT_EXTENSIBLE` SubFormat GUID）与 `data` 块长度，不读取音频主体；PCM / IEEE Float → `HighGeneric`，A-law / μ-law / ADPCM → `MediumGeneric`，MP3/AAC → `AlreadyCompressed`。
  - **AIFF / AIFC**：解析大端 `COMM` 块（含 IEEE 754 80 位扩展浮点采样率）与 AIFC 压缩标记（`NONE`/`sowt`/`twos`/`fl32`/`fl64`/`alaw`/`ulaw`/`ima4`）。
  - **FLAC**：解析 `STREAMINFO`（RFC 9639）20 位采样率、声道、位深与 36 位总样本数，计算未压缩 PCM 基线字节数与 `pcm_ratio_permille`，提示 `AlreadyCompressed`。
  - **Ogg / Opus / Vorbis / Ogg FLAC / Speex**：解析 BOS 页头并逆向扫描末尾 ≤16 KiB 窗口提取最后一个有效 granule position，精确计算 Opus（扣 `pre_skip`、48 kHz 时基）与 Vorbis/Speex 时长及码率。
  - **MP3**：跳过 ID3v2 标签，解析首个有效 MPEG 帧头及可选 `Xing`/`Info`/`VBRI` VBR 帧数。
  - **AAC ADTS** 与 **Sun/NeXT `.au`/`.snd`**：解析采样率/声道与线性 PCM/浮点/μ-law/A-law 编码类型。
- **CLI 批处理支持**（[main.rs](../../src/main.rs)、[batch/mod.rs](../../src/cli/batch/mod.rs)、[batch/format.rs](../../src/cli/batch/format.rs)）：
  - 新增 `EncodingDetail::Audio` 文本渲染，支持 `--batch --facts`（单行摘要）与 `--batch --facts --jsonl` / `--json`（并发按序输出每文件 `facts` JSONL）；保留 `--facts --stdin` 与 `--facts --jsonl-report` 的冲突拦截（退出码 2）。
- **验证结论**：Windows 本地通过 `cargo fmt --check`、严格 Clippy、全量 `cargo test --all-targets` + `cargo test --doc`（**311 项测试全绿**）、`v2 --strict` **88/88**，以及 11 份 FFmpeg 真实编码音频样本（PCM16/Float32/μ-law/RF64 WAV、AIFF、FLAC、VBR MP3、Vorbis、Opus、ADTS AAC、AU）的 `--batch --facts --jsonl` 实测。

### 第三批高价值格式与版本变体补齐（2026-12-29，已提交 `025a6b3`）

- **CFB 安装包与出版物**（[office_extra.rs](../../src/detectors/cfb/office_extra.rs)、[cfb/mod.rs](../../src/detectors/cfb/mod.rs)）：
  - **Windows Installer `.msi`/`.msp`/`.mst`/`.msm`**（`msi`）：零额外 I/O 校验 Root Storage 官方 CLSID（`000C1084`/`000C1086`/`000C1082`/`000C1085`）。
  - **Microsoft Publisher `.pub`**（`pub`）：通过 Root CLSID（`00021201`）、`/Quill/QuillSub/Contents` 或 `/Quill` + `/Contents` 魔数（`E8 AC 2C 00` / `E7 AC 2C 00`）校验。
- **Apple iWork ZIP 包**（[cd_check.rs](../../src/detectors/zip_ooxml/cd_check.rs)、[packages.rs](../../src/detectors/zip_ooxml/packages.rs)）：
  - 在单遍中央目录扫描及 ZipArchive 回退路径中识别 **Keynote**（`keynote`：`index.apxl` 或 `Index/Document.iwa` + `Index/Slide*.iwa`/`Index/MasterSlide*.iwa`）、**Numbers**（`numbers`：`Index/CalculationEngine*.iwa`）与 **Pages**（`pages`：`Index/Document.iwa` + `Metadata/Properties.plist` / `BuildVersionHistory.plist`）。
- **SQLite 子格式与声明式规则补齐**：
  - **Audacity 3.x 项目 `.aup3`**（[sqlite.rs](../../src/detectors/databases/sqlite.rs)）：校验 SQLite 3 头偏移 `68..72` 的 `AUDY` Application ID，归类为 `aup3`（`container_id = "sqlite3"`）。
  - **Microsoft OneNote `.one` / `.onetoc2`**（[documents.rs](../../src/detectors/rules/generated/documents.rs)、[engine.rs](../../src/detectors/rules/engine.rs)）：双重 16 B MS-ONESTORE GUID（`guidFileType` + 偏移 32 `guidFileFormat`）校验。
  - **Aseprite `.aseprite`/`.ase`**（[images.rs](../../src/detectors/rules/generated/images.rs)）：偏移 4 `0xA5E0` + 128 B 头尺寸/帧数/宽高/色深 `{8,16,32}` 与尾部保留全 0 校验，与 Adobe Swatch Exchange (`ase`) 互不冲突。
  - **Google Draco `.drc`**（[models.rs](../../src/detectors/rules/generated/models.rs)）：`DRACO` + 版本/编码器字段校验。
  - **版本变体补齐**：Canon RAW **`.crw`**（LE/BE CIFF）、Apache **Feather V1**（`FEA1\0\0\0\0`）、**SQLite 2**、**Real SID**（`RSID` v2–v4 + `0x007C`）、**netCDF CDF-2/CDF-5**、Deluxe Paint **PBM**（`FORM`/`PBM `）。
- **分类折叠、Core 表与索引同步**：保持 563 项冻结分类表不变，在 [format_table.rs](../../src/classify/format_table.rs) 中将 `aup3`/`sqlite2` → `sqlite3`（`Structured`）、`feather` → `arrow`（`Structured`）、`draco` → `drc`（`Compressed`）、`one`/`onetoc2`/`aseprite`/`crw` → `None`（`OtherCompressible`）；同步 [tables.rs](../../src/model/tables.rs)、[fast_path.rs](../../src/detectors/fast_path.rs)、重建 [static_index.rs](../../src/detectors/rules/static_index.rs)（801 条规则）与 [extension/registry.rs](../../src/extension/registry.rs)（1,435 项）。
- **验证结论**：Windows 本地通过 `cargo fmt --check`、严格 Clippy、全量 `cargo test --all-targets` + `cargo test --doc`（**314 项测试全绿**，含新增 [test_batch3_formats.rs](../../tests/test_batch3_formats.rs)）、`v2 --strict` **88/88**。

### 热路径 I/O 与堆分配系统优化（2026-12-29，待提交）

- **改动**：
  1. **消除路径检测冗余系统调用**（[lib.rs](../../src/lib.rs)、[stream.rs](../../src/detectors/stream.rs)）：`detect_path` / `detect_path_core` 对独占 `File` 跳过头部读取后的无条件 `seek(Start(0))`，并复用 `meta.len()` 省去小文件（`< 4 KiB`）的第二次 EOF `read` 系统调用；`detect_reader` / `detect_reader_core` 保持完全向后兼容。
  2. **`BudgetReader` 延迟 `Arc` 分配**（[budget.rs](../../src/budget.rs)）：将 `budget_exceeded` 改为内联 `bool` + `OnceLock<Arc<AtomicBool>>`，仅在调用 `budget_exceeded_handle()` 时按需分配，95%+ 文件路径彻底免除该次堆分配。
  3. **小 ZIP/OOXML 内存重放 + EPUB/ODF 直读快路径**（[zip_ooxml/mod.rs](../../src/detectors/zip_ooxml/mod.rs)、[cd_check.rs](../../src/detectors/zip_ooxml/cd_check.rs)、[epub.rs](../../src/detectors/zip_ooxml/epub.rs)）：`reached_eof == true`（`≤ 4 KiB`）的 ZIP/DOCX 直接在已读 `header` 内存切片上零系统调用解析；新增 `check_epub_or_odf_direct` 支持带扩展字段（如 Pandoc `0x5455`）及 Deflate 压缩的 EPUB 与 ODF（`odt`/`ods`/`odp`/`odg`），绕过 `ZipArchive::new` 二次扫描。
  4. **OOXML 跨部件复用 `flate2::Decompress` 与栈缓冲**（[direct_reader.rs](../../src/detectors/zip_ooxml/direct_reader.rs)、[ooxml_fast.rs](../../src/detectors/zip_ooxml/ooxml_fast.rs)）：新增 `DirectXmlScratch` 与 `StackBufReader`，跨 `_rels/.rels`、`[Content_Types].xml`、主文档部件复用单个 32 KiB 解压状态与 4 KiB 栈缓冲，每个 OOXML 文件减少 2 次 32 KiB 解压器与 3 次 4 KiB `BufReader` 堆分配。
  5. **CFB 复用完整 4 KiB 头部与栈扇区缓冲**（[cfb/mod.rs](../../src/detectors/cfb/mod.rs)）：`detect_cfb_with_header` 在默认预算下将已读 4 KiB 头部直接透传至目录预检与 `CfbHeaderReader`，并用栈扇区缓冲和 16 槽线性去重数组取代 4 次预检堆分配。
- **验证结论**：
  - `cargo fmt --check`、严格 Clippy（0 警告）、全量 `cargo test --all-targets` + `cargo test --doc`（**314 项全绿**）、Release `v2 --strict` **88/88** 全过。
  - **8 轮交替配对 A/B Release 基准**（`025a6b3` 基线 vs 本批优化，40 passes/round）：
    - 混合 P50：**`57.5 µs → 44.5 µs`**（配对中位 **`-31.5%`**，8/8 轮全部下降）
    - 混合 P95：**`126.0 µs → 114.0 µs`**（配对中位 **`-15.2%`**）
    - 平均源读取：**`6,558.4 B → 5,328.5 B`（`-18.8%`）**；平均寻道：**`6.83 → 3.00`（`-56.1%`）**
    - 全 12 份样本无一退化：`pandoc-field-notes.epub` P50 **`-60.7%`**（seeks `13→2`）、`pandoc-field-notes.odt` P50 **`-53.1%`**（seeks `11→2`）、`true_docx.docx` P50 **`-33.1%`**（read `2,323→859 B`, seeks `9→0`）、`infozip-explicit-dirs.zip` P50 **`-25.0%`**（seeks `3→0`）、`true_doc.doc` P50 **`-23.9%`**（read `14,848→9,728 B`, seeks `11→7`）。
- **待办**：确认并提交推送本批性能优化；后续可整理 `CHANGELOG.md` 准备发布新版本。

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
