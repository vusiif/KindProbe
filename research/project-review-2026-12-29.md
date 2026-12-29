# KindProbe 项目全量审查报告（2026-12-29）

- **审查对象**：`KindProbe` `main` 分支，提交 `001c112`（与 `origin/main` 同步；`Cargo.toml` 版本 `0.3.2`，较标签 `v0.3.2` / `c3d10d8` 领先 `12` 个提交）
- **审查方式**：6 个并行 **Gemini Helium (High)** swarm 审查员对核心架构、容器探测器、非容器/文本/规则探测器、编码事实与 CLI、验证/CI/测试质量、文档与仓库卫生进行只读审查并交叉核验
- **变更范围**：纯审查（未修改任何源码文件，未提交或推送）

---

## 1. 总体结论

KindProbe 当前工程基线**健康且可运行**：全量测试、格式检查、严格 Clippy 和受控语料评测全部通过；核心代码严格保持 `#![forbid(unsafe_code)]`（仅 CLI 的两处 Win32 API 含已审计的 `// SAFETY:` `unsafe`），生产路径未发现 `unwrap()` / `expect()` / `panic!` / `todo!` / `unreachable!`。

本次审查未发现 **Critical** 级漏洞，但识别出 **9 项 High 级问题**（含安全放大 DoS、阻塞挂起、真实格式误分类/遗漏、预算/I/O 风暴、零测试回归风险以及多处文档漂移）以及一批 Medium / Low 级改进项，建议在切出下一版本前优先修复 High 级和预算语义一致性问题。

---

## 2. 实测验证基线

> 说明：本机 Linux `/opt/rust/cargo` 对当前用户只读且缺少 `cfb 0.17.0` / `serde_core 1.0.230` 缓存，因此 Cargo 检查通过 Windows 工具链运行（`rustc 1.99.1` / `cargo 1.99.1`），语料脚本通过 Windows Python `3.15.2` 运行。

| 检查项 | 结果 | 备注 |
| --- | --- | --- |
| `cargo fmt --check` | **PASS** | `0.711s` |
| `cargo clippy --all-targets --all-features -- -D warnings` | **PASS** | `0.389s`，0 warnings（注：`Cargo.toml` 无 `[features]`） |
| `cargo test --all-targets` | **PASS** | **64** 个非文档套件：**309 passed / 0 failed / 0 ignored**（`60.674s`，其中 4 个 bench 测试占 `56.17s` / `93%`） |
| `cargo test --doc` | **PASS** | **1** 个文档套件：**5 passed / 0 failed / 0 ignored**（`1.614s`） |
| 测试总计 | **PASS** | **65 套件 / 314 passed / 0 failed / 0 ignored** |
| `evaluate_file_corpus.py --suite v2 --strict` | **PASS** | Release 与 Debug 均为 `32` 输入 / **`88/88`** 匹配，`misidentified=0`、`missed=0`、`limited=1`、`unexpected_limited=0`、`extension_differences=0` |
| `evaluate_file_corpus.py --suite v1 --strict` | **PASS** | Release 为 `22` 输入 / **`58/58`** 匹配 |
| `tools/generate_exported_fixtures.py --check` | **PASS** | `Verified 6 exported fixtures` |
| `.sandbox-test/pronom-v125/media/` 批处理 `--facts --jsonl` | **PASS** | **45/45**（15 种媒体格式 × 3 种文件名场景）`ok` + `format` + `complete` |
| CLI 冒烟（`--version`、`--json`、`--facts --json`、`--batch --facts --jsonl`、`--stdin --json`） | **PASS** | 全部退出码 0 |
| `scripts/run_52_fixtures_regression.py` | 未运行 | 依赖本地 Docker 镜像 `local/rust-test:1.99.1-trixie`（当前环境无 Docker；其 29 项验证器夹具已由 `test_codex_acceptance_regression` 覆盖） |

### 代码规模与索引一致性核实

- **静态规则索引**（`src/detectors/rules/static_index.rs`）：**100% 同步** — `20` 条 `DECLARATIVE_RULES` + `781` 条 `GENERATED_RULES`（分布于 **`60`** 个领域模块）= **`801`** 条唯一索引规则。无缺失、重复、优先级反转或掩码长度不匹配。
- **扩展名注册表**（`src/extension/registry.rs`）：**`1,435`** 条映射（`1,156` 个唯一 `format_id`），严格按 ASCII 升序无重复。
- **分类表**（`src/classify/format_table.rs`）：**`563`** 条，严格按 ASCII 升序无重复；`COMPOUND_SUFFIXES` (7)、`EXTENSION_CLASSES` (335)、`EXACT_SOURCE_TEXT_NAMES` (22) 同样有序无重复。
- **真实夹具**（`fixtures/real/`）：**`37`** 项。

---

## 3. 审查发现汇总（按严重度）

### Critical

无。

### High（建议下一版本前优先处理）

1. **JPEG 标记扫描无界 1 字节 `read_exact` 系统调用风暴**
   - 位置：`src/facts/image.rs:313-321`、`src/facts/mod.rs:229,284`
   - 问题：`inspect_encoding_facts_path` 将未缓冲 `File` 直接传入 `BudgetReader`。`inspect_jpeg` 遇到 `0xFF` 后循环调用 1 字节 `read_exact` 且无上限，构造全 `0xFF` 文件可在单次 `--facts` 调用中触发最高 **8,388,608 次** `read(2)`。
   - 建议：使用栈缓冲（如 256–4096 B）批量读取并限制连续填充字节数。

2. **`File::open` 早于 `meta.is_file()`，遇 POSIX FIFO 会永久阻塞**
   - 位置：`src/facts/mod.rs:229-244`（`src/lib.rs:64-89` 存在同构问题）
   - 问题：对无写入端的命名管道先调用 `File::open(path)` 会阻塞在 `open(2)` 内，无法走到后续 `file.metadata()` 检查，影响 `--facts <fifo>` 及 `--batch -r --facts <dir>`。
   - 建议：先调用 `std::fs::metadata(path)`（或在 Unix 使用 `O_NONBLOCK` 打开）再校验 `is_file()`。

3. **AVI 未压缩视频 `DIB ` / `RAW ` 被误标为 `AlreadyCompressed`**
   - 位置：`src/facts/video.rs:27-31,42-51,824,861`
   - 问题：`format_fourcc` 调用了 `.trim_end()` 将 `b"DIB "` / `b"RAW "` 变成 `"DIB"` / `"RAW"`，而 `is_uncompressed_avi_video` 仍匹配带尾部空格的 `"DIB "` / `"RAW "`，永远不会命中。
   - 建议：对原始未裁剪 FourCC 匹配，或改为匹配 `"DIB" | "RAW"`。

4. **ZIP64 哨兵归档在进入 `any_zip64` 回退前即被拒绝**
   - 位置：`src/detectors/zip_ooxml/cd_check.rs:237-266`（对比 `:292`）
   - 问题：合法 ZIP64 文件的 EOCD 哨兵值（`cd_offset == 0xFFFF_FFFF`、`cd_size == 0xFFFF_FFFF` 或 `cd_total_entries == 0xFFFF`）即使条目数 `<10k` 也会先触发 `budget.zip_directory_window_exceeded` / `budget.entries_exceeded` / `zip.truncated_or_corrupted`。
   - 建议：遇到哨兵值时先检测 ZIP64 EOCD Locator（`PK\x06\x07`）或在 `start_window` 下直接回退到 `ZipArchive`。

5. **`ZipArchive` 回退路径缺失 `npz` 检测（快慢路径不一致）**
   - 位置：`src/detectors/zip_ooxml/packages.rs:58-65` vs `:146-271`
   - 问题：`check_cd_packages` 支持 `npz`，但 `check_zip_packages_with_options` 漏掉了 `*.npy` 判断。任何触发回退（ZIP64、存在 `mimetype`、APK 清单回退）的 `.npz` 会被误判为普通 `zip`。
   - 建议：在 `check_zip_packages_with_options` 中补齐 `npz` 检测。

6. **AXML 字符串池分配放大 DoS**
   - 位置：`src/detectors/zip_ooxml/apk_manifest.rs:64-108,210-258`
   - 问题：`AxmlStringPool::get` 每次调用都新分配 `String`。单个 256 KiB `AndroidManifest.xml` 可构造 ~13,107 个属性均指向同一个 ~128 KiB 字符串索引，引发 **>1 GB** 临时堆分配和高 CPU 消耗。
   - 建议：改为借用/直接 UTF-8 比较，并在解码标签/属性/URI 前加长度上限。

7. **扩展名快速路径抢占更高优先级签名与 `modern_binary`**
   - 位置：`src/detectors/fast_path.rs:129-184,217-237`
   - 问题：`probe_fast_path_*` 在 `probe_signatures_core` 之前运行，导致以下错后缀/特定后缀误判：
     - CR2/NEF/ARW/DNG 带 `.tif`/`.tiff` 后缀命中 `tiff` 而非 `modern_binary` 的 RAW 子格式；
     - TIFF BE / BigTIFF BE / CRW BE 带 `.3ds` 后缀命中过宽的 2 字节 `3ds` 规则；
     - AppImage 带 `.elf`/`.so`/`.bin` 后缀命中 `elf`。
   - 建议：限制规则快路径范围，或对 TIFF/ELF/Cr24 等前缀先跑 `probe_modern_binary_core`。

8. **`001c112` 热路径大改零测试覆盖**
   - 证据：`git show 001c112 -- tests/ src/cli/batch/tests.rs` 为空，但改动了 11 个热路径/I/O 文件（`+774/-208` 行）。
   - 建议：补充 `<=4 KiB` / `>4 KiB` 容器 `detect_path` vs `detect_reader` vs `detect_bytes` 一致性、`DirectXmlScratch` 多部件复用（deflated→stored→deflated、截断/超限）、CFB `>16` 目录项去重与 `BudgetReader` 传播测试。

9. **文档与交接状态严重漂移**（已在本次更新 `.agents/progress/HANDOFF.md` 与 `.agents/HANDOFF.md` 归档横幅；`README.md` / `CHANGELOG.md` 待独立提交更新）
   - `.agents/progress/HANDOFF.md` 原文仍标 `001c112`「待提交」、`b4f0554` 领先远端、`55646c7` CFB 4 KiB 为实验原型。
   - `.agents/HANDOFF.md` 仍声明 `toss-integration` 有未提交改动并引用当前分支不存在的文档。
   - `README.md` 仍停留在旧版本数据：规则数 `776`（实际 **`801`**）、扩展名 `1,399`（实际 **`1,435`**）、依赖版本过期（`cfb 0.10.0` vs **`0.17.0`**、`quick-xml 0.42.0` vs **`0.43.0`**、`zip 9.8.2` vs **`9.10.1`** 等），且完全未记录 `--facts`/`--batch --facts` 及三批新增格式。
   - `Cargo.toml` 停留在 `0.3.2`，`CHANGELOG.md` 无 `[Unreleased]`（距 `v0.3.2` 标签已领先 `12` 个提交）。

### Medium

| 模块 | 位置 | 问题与建议 |
| --- | --- | --- |
| Core / Budget | `src/lib.rs:282-290` | `*_core` API 仅在 `core.warning.is_none()` 时写入 `budget.source_read_exceeded`；当流探针（如 `dmg`/`tga`/`models_bin`/`iso`）预算耗尽返回 `Ok(None)` 时，`core.warning` 为 `format.unknown`，导致丢失预算告警（已确认 `BudgetReader::seek` 超限也会设置 `budget_exceeded`）。建议无条件覆写非预算告警。 |
| Core / Model | `src/model/tables.rs:293-407` | 5 个已发出的 CFB 告警码未登记在 `find_static_warning`（`cfb.invalid_workbook_stream`、`cfb.stream_open_error`、`cfb.stream_read_error`、`cfb.table_stream_open_error`、`cfb.table_stream_read_error`），`*_core` 路径会静默丢弃告警。 |
| Core / Classify | `src/classify/format_table.rs:677-686` | `canonicalize_main_format` 兜底将未登记格式 ID 折叠为 `Some("text")`（`SourceText`），未来新增二进制格式漏填表会被误分类；建议改为显式文本白名单或加单测断言。 |
| Core / Stream | `src/detectors/stream.rs:48-56` | `001c112` 使用 `meta.len()` 提前判定 EOF，对正在追加写入的文件存在 TOCTOU 风险（静态文件安全）。建议文档说明前提或按需关闭。 |
| Containers / ZIP | `src/detectors/zip_ooxml/direct_reader.rs:90-124` | `SliceDeflateReader::read` 在 `Status::BufError`（`consumed==0 && produced==0 && !input.is_empty()`）时返回 `Ok(0)` 伪装成干净 EOF，可能掩盖截断/溢出流。 |
| Containers / Budget | `cd_check.rs:199-227`、`ooxml_fast.rs:208-218`、`direct_reader.rs:181-216,423-432`、`packages.rs:150-165`、`epub.rs:97-111`、`iso.rs:56-63`、`dmg.rs:36-47` | 多处 I/O 错误未先检查 `budget_exceeded` / `budget_handle`，导致吞掉预算错误并发出 `zip.truncated_or_corrupted` / `ooxml.*_xml_error` 或继续误判其他包格式；`ooxml_fast.rs` 未调用 `start_window`。 |
| Containers / EPUB/ODF | `src/detectors/zip_ooxml/epub.rs:17-39,169-184,308-314` | 只读前 80 字节 `mimetype` 未校验 EOF，超 80 B 尾随垃圾仍匹配；`ODF_TYPES` 缺少 `*-template` MIME（`.ott`/`.ots`/`.otp`/`.otg`）。 |
| Containers / ZIP | `src/detectors/zip_ooxml/packages.rs:25-120` vs `:146-271` | `check_cd_packages` 与 `ZipArchive` 回退路径的包格式优先级不一致（`epub`/`odf`/`msix`/`vsix`/`nupkg`/`whl`/`xpi`）。 |
| Containers / CFB | `src/detectors/cfb/ppt.rs:82-118` | 硬编码 `Path::new("/Current User")`（而 `cfb/mod.rs:514` 不区分大小写），且吞掉非预算错误（包括 `<16 B` 截断流）仍添加 `cfb.current_user_stream`。 |
| Containers / ZIP | `src/detectors/zip_ooxml/cd_check.rs:438-451`、`direct_reader.rs:327` | `cd_offset > 0` 保护导致 `cd_offset == 0` 时跳过重叠校验。 |
| Formats / Text | `text/config.rs:99-108`、`pre_token.rs:63-69` | `first == b'-'` 时 YAML 抢占 unified diff（`--- a/` 分支成死代码）及 `---` 分隔线文本。 |
| Formats / Text | `src/detectors/text/json.rs:18-33,325-327` | `[2026-12-29 ...]` 日志被误判为 `json`（`Structure`）；合法 JSON 字符串内含 `"/*"` 被误判为 `json5`。 |
| Formats / Rules | `rules/generated/models.rs:178-190` | 2 字节 `b"\x4d\x4d"` `3ds` 规则过宽，劫持 TIFF BE / BigTIFF BE / CRW BE。 |
| Formats / Rules | `src/detectors/rules/registry.rs:345-372` | 2 字节 AAC ADTS（`0xFF 0xF1`/`0xF9`）无校验器，任意 4+ B 匹配即报 `aac`。 |
| Formats / Rules | `rules/generated/subtitles.rs:163-175` | EBU STL 字幕规则与 3D 模型共用 `format_id: "stl"`，且 `validate_binary_6_from_3` 拒绝 ASCII EBU STL。 |
| Formats / Rules | `src/detectors/rules/generated/` | 3 组完全遮蔽的重复规则：`pk`/`pkf`、`uasset`/`unreal_uasset`、`cas`/`msx_rom_cas`（另有 `nmea` `$GP`/`$GPRMC,` 与 `xm` 重叠）。 |
| Formats / Parity | `modern_binary.rs:52-61` vs `registry.rs:233-245` | `crx` 无后缀走 `modern_binary`（无版本校验，`Signature`），有 `.crx` 走规则（校验 v2/v3，`Structure`）。 |
| Formats / Text | `text/source_code/pre_token.rs:18-50` | `trimmed.contains("sh")` 误将 `#!/usr/share/nodejs/node`、`fish`/`csh`/`wish`/`powershell` 判为 `sh`。 |
| Formats / Slice | `src/detectors/slice.rs:140-166,276,286-297` | Binary STL slice 探针绕过 `can_probe_beyond_header`；ISO/DMG/TGA 未命中时仍累加读取字节统计。 |
| Formats / Stream | `stream.rs:201-225,315-343`、`tga.rs:169,183`、`models_bin.rs:87`、`dmg.rs:39,67`、`iso.rs:61` | 直接调用 `detect_stream*` 时预算耗尽被吞为 `Ok(None)`（外层 `detect_path`/`detect_reader` 已缓解）。 |
| Formats / Registry | `src/extension/registry.rs:347,409` | `"dxf" -> "dxf_bin"`、`"feather" -> "arrow"` 与 ASCII DXF (`"dxf"`) / Feather v1 (`"feather"`) 发出 ID 不一致，导致 `fast_path` 漏命中（注：`extension_status` 因本地优先查 `accepted_extensions`，有效文件仍返回 `Match`）。 |
| Facts / Image | `src/facts/image.rs:564-570` | TIFF `BitsPerSample` 忽略 `count > 1`（标准 RGB/RGBA 及 BigTIFF 内联值），回退为 `8 * spp`；`Compression` 使用 `v as u16` 存在截断。 |
| Facts / Audio | `src/facts/audio.rs:826,508,647,650,607` | MP3 `Xing`/`Info` 偏移未计入 CRC 保护位的 2 字节，导致 CRC MP3 漏读 VBR 帧数；`scan_ogg_last_granule`/`skip_id3v2_tag` 丢弃 seek 错误；未知 Ogg 编解码器未检查 `budget_exceeded`。 |
| Facts / Budget | `src/facts/mod.rs:258,284` | `inspect_encoding_facts_path` 构建两个独立 `BudgetReader`，允许最高 2× `max_source_bytes_read`（16 MiB）。 |
| Facts / ZIP | `src/facts/zip_archive.rs:36,189-191`、`video.rs:217` | 32 位目标上存在 `file_len as usize` 截断与 `p + sz` 溢出；空/纯目录 ZIP 误判为 `AlreadyCompressed`（应为 `Unknown`）。 |
| Facts / IO | `src/facts/archive_stream.rs:77`、`image.rs:630` | 单次 `reader.read(&mut header)` 未循环读满，遇短读 `Read` 会跳过后续字段。 |
| CLI / Stdin | `src/cli/stdin.rs:15-23` | 恰好等于 8 MiB 的合法 `--stdin` 输入会被误拒为 `budget.source_read_exceeded`（退出码 3）；应再探测 1 字节确认 EOF。 |
| CLI / Batch | `src/cli/batch/walker.rs:37-39,54-56` | 对每个符号链接无条件 `is_dir()`（`stat` 目标），存在 `ELOOP`/慢挂载风险，且 CLI 直传指向目录的符号链接被静默跳过返回 0。 |
| CLI / i18n | `src/cli/i18n.rs:177,269,282-425` | 约 100 条中文证据解释误放入 `format_warning_explanation_cn` 而非 `format_evidence_explanation_cn`，中文模式下证据解释会回退为英文/代码。 |
| Tests / CI | `tests/test_codex_acceptance_regression.rs:65-182` | 使用共享 `temp_dir()` 固定文件名且无 `Drop` 清理，并发易竞态、panic 会泄漏文件。 |
| Tests / CI | `tests/test_p0_security_fixes.rs:136-153` | `test_p0_4_mismatched_container_hint_no_double_parse` 未断言字节读取/seek/解析次数，且对 `.docx` 传 `extension_hint: Some("xlsx")` 实际校验的是路径扩展名。 |
| Tests / Corpus | `scripts/evaluate_file_corpus.py`、`.github/workflows/ci.yml:62-64` | v1/v2 语料未覆盖第 1–3 批新增的任何格式，也未测试 `--facts` / `--batch --facts`。 |
| Docs | `README.md:355,357`、`rule_tables.rs:1` | 模块数自相矛盾（写 59 vs 60；实际 **`60`**）。多处 `#L` 锚点漂移（`HANDOFF.md:49`、`research/mixed-corpus-baseline-2026-12-29.md:14`、`research/cfb-office-stream-profile-2026-12-29.md:10`）。 |
| Repo | `tasks/` | 未跟踪但被 `.git/info/exclude` 隐藏的 `tasks/{plan,todo,rule-audit}.md` 仍是 2026-11-29 的 `seedarc` 分支快照。 |

### Low & Info 精选

- **Core**：`from_report` 会在无推荐后缀时捏造 `Some(fid)`（`core.rs:260-269`）；`initial_window_size == 0` 误报非空文件为 `input.empty`（`stream.rs:124-146`）；`BudgetReader::budget_exceeded_handle` 返回可写 `Arc` 可能与本地 `bool` 失步（`budget.rs:99-115`）；`detect_path` 冗余调用一次 `compare_extension`（`lib.rs:103,403`）；`extension/registry.rs` 为 CRLF 换行；`Cargo.toml` `exclude` 可补上 `docs/`、`tasks/`、`fuzz/`。
- **Containers**：`zip_ooxml/mod.rs:144-149` 内存重放 `BudgetReader` 未计入外层 `seek_count`；`cfb/office_extra.rs:60-65` 加密 OOXML 未校验 flags 与规范 `(major, minor)` 组合；`databases/pcap.rs:111-119` 2–3 B `M<` / `\n\r` 误报 `Truncated("pcap")`；`archives/nested.rs:51-60` 仅凭 `<svg` 子串判 `svgz`；`disks/vhd.rs` 仅查头不查尾 `conectix`。
- **Formats**：`signatures.rs` 跳表缺少 `b't'` 导致 Apple TrueType `b"true"` 不可达；`engine.rs:500-513` `validate_draco` 拒绝 `POINT_CLOUD_KD_TREE_ENCODING (2)`；`validate_netpbm_binary` 接受无宽高头；`token_scan.rs:269` ES6/TS `import`+`class` 误判为 `py`；`text/source_code/` 9 文件 3,063 行含 219 个顺序 `.contains()` 分支可后续表驱动化。
- **Facts / CLI**：`zip_archive.rs:116,223-238` 应检查 `total_entries == loc.cd_entries` 与 `checked_add`；`audio.rs` Ogg 尾扫未校验 CRC32/lacing、AU 未校验 `data_offset >= 24`；`video.rs` `MAX_MOOV_BYTES = 1 MiB` 与 MKV 64 KiB 限制会漏掉大样本；`main.rs` `--facts` 文本输出在中文模式下未本地化且缺 `1024 B` 截断；`cli/batch/mod.rs:132-135` 单核机器也强开 2 线程、`--help` 漏列 `--facts`；`main.rs` 不支持 `--jobs=N`/`-jN`。
- **CI / Tests / Hygiene**：`ci.yml` 可补 `--locked`；`scripts/run_release_measurements.py:41` 硬编码 `dependencies_count: 43`（实际 `Cargo.lock` 有 `56` 个包）；`fuzz/` 缺少 `inspect_encoding_facts_bytes` 和 `detect_reader` 目标；4 个重 benchmark 测试占调试期 `cargo test` 的 93% 耗时（56.17s / 60.67s），可考虑迁移或加门控；工作区存在未跟踪的空 `.cargo_home/`、2 份任务书草稿（`docs/KindProbe与WorDF_cfb升级任务书.md`、`docs/kindprobe-requirements-r1.md`）以及被 `.gitignore` 忽略的 548 MB `.sandbox-test/`（其中 `toss/` 占 542 MB）。

---

## 4. 建议修复顺序

1. **P0（安全/挂起/正确性）**：JPEG 栈缓冲扫描（`facts/image.rs`）、FIFO `metadata` 先行检查（`facts/mod.rs`、`lib.rs`）、AXML 字符串池去分配（`apk_manifest.rs`）、ZIP64 哨兵回退（`cd_check.rs`）、`npz` 回退补齐（`packages.rs`）、AVI `DIB`/`RAW` 判定修复（`facts/video.rs`）、`fast_path.rs` 抢占保护。
2. **P1（预算语义与误报治理）**：`*_core` 预算告警覆写 + 补齐 5 个 CFB 告警码、`SliceDeflateReader` `BufError`、`cd_check`/`ooxml_fast`/`direct_reader`/`iso`/`dmg` 预算错误透传、`inspect_encoding_facts_path` 共享预算、MP3 CRC `Xing`/`Info` 偏移、`--stdin` 8 MiB 边界探测、`i18n.rs` 证据解释归位、text（diff/json/json5/sh shebang）与 rules（`3ds`/`aac`/`ebu_stl`/重复规则）校准。
3. **P2（测试与文档同步）**：为 `001c112` 热路径与第 1–3 批格式补回归测试及语料夹具；修复 `test_codex_acceptance_regression.rs` 临时文件竞态；更新 `README.md`、`CHANGELOG.md`（添加 `[Unreleased]`）、`rule_tables.rs:1` 注释和 `research/*.md` 漂移锚点；清理 `.cargo_home/` 与 `.sandbox-test/toss/`。
