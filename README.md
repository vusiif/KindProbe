# KindProbe (`seedarc` 分支)

> 面向 **SeedArc** 压缩归档器的离线、确定性文件事实参照实现与可复现规则集导出工具。

- **许可证**：`GPL-3.0-or-later`（详见 [LICENSE](LICENSE) 与 [seedarc/PROVENANCE.md](seedarc/PROVENANCE.md)）
- **基线版本**：从冻结主线 `v0.2.1` (`9c2d858`) 裁剪与演进而来
- **当前规则集 (`seedarc/rules.json`)**：
  - `schema`: `"kindprobe-seedarc-rules/1"`
  - `ruleset_id`: `sha256:4331dcae7434bc3c15b2adaa871f3eccb0d25f516fd868c484cd975381d0b72c`
  - **563** 个保留格式、**624** 条有序匹配规则、**20** 个封闭结构检查、**1,386** 条确定性测试向量

---

## 1. 分支定位与职责边界

在 `seedarc` 分支上，KindProbe 只报告**可逐字节复现的文件事实**，供 SeedArc 的 C++23 匹配器在压缩前决策使用：

- **统一输出 (`SeedArcResult`)**：
  - `format`: 格式 ID（如 `"jpeg"`, `"flac"`, `"zip"`, `"pe"`, `"text"`）或 `null`（未识别）
  - `container`: 容器 ID（如 `"zip"`, `"cfb"`, `"riff"`, `"isobmff"`, `"matroska"`, `"tar"`）或 `null`
  - `payload`: 载荷压缩状态（`"compressed"` / `"none"` / `"mixed"` / `"unknown"`）
  - `limited`: 是否因读取预算上限而未能完成结构检查（布尔值）
  - `facts`: 容器结构事实（ZIP 条目字节统计、PE 附加数据 `overlay_*`、CFB 内嵌 `MSCF` CAB 流统计）
- **有界输入模型 (`SeedArcBudget`)**：
  - `head`: `65,536` B，`tail`: `65,536` B
  - `extra_reads`: 最多 `2` 次，每次最多 `4,096` B
  - `zip_directory_bytes`: 专用单次中央目录读取上限 `1,048,576` B（1 MiB，最多 `10,000` 条目）
- **针对压缩场景的格式归并**：
  - OOXML / ODF / EPUB / APK / IPA / JAR 等全部归并为 `zip`（由 `zip_central_directory` 统计存储与压缩字节决定 `payload`）
  - DOC / XLS / PPT 等归并为 `cfb`（由 `cfb_cab_streams` 探测内嵌 CAB 流）
  - `tar.gz` / `svgz` 归并为 `gzip`（`payload = "compressed"`）
  - 所有纯文本、源码、XML、JSON、YAML、INI、PEM、字幕、播放列表、编译器 IR 与 ASCII 领域交换格式统一归并为 `text`（`payload = "none"`）
  - 移除扩展名诊断、人读多语言报告与重型解析依赖，仅保留 `serde` 与 `serde_json`
- **严格禁止事项**：`#![forbid(unsafe_code)]`，检测与导出路径零浮点运算、零宿主环境依赖、零网络访问，不做“存储还是压缩”的策略阈值判断。

---

## 2. 交付契约文件 (`seedarc/`)

| 文件 | 说明 |
|---|---|
| [seedarc/BRIEF.md](seedarc/BRIEF.md) | `seedarc` 分支任务书与硬性验收要求 |
| [seedarc/rules.json](seedarc/rules.json) | RFC 8785 (JCS) 规范化规则表与 SHA-256 `ruleset_id`（结尾无换行） |
| [seedarc/CHECKS.md](seedarc/CHECKS.md) | 20 个封闭结构检查的逐字节整数规范（供 C++23 独立实现） |
| [seedarc/PAYLOAD.md](seedarc/PAYLOAD.md) | 全部 563 个保留格式的 `payload` / `payload_from` 分类表与理由 |
| [seedarc/PROVENANCE.md](seedarc/PROVENANCE.md) | GPL-3.0-or-later 许可、依赖审计、Apache-2.0 Tika 署名与样本来源策略 |
| [seedarc/vectors.jsonl](seedarc/vectors.jsonl) | 1,386 条按 `name` 排序的 JCS 测试向量（含正反例、边界长度、顺序消歧与容器事实） |
| [seedarc/CHANGELOG.md](seedarc/CHANGELOG.md) | 各 `seedarc-rN` 交付版本的规则集哈希、归并清单与向量期望变更记录 |

---

## 3. 快速上手与常用命令

### 3.1 Rust API

```rust
use std::io::Cursor;
use kindprobe::seedarc::{detect_seedarc_reader, detect_seedarc_window, InputWindow, PayloadState};

let data = b"Plain UTF-8 text payload\n";
let res = detect_seedarc_reader(&mut Cursor::new(data))?;
assert_eq!(res.format.as_deref(), Some("text"));
assert_eq!(res.payload, PayloadState::None);
assert!(!res.limited);

let win = InputWindow::from_slice(data);
assert_eq!(detect_seedarc_window(&win), res);
```

### 3.2 导出规则表与测试向量

```bash
# 重新生成 seedarc/rules.json 与 seedarc/vectors.jsonl（同一提交多次运行逐字节一致）
cargo run --release --bin seedarc-export -- seedarc
```

### 3.3 CLI JSON / 批量探测

```bash
# 单文件 JSON 输出
cargo run --release --bin kindprobe -- --json fixtures/valid_png.png

# 目录并发批量 JSONL 扫描
cargo run --release --bin kindprobe -- --batch -r --jsonl fixtures/real
```

### 3.4 验证与独立求值器核对

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo test --doc
```

其中 [tests/test_seedarc_independent_eval.rs](tests/test_seedarc_independent_eval.rs) 包含完全不调用检测器内部实现的独立洁净室求值器（仅依 `rules.json` 与 `CHECKS.md` 编写），验证全部 1,386 条向量、全部 624 条规则可达性以及 5,000+ 次确定性差分模糊变异与 Rust 参照实现逐字节一致。
