# KindProbe 面向 Toss 的分支任务书

## 目标与基线

KindProbe 是一方项目。建议在 KindProbe 仓库从 Toss 已使用的 v0.2.1 提交 `9c2d858929a62c6aacc0f1ae0a541396d53f6cb1` 建立 `toss-integration` 分支。若从更新的提交起步，在交付记录说明基线差异。首轮交付一个可由 Toss 单独选择的精简库构建，保留分派所需的识别能力与资源约束，裁掉通用 CLI、完整报告及 Toss 无需运行的探测器。Toss 用识别结果决定查看、播放、解包或显示基础信息，分派决策由 Toss 负责。

Toss 的已合并基线为 `2083869f`，`content-detection` 由 `full` 启用。以下契约来自实际调用。[Toss 分派适配器](https://github.com/vusiif/Toss/blob/2083869f92d5b902f52798e1969f2de05e5ba27c/src/detection/mod.rs) · [固定的 KindProbe 源码](https://github.com/vusiif/KindProbe/tree/9c2d858929a62c6aacc0f1ae0a541396d53f6cb1)

## 必须保持的接口

```rust
pub fn detect_path_core(
    path: &Path,
    options: &DetectOptions,
) -> Result<DetectionCore, DetectError>;

pub fn detect_reader_core<R: Read + Seek>(
    reader: &mut R,
    options: &DetectOptions,
) -> Result<DetectionCore, DetectError>;
```

现有 Toss 用 `detect_path_core(path, &DetectOptions::default())`，路径 API 会在默认选项下推导扩展名提示，同时验证打开的是普通文件。现有 reader API 是未来复用文件句柄的接入点。它接收扩展名提示时使用 `DetectOptions::extension_hint`，切换调用方时要比较路径与 reader 的结果一致性。保留结果的静态标识、轻量表示和类型化错误。Toss 消费下列字段。

| 字段 | Toss 用途 |
| --- | --- |
| `format_id` | 用稳定 ID 选择功能。可能为空。 |
| `container_id` | 用到 `zip`、`cfb` 判断通用容器与具体文档。 |
| `category` | 有归档后缀的特定 ZIP 包会使用 `package` 分类。 |
| `identification` | `Format` 表示可以进入具体格式映射。保留 `ContainerOnly` 与 `Unknown` 的语义。 |
| `verification` | DOC、DOCX、XLSX、XLSM、EPUB 要求 `Structure`。其余保留 `Signature`、`None` 和现有语义。 |
| `inspection` | Toss 对 ZIP／CFB 检查 `Complete`。保留 `Limited`、`Ambiguous`，达到预算时应准确表达完成程度。 |
| `warning` | Toss 比较 `zip.truncated_or_corrupted` 这个诊断代码。诊断的人类可读文字可独立调整。 |

检测结果只表达内容证据、完成程度和诊断。Toss 自己决定能否自动解包、如何处理后缀冲突、是否显示未知文件信息及退出码。路径 I/O 错误继续以 `DetectError` 返回，调用侧可沿用当前降级逻辑。

## Toss 需要的格式

| 组别 | 当前使用的 ID | 验收重点 |
| --- | --- | --- |
| Word、Excel、EPUB | `doc`、`docx`、`xlsx`、`xlsm`、`epub` | 按现有结构证据确认，支持改名、大小写和无后缀。 |
| 归档 | `zip`、`7z`、`rar` | 普通 ZIP、带 JAR 清单的 ZIP、损坏或截断 ZIP。 |
| PDF 与图片 | `pdf`、`jpeg`、`png`、`bmp`、`gif` | 证据与现有 ID 稳定。 |
| 音视频 | `mp4`、`mov`、`mkv`、`webm`、`avi`、`mp3`、`flac`、`wav` | ID 表示识别到的格式或容器，播放能力由媒体后端判断。 |

CSV／TSV 目前由 Toss 按扩展名路由，分隔符和编码由表格解析层负责。目录在调用 KindProbe 前由 Toss 判定。新增格式识别可以独立发布，Toss 的功能映射需要单独评估。

## 精简构建的保留与裁减

建议新增 `toss-core` feature，给出 `default-features = false, features = ["toss-core"]` 的 Toss 依赖配方。通用构建仍可使用已有 CLI 和扩展识别能力。固定版本的 Cargo.toml 暂无这种 feature 划分，需要验证新增开关与默认配置、全 feature 配置能够一起构建。

| 功能组 | Toss 专用构建的处理 |
| --- | --- |
| 独立命令行、批量任务、队列、进度和 CLI JSON 输出 | 首批剥离，用 `required-features` 约束 bin。固定版本的 `serde_json` 调用点在 CLI，先将其设为随 CLI 启用，再检查根依赖图。 |
| 完整 `DetectionReport`、详细统计、证据列表与序列化 | 只保留 Toss 用的 core 返回和诊断。将报告 API 和仅为它存在的序列化代码独立成 feature。状态枚举当前也派生 Serde，先拆开派生和结果逻辑，再判断精简库能否移除 `serde`。 |
| 可执行文件、磁盘映像、数据库、字体、其他电子书与深度文本分类 | 列为候选移除项。检查共享签名、扩展提示和通用未知结果的路径后分组关闭。以 Toss 的最终分派相同为门槛，包括改名和无后缀输入。 |
| 非 Toss 归档的嵌套探测 | 可试关闭不影响 Toss 分派的深层识别，例如 gzip 里的二次格式判断。ZIP／OOXML 路径也使用 `flate2`，因此仍需检查该库的保留范围。 |
| ZIP／CFB 结构区分、Toss 支持的媒体图片、资源预算 | 保留 DOC／DOCX、XLSX／XLSM、EPUB 与普通容器的区分，保留受限和歧义状态、损坏 ZIP 诊断及安全分派所需的旁支证据。关闭某探测器前验证通用 ZIP、JAR 和其他 ZIP 包仍沿用当前 Toss 策略。 |

裁减先看 Cargo 依赖图和 full Release 链接结果。独立 CLI 本来就不随库链接，移除它的主要价值可能是依赖或构建时间。全功能 Toss 也从其他功能使用序列化和压缩库，KindProbe 少一个依赖边不等于 Toss EXE 变小。

## 任务顺序

### 1. 固化分派契约

- 建立小型公开或可合成的样本矩阵，逐项记录 `format_id`、`container_id`、`category`、三个状态和诊断代码。预期值从固定版本和 Toss 集成测试提取。
- 验证 DOCX 改名为 `.zip`、XLSX 改名为 `.zip`／`.csv`、DOC 改名为 `.docx`、EPUB 改名为 `.xlsx`。端到端确认仍进入正确阅读器且源文件哈希一致。
- 加入普通 ZIP 带 JAR 清单、伪装成文档的通用 ZIP／CFB、通用 ZIP／CFB 无后缀、损坏 ZIP、空文件和预算耗尽样本。核对 Toss 在容器证据不足时的现有处理，特别是自动解包入口。
- 验证路径和 reader API 的一致性，包括 `extension_hint`、原生路径表示、Unicode 文件名、拒绝非普通文件和调用方传入的只读句柄。对 reader 的初始位置、调用后位置和调用方可否续读给出明确契约与测试，接入 Toss 前先验证其实际行为。

### 2. 逐批启用精简构建

- 第一批拆 CLI 和完整报告，保持 core 识别流程一致。第二批按家族隔离通用探测器，每批跑一遍 Toss 分派矩阵并记录裁掉的功能与实测收益。
- 在 KindProbe 对照通用库与 `toss-core` 的运行时依赖、构建依赖和干净构建耗时。在 Toss 对照同一全功能 EXE 的体积、启动与分派。若最终收益只落在独立项目的依赖树，交付记录注明收益范围。

### 3. 检查精简后的剩余识别开销

当前默认预算为 4 KiB 初始窗口、8 MiB 累计源读取、1 MiB ZIP 目录窗口、10,000 条目、256 KiB 单个解压 XML、1 MiB 累计解压和 XML 深度 64。现有 reader 路径还使用 seek 次数预算。首轮对照现有默认值，任何预算调整都要对照结构识别和受限状态。

- 优先测小型文件、无后缀文件、大中央目录 ZIP、复杂 OOXML 和大 CFB。分开记录单次 API 耗时、进程启动到识别完成、总读取字节、read／seek 次数、峰值内存和预算触发统计。
- 用计数型 `Read + Seek` 包装器量化重复读区间。若确认成本明显，优先减少已读头部重复读取或结构检查中对同一元数据的重复解析。
- 量化 Toss 从路径 API 换到 reader API 的收益。保留常规文件验证和扩展名提示，不依靠后缀决定是否跳过必要的结构检查。文件句柄复用取决于具体识别或解析后端。
- 若测出同一探测路径仍有明显开销，优先优化现有 core 路径。单独设计新 API 前，给出普通 ZIP、Office 和 EPUB 分派一致的对照和读盘收益。

## 验收与回接交付

- KindProbe 分支给出基线与候选完整提交号、测试日志、原始 A/B 数据、ID／状态／诊断差异表及依赖变化。没有差异时可提交同一矩阵的结果校验。用同组样本交错复测，报告中位数、P95 和资源量，标记冷缓存与热缓存。
- Toss 用不可变提交更新 `Cargo.toml` 的 `kindprobe` Git revision、精简 feature 与 `Cargo.lock`。候选回接检查 Windows MSVC x64 和 Linux x86_64，并用 Toss 的 Rust 1.92 最低版本检查。Toss 需要全功能和无默认功能回归。
- 用 Toss 的 `info`、自动入口、`view` 和归档入口覆盖分派。可先运行 `cargo test --locked --all-features --test info --test archive --test word --test word_legacy --test epub --test spreadsheet`，再运行全功能及无默认功能的完整测试。
- 启动延迟以完整 Toss Release 和用户能看到的首屏为准。独立 API 少读多少字节与整机等待时间分别报告。
