# KindProbe 文件语料基线 v2

2026-12-28，在 Windows x64 上使用 `v0.3.1`（`d3b734b`）的 Release 二进制复测。[v1](file-corpus-baseline-v1.md) 提供原有 22 份独立输入和 58 个用例，v2 加入下列四份文件。每份新增文件均以原名、无后缀和错后缀运行。

| 样本 | 来源 | 覆盖 |
| --- | --- | --- |
| `powershell.csv` | PowerShell 7.7.0 Export-Csv | 引号内逗号、双引号转义、跨行字段和空字段 |
| `powershell.tsv` | PowerShell 7.7.0 Export-Csv | 引号内制表符、双引号转义和跨行字段 |
| `multilingual.zip` | .NET 11.0.0 ZipArchive | 6 个 Deflate 条目，含多语言名称和最多 2 层目录 |
| `deep-tree.zip` | .NET 11.0.0 ZipArchive | 96 个 Stored 条目，含多语言名称和 4 层目录 |

用 Python 的标准 CSV 读取器核对了表格字段，用 ZIP 读取器核对了成员名称、目录深度和 CRC。两个 ZIP 均使用普通文件条目，表格和归档载荷为本项目创建的受控内容。两次生成的四份文件和清单逐字节一致。 [样本清单与 SHA-256](../fixtures/corpus-v2/manifest.json)

## 运行

```sh
cargo build --release --locked
python scripts/evaluate_file_corpus.py --suite v2 --strict
```

`--strict` 在任何识别结果、检查状态或后缀诊断与预期不符时返回退出码 1，同时输出完整 JSON。预期的 XML 深度限制仍算通过。省略 `--strict` 可生成对照报告，结果差异不影响退出码。Windows、Linux 和 macOS CI 使用各自 Rust 测试构建出的 CLI 运行 v2 严格检查。 [CI 配置](../.github/workflows/ci.yml)

默认套件和 `--suite v1` 都运行原有 58 个用例。用 `--binary` 可指定另一个支持 `--jsonl-report` 的 KindProbe 构建。要重新导出新样本，可在 PowerShell 7 中运行以下命令，目标目录应为新目录。

```powershell
./tools/generate_corpus_fixtures.ps1 -OutputDirectory .sandbox-test/corpus-v2-regenerated
```

## 结果

| 套件 | 独立输入 | 符合预期 | 误判 | 漏判 | 预期受限 | 非预期受限 | 后缀诊断差异 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| v1 | 22 | 58/58 | 0 | 0 | 1 | 0 | 0 |
| v2 | 26 | 70/70 | 0 | 0 | 1 | 0 | 0 |

v2 的 12 个新增用例全部符合预期。唯一的预算限制仍来自原有 XML 深度对照。相同二进制连续运行两次 v2，JSON 报告内容一致。
