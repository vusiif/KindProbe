# KindProbe 文件语料基线 v2

[v1](file-corpus-baseline-v1.md) 提供 22 份独立输入和 58 个用例。v2 增加下列 10 份文件，每份以原名、无后缀和错后缀运行。

| 样本 | 来源 | 覆盖 |
| --- | --- | --- |
| `powershell.csv` | PowerShell 7.7.0 Export-Csv | 引号内逗号、双引号转义、跨行字段和空字段 |
| `powershell.tsv` | PowerShell 7.7.0 Export-Csv | 引号内制表符、双引号转义和跨行字段 |
| `multilingual.zip` | .NET 11.0.0 ZipArchive | 6 个 Deflate 条目，含多语言名称和最多 2 层目录 |
| `deep-tree.zip` | .NET 11.0.0 ZipArchive | 96 个 Stored 条目，含多语言名称和 4 层目录 |
| `infozip-explicit-dirs.zip` | Info-ZIP 3.0 | 3 个 Stored 条目，其中 2 个是显式目录，包含一个空目录 |
| `dotnet-explicit-dirs.zip` | .NET 11.0.0 ZipArchive | 48 个条目，其中 42 个是显式目录，含多语言名称和 6 个 Deflate 文件 |
| `pandoc-field-notes.epub` | Pandoc 3.8.3 EPUB 3 | 9 个条目，含 `mimetype`、导航和正文 |
| `pandoc-field-notes.odt` | Pandoc 3.8.3 ODT | 6 个条目，含 `mimetype`、ODF 1.3 清单和正文 |
| `excel-field-log.xls` | Microsoft Excel 16.0 | Excel 97–2003 CFB 工作簿，含文本和数值单元格 |
| `powerpoint-field-log.ppt` | Microsoft PowerPoint 16.0 | PowerPoint 97–2003 CFB 演示文稿，含一张带标题和正文的幻灯片 |

前两批的表格、归档载荷和文档正文均为本项目创建的受控内容。用 Python 标准库核对了表格字段、归档 CRC、显式目录条目和文档结构。EPUB 和 ODT 来自同一份 Markdown，首个条目都是未压缩的 `mimetype`，两份文档均能用 Pandoc 读回正文。生成器固定归档时间和 EPUB 标识符，两次重生成的八份夹具及当时的清单逐字节一致。 [样本清单与 SHA-256](../fixtures/corpus-v2/manifest.json) · [Pandoc 可重复构建说明](https://pandoc.org/MANUAL.html#reproducible-builds)

两份旧版 Office 夹具使用原创内容，保存前调用 Office 的文档和个人信息移除接口，保存后用各自的应用重新打开并核对工作表数值和幻灯片标题。错误后缀测试将 `.xls` 和 `.ppt` 互换，以覆盖同属 CFB 的两种格式。清单固定了实际导出字节的 SHA-256。 [Excel 导出格式](https://learn.microsoft.com/en-us/office/vba/api/excel.xlfileformat) · [PowerPoint 导出格式](https://learn.microsoft.com/en-us/office/vba/api/powerpoint.ppsaveasfiletype)

## 运行

```sh
cargo build --release --locked
python scripts/evaluate_file_corpus.py --suite v2 --strict
```

`--strict` 在任何识别结果、检查状态或后缀诊断与预期不符时返回退出码 1，同时输出完整 JSON。预期的 XML 深度限制仍算通过。省略 `--strict` 可生成对照报告，结果差异不影响退出码。Windows、Linux 和 macOS CI 使用各自 Rust 测试构建出的 CLI 运行 v2 严格检查。 [CI 配置](../.github/workflows/ci.yml)

Release 工作流在打包前用各平台的 Release CLI 运行同一套严格检查。任一平台失败时，发布任务将跳过。 [Release 配置](../.github/workflows/release.yml)

默认套件和 `--suite v1` 都运行原有 58 个用例。用 `--binary` 可指定另一个支持 `--jsonl-report` 的 KindProbe 构建。评测直接读取已生成的文件。以下命令用 PowerShell 7、Info-ZIP 的 `zip` 和 Pandoc 重新导出前两批 8 份夹具，目标目录应为新目录。省略 `-IncludeContainerFixtures` 可单独重生成第一批四份文件。两份 Office 夹具作为 Excel 和 PowerPoint 的固定导出快照保存。

```powershell
./tools/generate_corpus_fixtures.ps1 -OutputDirectory .sandbox-test/corpus-v2-regenerated -IncludeContainerFixtures
```

## 结果

| 套件 | 独立输入 | 符合预期 | 误判 | 漏判 | 预期受限 | 非预期受限 | 后缀诊断差异 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| v1 | 22 | 58/58 | 0 | 0 | 1 | 0 | 0 |
| v2（第一批，`18c9490` CI） | 26 | 70/70 | 0 | 0 | 1 | 0 | 0 |
| v2（显式目录、EPUB 和 ODT，`50debb2` CI） | 30 | 82/82 | 0 | 0 | 1 | 0 | 0 |
| v2（含 XLS 和 PPT） | 32 | 88/88 | 0 | 0 | 1 | 0 | 0 |

加入 XLS 和 PPT 后，Windows x64 的 v0.3.2 Debug 和 Release CLI 均通过 88 个严格用例，JSON 报告一致。两份 Office 夹具的六个用例都识别为预期格式与 CFB 容器，检查完整且无警告。唯一的预算限制仍来自原有 XML 深度对照。 [第一批三平台 CI](https://github.com/vusiif/KindProbe/actions/runs/52204979250) · [82 项三平台 CI](https://github.com/vusiif/KindProbe/actions/runs/52207615154)
