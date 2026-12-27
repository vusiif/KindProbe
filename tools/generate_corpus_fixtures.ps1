#Requires -Version 7.0
param(
    [Parameter(Mandatory)]
    [string] $OutputDirectory
)

$ErrorActionPreference = 'Stop'
$output = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Path $output | Out-Null

$csvRows = @(
    [pscustomobject]@{ Item = 'Square, large'; Location = '東京'; Note = 'He said "ready".' }
    [pscustomobject]@{ Item = 'Circle'; Location = 'München'; Note = ('First line' + [char]10 + 'Second line, with a comma') }
    [pscustomobject]@{ Item = 'Triangle'; Location = 'الرياض'; Note = '' }
)
$csvRows | Export-Csv -LiteralPath (Join-Path $output 'powershell.csv') -Encoding utf8NoBOM -UseQuotes Always

$tsvRows = @(
    [pscustomobject]@{ Item = 'Square'; Location = '北京'; Note = ('Left' + [char]9 + 'Right') }
    [pscustomobject]@{ Item = 'Circle'; Location = '서울'; Note = ('Before' + [char]10 + 'After') }
    [pscustomobject]@{ Item = 'Triangle'; Location = 'Québec'; Note = 'A doubled "quote" field.' }
)
$tsvRows | Export-Csv -LiteralPath (Join-Path $output 'powershell.tsv') -Delimiter ([char]9) -Encoding utf8NoBOM -UseQuotes Always

function New-CorpusArchive {
    param(
        [string] $Path,
        [string[]] $Names,
        [IO.Compression.CompressionLevel] $Compression
    )

    $timestamp = [DateTimeOffset]::new(2026, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
    $archive = [IO.Compression.ZipFile]::Open($Path, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($name in $Names) {
            $entry = $archive.CreateEntry($name, $Compression)
            $entry.LastWriteTime = $timestamp
            $payload = [Text.Encoding]::UTF8.GetBytes('Fixture entry ' + $name + [char]10)
            $stream = $entry.Open()
            try {
                $stream.Write($payload, 0, $payload.Length)
            } finally {
                $stream.Dispose()
            }
        }
    } finally {
        $archive.Dispose()
    }
}

$multilingual = @(
    '资料/年度/摘要.txt',
    '日本語/記録.txt',
    'français/été/résumé.txt',
    'español/edición/índice.txt',
    'العربية/وثائق/ملخص.txt',
    '한국어/자료/기록.txt'
)
New-CorpusArchive -Path (Join-Path $output 'multilingual.zip') -Names $multilingual -Compression Optimal

$sections = @('资料', '日本語', 'français', 'español', 'العربية', '한국어')
$deepTree = for ($index = 0; $index -lt 96; $index++) {
    $section = $sections[$index % $sections.Count]
    $batch = [math]::Floor($index / $sections.Count)
    "$section/batch_$batch/reports/year_2026/entry_$index.txt"
}
New-CorpusArchive -Path (Join-Path $output 'deep-tree.zip') -Names $deepTree -Compression NoCompression

$tabularExporter = "PowerShell $($PSVersionTable.PSVersion) Export-Csv"
$zipExporter = ".NET $([Environment]::Version) System.IO.Compression.ZipArchive"
$sources = @(
    @{file = 'powershell.csv'; format = 'csv'; container = $null; exporter = $tabularExporter},
    @{file = 'powershell.tsv'; format = 'tsv'; container = $null; exporter = $tabularExporter},
    @{file = 'multilingual.zip'; format = 'zip'; container = 'zip'; exporter = $zipExporter},
    @{file = 'deep-tree.zip'; format = 'zip'; container = 'zip'; exporter = $zipExporter}
)
$manifest = foreach ($source in $sources) {
    $file = Get-Item -LiteralPath (Join-Path $output $source.file)
    [ordered]@{
        file = $source.file
        expected_format = $source.format
        expected_container = $source.container
        size_bytes = $file.Length
        sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        exporter = $source.exporter
    }
}
$json = ConvertTo-Json -InputObject @($manifest) -Depth 3
[IO.File]::WriteAllText((Join-Path $output 'manifest.json'), $json + [Environment]::NewLine)
