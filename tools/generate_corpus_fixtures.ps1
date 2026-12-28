#Requires -Version 7.0
param(
    [Parameter(Mandatory)]
    [string] $OutputDirectory,

    [switch] $IncludeContainerFixtures
)

$ErrorActionPreference = 'Stop'
if ($IncludeContainerFixtures) {
    $infoZip = (Get-Command zip -CommandType Application | Select-Object -First 1).Source
    $pandoc = (Get-Command pandoc -CommandType Application | Select-Object -First 1).Source
    $zipVersion = & $infoZip -v | Select-String '^This is Zip ([0-9.]+).*by Info-ZIP\.'
    if ($LASTEXITCODE -ne 0 -or !$zipVersion) { throw 'Expected an Info-ZIP executable named zip' }
    $infoZipExporter = 'Info-ZIP ' + $zipVersion.Matches[0].Groups[1].Value
    $pandocVersion = & $pandoc --version
    if ($LASTEXITCODE -ne 0) { throw 'Unable to read the Pandoc version' }
}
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
            if ($name.EndsWith('/')) {
                $entry.ExternalAttributes = 0x10
                continue
            }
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

if ($IncludeContainerFixtures) {
    $explicitTree = foreach ($section in $sections) {
        "$section/"
        for ($index = 0; $index -lt 6; $index++) {
            "$section/batch_$index/"
        }
        "$section/batch_0/note.txt"
    }
    New-CorpusArchive -Path (Join-Path $output 'dotnet-explicit-dirs.zip') -Names $explicitTree -Compression Optimal

    $inputDirectory = Join-Path $output 'container-input'
    New-Item -ItemType Directory -Path $inputDirectory | Out-Null
    $reportDirectory = Join-Path $inputDirectory 'reports'
    $emptyDirectory = Join-Path $reportDirectory 'empty'
    $summary = Join-Path $reportDirectory 'summary.txt'
    $document = Join-Path $inputDirectory 'field-notes.md'
    $previousEpoch = $env:SOURCE_DATE_EPOCH
    try {
        New-Item -ItemType Directory -Path $reportDirectory, $emptyDirectory | Out-Null
        [IO.File]::WriteAllText($summary, 'Three field markers were recorded.' + [char]10)
        $fixedTime = [DateTime]::new(2026, 1, 1, 0, 0, 0)
        foreach ($path in $summary, $emptyDirectory, $reportDirectory) {
            (Get-Item -LiteralPath $path).LastWriteTime = $fixedTime
        }
        Push-Location -LiteralPath $inputDirectory
        try {
            & $infoZip -q -X -0 (Join-Path $output 'infozip-explicit-dirs.zip') 'reports/' 'reports/empty/' 'reports/summary.txt'
            if ($LASTEXITCODE -ne 0) { throw 'Info-ZIP failed to write the directory fixture' }
        } finally {
            Pop-Location
        }

        $markdown = @'
---
title: Field Notes
author: KindProbe Fixtures
lang: en
date: 2026-01-01
identifier: 'urn:uuid:a4879d16-2875-4409-b945-40c98342ec35'
---

# Morning survey

Three brass markers stood beside the rain gauge.
The notebook labels were Café, 東京, and Reykjavík.
'@
        [IO.File]::WriteAllText($document, $markdown)
        $env:SOURCE_DATE_EPOCH = '1767225600'
        foreach ($format in @(@{writer = 'epub3'; extension = 'epub'}, @{writer = 'odt'; extension = 'odt'})) {
            $target = Join-Path $output ('pandoc-field-notes.' + $format.extension)
            & $pandoc --from markdown --to $format.writer --data-dir $inputDirectory --output $target $document
            if ($LASTEXITCODE -ne 0) { throw "Pandoc failed to write $($format.extension)" }
        }
    } finally {
        $env:SOURCE_DATE_EPOCH = $previousEpoch
        [IO.File]::Delete($document)
        [IO.File]::Delete($summary)
        foreach ($path in $emptyDirectory, $reportDirectory, $inputDirectory) {
            if ([IO.Directory]::Exists($path)) { [IO.Directory]::Delete($path) }
        }
    }

    $sources += @(
        @{file = 'infozip-explicit-dirs.zip'; format = 'zip'; container = 'zip'; exporter = $infoZipExporter},
        @{file = 'dotnet-explicit-dirs.zip'; format = 'zip'; container = 'zip'; exporter = $zipExporter},
        @{file = 'pandoc-field-notes.epub'; format = 'epub'; container = 'zip'; exporter = $pandocVersion[0] + ' epub3'},
        @{file = 'pandoc-field-notes.odt'; format = 'odt'; container = 'zip'; exporter = $pandocVersion[0] + ' odt'}
    )
}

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
