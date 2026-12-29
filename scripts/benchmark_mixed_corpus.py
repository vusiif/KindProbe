#!/usr/bin/env python3
"""Measure KindProbe path detection on a fixed mix of existing fixtures."""

import argparse
import hashlib
import json
import os
import platform
import subprocess
from pathlib import Path
from statistics import mean, median


ROOT = Path(__file__).resolve().parents[1]
ROUNDS = 7
WARMUP_PASSES = 4
PASSES = 40
SAMPLES = (
    ("fixtures/corpus-v2/infozip-explicit-dirs.zip", "zip", "zip",
     "a489eb1ba2d24c460065ad9e78277c9afcc9f7d073ed885d260e11cfcb3ac964"),
    ("fixtures/corpus-v2/powershell.csv", "csv", None,
     "e6a70c0383af5990a3c9da44f54ca284ea2dc598603d243cfbaa2480b357e6af"),
    ("fixtures/true_doc.doc", "doc", "cfb",
     "a9d618de1ce00f461d9a25865466faf019fe5581149d68eb2e913535fbf368dd"),
    ("fixtures/corpus-v2/pandoc-field-notes.epub", "epub", "zip",
     "a263a72971952ccbe4b4d3fc7a20fbac145ffb39972f719dd6fd9fc4afdafe2c"),
    ("fixtures/exported/data.json", "json", None,
     "c89cdff6df2c9af5a108c839a216d466d4b8ea82f66b5cd86ff9d6e70aa12662"),
    ("fixtures/corpus-v2/excel-field-log.xls", "xls", "cfb",
     "399da646e228966f1c39ca9daefde132d1d3121b65878098d23a3ff524435d3b"),
    ("fixtures/corpus-v2/deep-tree.zip", "zip", "zip",
     "016a4bc993e742e7089176eb381404ad35ce0c82644ffa2669c94a4b1e096eb7"),
    ("fixtures/corpus-v2/powershell.tsv", "tsv", None,
     "1e907f3eea1a476cf67505904afb78de05071ae6fe8eb6c4b3ca40f407070438"),
    ("fixtures/corpus-v2/powerpoint-field-log.ppt", "ppt", "cfb",
     "d45c846f96a346c0844b43e7ad549cac65eafb3c110b8e9c891246d2af96e55b"),
    ("fixtures/corpus-v2/pandoc-field-notes.odt", "odt", "zip",
     "666cc566cc993e86644b69ccf23ff3191137de46982ecba9c928fca4be7cbe54"),
    ("tools/data/tika-mimetypes.xml", "xml", None,
     "d2db9e72c5a8f57358e37c560b7a16d1cc6940bc1377cf4712e86dc099630204"),
    ("fixtures/true_docx.docx", "docx", "zip",
     "8b65775caa93690b07ea2e91f6a48e8d7510663e04fb84b804f689ef38edb4a7"),
)


def run_cli(binary, *arguments):
    return subprocess.run(
        [str(binary), *arguments], cwd=ROOT, capture_output=True,
        encoding="utf-8", check=True, timeout=30,
    ).stdout


def measure_round(binary, round_index):
    offset = round_index % len(SAMPLES)
    order = SAMPLES[offset:] + SAMPLES[:offset]
    if round_index % 2:
        order = order[::-1]
    batch = order * (WARMUP_PASSES + PASSES)
    output = run_cli(binary, "--jsonl-report", "-j", "1", *(item[0] for item in batch))
    rows = [json.loads(line) for line in output.splitlines()]
    if len(rows) != len(batch):
        raise ValueError(f"Expected {len(batch)} batch rows, got {len(rows)}")

    samples = {path: [] for path, _, _, _ in SAMPLES}
    for index, ((path, format_id, container_id, _), row) in enumerate(zip(batch, rows)):
        if row.get("status") != "ok" or Path(row["path"]) != Path(path):
            raise ValueError(f"Unexpected batch row for {path}: {row}")
        report = row["report"]
        actual = tuple(report[field] for field in (
            "schema_version", "identification", "format_id", "container_id",
            "inspection", "extension_status",
        ))
        expected = (1, "format", format_id, container_id, "complete", "match")
        if actual != expected:
            raise ValueError(f"Unexpected identification for {path}: {actual}, expected {expected}")
        if index >= WARMUP_PASSES * len(SAMPLES):
            samples[path].append(report["stats"])
    return samples


def summarize(rounds):
    p50 = []
    p95 = []
    for samples in rounds:
        times = sorted(sample["duration_micros"] for sample in samples)
        p50.append(times[(len(times) * 50 + 99) // 100 - 1])
        p95.append(times[(len(times) * 95 + 99) // 100 - 1])
    reads = [sample["source_bytes_read"] for samples in rounds for sample in samples]
    seeks = [sample["seek_count"] for samples in rounds for sample in samples]
    return {
        "count": len(reads),
        "p50_us": median(p50),
        "p95_us": median(p95),
        "p50_by_round_us": p50,
        "p95_by_round_us": p95,
        "source_bytes_read": {"mean": round(mean(reads), 2), "min": min(reads), "max": max(reads)},
        "seek_count": {"min": min(seeks), "max": max(seeks)},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    executable = "kindprobe.exe" if os.name == "nt" else "kindprobe"
    parser.add_argument("--binary", type=Path, default=ROOT / "target" / "release" / executable)
    binary = parser.parse_args().binary.resolve()
    try:
        fixtures = []
        for path, format_id, container_id, sha256 in SAMPLES:
            data = (ROOT / path).read_bytes()
            if hashlib.sha256(data).hexdigest() != sha256:
                raise ValueError(f"Fixture does not match its benchmark SHA-256: {path}")
            fixtures.append({
                "path": path, "format_id": format_id, "container_id": container_id,
                "sha256": sha256, "size_bytes": len(data),
            })
        version = run_cli(binary, "--version").strip()
        binary_sha256 = hashlib.sha256(binary.read_bytes()).hexdigest()
        rounds = [measure_round(binary, round_index) for round_index in range(ROUNDS)]
    except subprocess.CalledProcessError as error:
        parser.exit(1, f"KindProbe exited with code {error.returncode}: {error.stderr.strip()}\n")
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"Mixed corpus benchmark failed: {error}\n")
    for fixture in fixtures:
        fixture.update(summarize([result[fixture["path"]] for result in rounds]))
    print(json.dumps({
        "version": version,
        "binary_sha256": binary_sha256,
        "platform": platform.platform(),
        "rounds": ROUNDS,
        "warmup_passes_per_round": WARMUP_PASSES,
        "measured_passes_per_round": PASSES,
        "mixed": summarize([[sample for group in result.values() for sample in group]
                            for result in rounds]),
        "files": fixtures,
    }, indent=2))


if __name__ == "__main__":
    main()
