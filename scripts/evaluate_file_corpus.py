#!/usr/bin/env python3
"""Measure file identification and extension diagnosis against a local corpus."""

import argparse
import csv
import hashlib
import io
import json
import os
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


ROOT = Path(__file__).resolve().parents[1]
EXPORTED = ROOT / "fixtures" / "exported"
CORPUS_V2 = ROOT / "fixtures" / "corpus-v2"
KNOWN_FILES = (
    ("Cargo.toml", "toml", None),
    ("Cargo.lock", "cargo_lock", None),
    ("README.md", "md", None),
    ("tools/data/tika-mimetypes.xml", "xml", None),
    ("src/classify/mod.rs", "rs", None),
    ("tools/generate_exported_fixtures.py", "py", None),
    ("fixtures/valid_pdf.pdf", "pdf", None),
    ("fixtures/true_docx.docx", "docx", "zip"),
    ("fixtures/real/sample.pptx", "pptx", "zip"),
    ("fixtures/true_doc.doc", "doc", "cfb"),
)
CONTROLS = (
    ("fixtures/empty_file.bin", None, None, "complete"),
    ("fixtures/random_garbage.bin", None, None, "complete"),
    ("fixtures/plain_cfb.cfb", None, "cfb", "complete"),
    ("fixtures/budget_xml_deep.docx", "docx", "zip", "limited"),
)
IDENTITY_FIELDS = ("identification", "format_id", "container_id")


@dataclass
class Sample:
    source: str
    data: bytes
    format_id: Optional[str]
    container_id: Optional[str]
    inspection: str = "complete"
    control: bool = False


def exported_samples(directory):
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    for entry in manifest:
        path = directory / entry["file"]
        data = path.read_bytes()
        checksum = hashlib.sha256(data).hexdigest()
        if len(data) != entry["size_bytes"] or checksum != entry["sha256"]:
            raise ValueError(f"Exported fixture does not match its manifest: {path.name}")
        yield Sample(
            path.relative_to(ROOT).as_posix(), data, entry["expected_format"], entry["expected_container"]
        )


def samples(suite):
    yield from exported_samples(EXPORTED)
    if suite == "v2":
        yield from exported_samples(CORPUS_V2)

    for source, format_id, container_id in KNOWN_FILES:
        yield Sample(source, (ROOT / source).read_bytes(), format_id, container_id)

    for name, rows in (
        ("plain.csv", (("Square", "Osaka", 4), ("Circle", "Naha", 7))),
        ("quoted.csv", (("Square, large", "Osaka", 4), ("Circle", 'Naha, "Okinawa"', 7))),
    ):
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(("item", "city", "count"))
        writer.writerows(rows)
        yield Sample(f"generated/{name}", output.getvalue().encode("utf-8"), "csv", None)

    for source, format_id, container_id, inspection in CONTROLS:
        yield Sample(source, (ROOT / source).read_bytes(), format_id, container_id, inspection, True)


def variants(sample):
    name = Path(sample.source).name
    if sample.control:
        yield "control", name, "match" if sample.format_id else "undetermined"
        return

    yield "original", name, "match"
    yield "extensionless", "sample", "missing"
    if sample.format_id == "zip":
        wrong_suffix = ".docx"
    elif sample.container_id == "zip":
        wrong_suffix = ".zip"
    elif sample.format_id in ("xls", "ppt"):
        wrong_suffix = ".ppt" if sample.format_id == "xls" else ".xls"
    elif sample.format_id == "png":
        wrong_suffix = ".jpg"
    else:
        wrong_suffix = ".png"
    yield "mismatched", f"sample{wrong_suffix}", "mismatch"


def expected_report(sample, extension_status):
    identification = "unknown"
    if sample.format_id:
        identification = "format"
    elif sample.container_id:
        identification = "container_only"
    return {
        "identification": identification,
        "format_id": sample.format_id,
        "container_id": sample.container_id,
        "inspection": sample.inspection,
        "extension_status": extension_status,
    }


def run_cli(binary, *arguments):
    return subprocess.run(
        [str(binary), *arguments], capture_output=True, encoding="utf-8", check=True, timeout=30
    ).stdout


def evaluate(binary, suite):
    with tempfile.TemporaryDirectory(prefix="kindprobe-corpus-") as directory:
        paths = []
        cases = []
        for index, sample in enumerate(samples(suite)):
            checksum = hashlib.sha256(sample.data).hexdigest()
            for variant, name, extension_status in variants(sample):
                parent = Path(directory) / str(index) / variant
                parent.mkdir(parents=True)
                path = parent / name
                path.write_bytes(sample.data)
                paths.append(path)
                cases.append({
                    "source": sample.source,
                    "sha256": checksum,
                    "variant": variant,
                    "expected": expected_report(sample, extension_status),
                })

        output = run_cli(binary, "--jsonl-report", "-j", "2", *map(str, paths))
        rows = [json.loads(line) for line in output.splitlines()]
        if len(rows) != len(cases):
            raise ValueError(f"Expected {len(cases)} batch rows, got {len(rows)}")
        for path, case, row in zip(paths, cases, rows):
            if row.get("status") != "ok" or Path(row["path"]) != path:
                raise ValueError(f"Unexpected batch row for {case['source']} ({case['variant']})")
            report = row["report"]
            if report["schema_version"] != 1:
                raise ValueError(f"Unsupported detection report schema: {report['schema_version']}")
            case["observed"] = {field: report.get(field) for field in case["expected"]}
            case["warnings"] = [warning["code"] for warning in report["warnings"]]
    return cases


def summarize(results):
    summary = dict.fromkeys(
        ("matches", "misidentified", "missed", "limited", "unexpected_limited", "extension_differences"), 0
    )
    for case in results:
        expected, observed = case["expected"], case["observed"]
        summary["matches"] += expected == observed
        summary["extension_differences"] += expected["extension_status"] != observed["extension_status"]
        if observed["inspection"] == "limited":
            summary["limited"] += 1
            summary["unexpected_limited"] += expected["inspection"] != "limited"
        if any(expected[field] != observed[field] for field in IDENTITY_FIELDS):
            if (
                expected["identification"] != "unknown"
                and observed["format_id"] is None
                and observed["container_id"] in (None, expected["container_id"])
            ):
                summary["missed"] += 1
            else:
                summary["misidentified"] += 1
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    executable = "kindprobe.exe" if os.name == "nt" else "kindprobe"
    parser.add_argument("--binary", type=Path, default=ROOT / "target" / "release" / executable)
    parser.add_argument("--suite", choices=("v1", "v2"), default="v1", help="select the original or expanded corpus")
    parser.add_argument(
        "--strict", action="store_true", help="exit with status 1 if any case differs from its expected result"
    )
    args = parser.parse_args()
    binary = args.binary.resolve()
    try:
        version = run_cli(binary, "--version").strip()
        results = evaluate(binary, args.suite)
    except subprocess.CalledProcessError as error:
        parser.exit(1, f"KindProbe exited with code {error.returncode}: {error.stderr.strip()}\n")
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"Corpus evaluation failed: {error}\n")
    summary = summarize(results)
    print(json.dumps({
        "version": version,
        "distinct_inputs": len({case["sha256"] for case in results}),
        "case_count": len(results),
        "summary": summary,
        "cases": results,
    }, indent=2))
    if args.strict and summary["matches"] != len(results):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
