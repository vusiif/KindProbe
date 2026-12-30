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
CORPUS_V3 = ROOT / "fixtures" / "corpus-v3"
EXPORTED_FACTS = {
    "image.png": {
        "detail_kind": "image",
        "recompressibility": "deflate_recompressible",
        "detail_fields": {"encoding": "deflate", "width": 48, "height": 32},
    },
    "progressive.jpg": {
        "detail_kind": "image",
        "recompressibility": "jpeg_recompressible",
        "detail_fields": {"encoding": "jpeg_progressive", "width": 48, "height": 32},
    },
    "note.zip": {
        "detail_kind": "zip_archive",
        "recompressibility": "deflate_recompressible",
    },
    "sheet.xlsx": {
        "detail_kind": "zip_archive",
        "recompressibility": "deflate_recompressible",
    },
}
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
    expected_facts: Optional[dict] = None


def exported_samples(directory, default_facts=None):
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    for entry in manifest:
        path = directory / entry["file"]
        data = path.read_bytes()
        checksum = hashlib.sha256(data).hexdigest()
        if len(data) != entry["size_bytes"] or checksum != entry["sha256"]:
            raise ValueError(f"Exported fixture does not match its manifest: {path.name}")
        facts = entry.get("expected_facts")
        if facts is None and default_facts is not None:
            facts = default_facts.get(entry["file"])
        yield Sample(
            path.relative_to(ROOT).as_posix(),
            data,
            entry["expected_format"],
            entry["expected_container"],
            expected_facts=facts,
        )


def samples(suite):
    yield from exported_samples(EXPORTED, EXPORTED_FACTS if suite == "v3" else None)
    if suite in ("v2", "v3"):
        yield from exported_samples(CORPUS_V2)
    if suite == "v3":
        yield from exported_samples(CORPUS_V3)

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
        facts_paths = []
        facts_cases = []
        for index, sample in enumerate(samples(suite)):
            checksum = hashlib.sha256(sample.data).hexdigest()
            for variant, name, extension_status in variants(sample):
                parent = Path(directory) / str(index) / variant
                parent.mkdir(parents=True)
                path = parent / name
                path.write_bytes(sample.data)
                paths.append(path)
                case = {
                    "source": sample.source,
                    "sha256": checksum,
                    "variant": variant,
                    "expected": expected_report(sample, extension_status),
                }
                cases.append(case)
                if suite == "v3" and sample.expected_facts is not None:
                    facts_paths.append(path)
                    facts_cases.append((case, sample.expected_facts))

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

        if facts_paths:
            facts_out = run_cli(binary, "--batch", "--facts", "--jsonl", "-j", "2", *map(str, facts_paths))
            facts_rows = [json.loads(line) for line in facts_out.splitlines()]
            if len(facts_rows) != len(facts_cases):
                raise ValueError(f"Expected {len(facts_cases)} facts rows, got {len(facts_rows)}")
            for path, (case, exp_facts), row in zip(facts_paths, facts_cases, facts_rows):
                if row.get("status") != "ok" or Path(row["path"]) != path:
                    raise ValueError(f"Unexpected facts batch row for {case['source']} ({case['variant']})")
                facts = row["facts"]
                if facts["schema_version"] != 1:
                    raise ValueError(f"Unsupported facts schema: {facts['schema_version']}")
                detail = facts.get("detail") or {}
                exp_detail_fields = exp_facts.get("detail_fields", {})
                observed_facts = {
                    "identification": facts.get("identification"),
                    "format_id": facts.get("format_id"),
                    "container_id": facts.get("container_id"),
                    "inspection": facts.get("inspection"),
                    "recompressibility": facts.get("recompressibility"),
                    "detail_kind": detail.get("kind"),
                }
                expected_facts_norm = {
                    "identification": case["expected"]["identification"],
                    "format_id": case["expected"]["format_id"],
                    "container_id": case["expected"]["container_id"],
                    "inspection": case["expected"]["inspection"],
                    "recompressibility": exp_facts["recompressibility"],
                    "detail_kind": exp_facts["detail_kind"],
                }
                if exp_detail_fields:
                    observed_facts["detail_fields"] = {k: detail.get(k) for k in exp_detail_fields}
                    expected_facts_norm["detail_fields"] = exp_detail_fields
                case["expected_facts"] = expected_facts_norm
                case["observed_facts"] = observed_facts
    return cases


def summarize(results):
    summary = dict.fromkeys(
        ("matches", "misidentified", "missed", "limited", "unexpected_limited", "extension_differences"), 0
    )
    facts_checked = 0
    facts_matches = 0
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
        if "expected_facts" in case:
            facts_checked += 1
            facts_matches += case["expected_facts"] == case["observed_facts"]
    if facts_checked > 0:
        summary["facts_checked"] = facts_checked
        summary["facts_matches"] = facts_matches
        summary["facts_mismatches"] = facts_checked - facts_matches
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    executable = "kindprobe.exe" if os.name == "nt" else "kindprobe"
    parser.add_argument("--binary", type=Path, default=ROOT / "target" / "release" / executable)
    parser.add_argument(
        "--suite",
        choices=("v1", "v2", "v3"),
        default="v1",
        help="select the original, v2, or v3 (Batch 1-3 + --facts) corpus",
    )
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
    if args.strict and (
        summary["matches"] != len(results) or summary.get("facts_mismatches", 0) != 0
    ):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
