"""Generate the original exporter-produced files for the fixture corpus."""

import argparse
import hashlib
import json
import platform
import sqlite3
import zipfile
from contextlib import closing
from pathlib import Path


OUTPUT = Path(__file__).resolve().parents[1] / "fixtures" / "exported"


def generate(output):
    import openpyxl
    import PIL
    from PIL import Image, ImageDraw

    output.mkdir(parents=True, exist_ok=True)
    python_version = platform.python_version()

    with Image.new("RGB", (48, 32), (38, 59, 79)) as image:
        draw = ImageDraw.Draw(image)
        draw.rectangle((6, 5, 27, 23), fill=(232, 180, 79))
        draw.ellipse((20, 10, 41, 29), fill=(94, 178, 152))
        image.save(output / "image.png")
        image.save(output / "progressive.jpg", quality=86, progressive=True)

    workbook = openpyxl.Workbook()
    workbook.properties.creator = "KindProbe fixture generator"
    sheet = workbook.active
    sheet.title = "Sample"
    sheet.append(["Item", "Count"])
    sheet.append(["Squares", 4])
    sheet.append(["Circles", 7])
    workbook.save(output / "sheet.xlsx")
    workbook.close()

    with closing(sqlite3.connect(":memory:")) as database:
        database.execute("CREATE TABLE samples (name TEXT PRIMARY KEY, count INTEGER)")
        database.execute("INSERT INTO samples VALUES ('circles', 7)")
        database.commit()
        (output / "database.sqlite3").write_bytes(database.serialize())

    note = zipfile.ZipInfo("note.txt", date_time=(2026, 1, 1, 0, 0, 0))
    note.create_system = 3
    note.external_attr = 0o100644 << 16
    with zipfile.ZipFile(output / "note.zip", "w") as archive:
        archive.writestr(note, "The fixture contains an ordinary text note.\n", zipfile.ZIP_DEFLATED)

    sample = {"label": "样本", "items": [{"name": "circles", "count": 7}]}
    (output / "data.json").write_text(
        json.dumps(sample, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    fixtures = (
        ("image.png", "png", None, f"Pillow {PIL.__version__}"),
        ("progressive.jpg", "jpeg", None, f"Pillow {PIL.__version__}"),
        ("sheet.xlsx", "xlsx", "zip", f"openpyxl {openpyxl.__version__}"),
        ("database.sqlite3", "sqlite3", None, f"SQLite {sqlite3.sqlite_version}"),
        ("note.zip", "zip", "zip", f"Python {python_version} zipfile"),
        ("data.json", "json", None, f"Python {python_version} json"),
    )
    manifest = []
    for file, expected_format, expected_container, exporter in fixtures:
        data = (output / file).read_bytes()
        manifest.append(
            {
                "file": file,
                "expected_format": expected_format,
                "expected_container": expected_container,
                "size_bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "exporter": exporter,
            }
        )
    (output / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the recorded sizes and hashes")
    args = parser.parse_args()
    if not args.check:
        generate(OUTPUT)
        return

    manifest = json.loads((OUTPUT / "manifest.json").read_text(encoding="utf-8"))
    for entry in manifest:
        data = (OUTPUT / entry["file"]).read_bytes()
        if len(data) != entry["size_bytes"] or hashlib.sha256(data).hexdigest() != entry["sha256"]:
            parser.exit(1, f"Fixture does not match manifest: {entry['file']}\n")
    print(f"Verified {len(manifest)} exported fixtures")


if __name__ == "__main__":
    main()
