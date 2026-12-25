# Exporter-produced fixtures

These complete files exercise standard exporter output using original data. The corpus includes a geometric PNG and progressive JPEG, a workbook with a small table, a SQLite database with one row, a ZIP containing a text note, and a UTF-8 JSON object. All payloads were created for this project under the repository license. The corpus samples exporter output using controlled inputs. It does not measure production-file coverage.

`manifest.json` records the exporter and its version, expected format and container, and byte count and SHA-256 of each checked-in sample.

To regenerate the corpus, run `python tools/generate_exported_fixtures.py` from the repository root. It requires Python with SQLite serialization support, Pillow, and openpyxl. Exporter versions and timestamps in workbook metadata can change the bytes on regeneration. The checked-in files and accompanying manifest let the tests run offline without any Python dependencies.

Run `python tools/generate_exported_fixtures.py --check` to verify the frozen files against the manifest using only the Python standard library.
