# Corpus v3 Fixtures (Batch 1–3 Formats & `--facts`)

These 32 compact, self-contained fixtures expand the identification corpus (`--suite v3`) to cover the formats added in `v0.4.0` (Batches 1–3) together with bounded encoding/recompressibility inspection (`--batch --facts --jsonl`).

All payloads were synthesized from original project data using Pillow, FFmpeg, SQLite, and Python's standard library. `manifest.json` records each file's expected format, container, byte length, SHA-256 checksum, generator version, and optional `expected_facts` assertions.

Run `python tools/generate_corpus_v3_fixtures.py --check` to verify the checked-in files against `manifest.json` using only the Python standard library.
