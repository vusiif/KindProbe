"""Generate and verify the v3 identification + --facts fixture corpus."""

import argparse
import gzip
import hashlib
import json
import platform
import sqlite3
import struct
import subprocess
import tempfile
import zipfile
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "fixtures" / "corpus-v3"

NOSTREAM = 0xFFFFFFFF
FREESECT = 0xFFFFFFFF
ENDOFCHAIN = 0xFFFFFFFE
FATSECT = 0xFFFFFFFD


def _cfb_name_key(name: str):
    return (len(name), name.upper())


def _build_cfb_v3(streams: list[tuple[str, bytes]], root_clsid_le: bytes = b"\x00" * 16) -> bytes:
    """Build a minimal spec-compliant MS-CFB v3 file (512-byte sectors, >=4096 B streams)."""
    assert 1 <= len(streams) <= 3
    ordered = sorted(streams, key=lambda kv: _cfb_name_key(kv[0]))

    fat = [FREESECT] * 128
    fat[0] = FATSECT
    fat[1] = ENDOFCHAIN

    stream_meta = []
    next_sector = 2
    stream_sectors = bytearray()
    for name, raw in ordered:
        # Pad stream to at least 4096 B (mini-stream cutoff) so no mini-FAT is required.
        padded_len = max(4096, ((len(raw) + 511) // 512) * 512)
        n_secs = padded_len // 512
        start_sec = next_sector
        for i in range(n_secs):
            sec = start_sec + i
            fat[sec] = (sec + 1) if (i + 1 < n_secs) else ENDOFCHAIN
        next_sector += n_secs
        stream_sectors.extend(raw)
        stream_sectors.extend(b"\x00" * (padded_len - len(raw)))
        # Record padded_len (>= 4096) in directory entry so CFB readers use regular FAT sectors.
        stream_meta.append((name, start_sec, padded_len))

    def dir_entry(
        name: str,
        obj_type: int,
        color: int,
        left_id: int,
        right_id: int,
        child_id: int,
        clsid: bytes,
        start_sec: int,
        size: int,
    ) -> bytes:
        utf16 = (name + "\x00").encode("utf-16-le")
        assert len(utf16) <= 64
        buf = bytearray(128)
        buf[0 : len(utf16)] = utf16
        struct.pack_into("<H", buf, 64, len(utf16))
        buf[66] = obj_type
        buf[67] = color
        struct.pack_into("<III", buf, 68, left_id, right_id, child_id)
        buf[80:96] = clsid
        struct.pack_into("<II", buf, 116, start_sec, size)
        return bytes(buf)

    dir_sector = bytearray(512)
    root_entry = dir_entry("Root Entry", 5, 1, NOSTREAM, NOSTREAM, 1, root_clsid_le, ENDOFCHAIN, 0)
    dir_sector[0:128] = root_entry
    for idx, (name, start_sec, raw_len) in enumerate(stream_meta, start=1):
        right_id = (idx + 1) if idx < len(stream_meta) else NOSTREAM
        entry = dir_entry(name, 2, 1, NOSTREAM, right_id, NOSTREAM, b"\x00" * 16, start_sec, raw_len)
        dir_sector[idx * 128 : (idx + 1) * 128] = entry

    header = bytearray(512)
    header[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<HHHHHH", header, 24, 0x003E, 0x0003, 0xFFFE, 9, 6, 0)
    struct.pack_into("<IIIIIIII", header, 44, 1, 1, 0, 4096, ENDOFCHAIN, 0, ENDOFCHAIN, 0)
    difat = [0] + [FREESECT] * 108
    struct.pack_into("<109I", header, 76, *difat)

    fat_sector = struct.pack("<128I", *fat)
    return bytes(header) + fat_sector + bytes(dir_sector) + bytes(stream_sectors)


def _write_zip(path: Path, entries: list[tuple[str, bytes, int]]) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data, method in entries:
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = method
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            zf.writestr(info, data, compress_type=method)


def _build_bigtiff_le_rgb(width: int, height: int) -> bytes:
    """Build a valid BigTIFF (II+\\0) 24-bit uncompressed RGB image."""
    pixel_bytes = bytes((i * 17) & 0xFF for i in range(width * height * 3))
    # Header: 16 B, IFD at offset 16: 8 B count + 7 * 20 B entries + 8 B next IFD = 156 B -> pixel data at 172
    ifd_offset = 16
    pixel_offset = ifd_offset + 8 + 7 * 20 + 8
    header = struct.pack("<2sHHHQ", b"II", 43, 8, 0, ifd_offset)
    # BigTIFF entry: tag(u16), type(u16), count(u64), value_or_offset(8 B)
    # Tags: 256 ImageWidth, 257 ImageLength, 258 BitsPerSample (3xSHORT inline),
    # 259 Compression (1=None), 262 Photometric (2=RGB), 273 StripOffsets, 277 SamplesPerPixel
    entries = [
        struct.pack("<HHQQ", 256, 4, 1, width),
        struct.pack("<HHQQ", 257, 4, 1, height),
        struct.pack("<HHQHHH2x", 258, 3, 3, 8, 8, 8),
        struct.pack("<HHQQ", 259, 3, 1, 1),
        struct.pack("<HHQQ", 262, 3, 1, 2),
        struct.pack("<HHQQ", 273, 16, 1, pixel_offset),
        struct.pack("<HHQQ", 277, 3, 1, 3),
    ]
    ifd = struct.pack("<Q", len(entries)) + b"".join(entries) + struct.pack("<Q", 0)
    return header + ifd + pixel_bytes


def _build_rf64_wav_pcm16() -> bytes:
    """Build a spec-compliant RF64 WAV with ds64, fmt (PCM 16-bit mono 8 kHz), and data."""
    samples = struct.pack("<80h", *([0, 1000, 2000, 1000, 0, -1000, -2000, -1000] * 10))
    data_size = len(samples)
    fmt_payload = struct.pack("<HHIIHH", 1, 1, 8000, 16000, 2, 16)
    fmt_chunk = b"fmt " + struct.pack("<I", len(fmt_payload)) + fmt_payload
    data_chunk = b"data" + struct.pack("<I", 0xFFFFFFFF) + samples
    # ds64 payload = 28 bytes (riffSize u64, dataSize u64, sampleCount u64, tableLength u32)
    riff_size = 4 + (8 + 28) + len(fmt_chunk) + len(data_chunk)
    ds64_payload = struct.pack("<QQQI", riff_size, data_size, data_size // 2, 0)
    ds64_chunk = b"ds64" + struct.pack("<I", len(ds64_payload)) + ds64_payload
    return b"RF64" + struct.pack("<I", 0xFFFFFFFF) + b"WAVE" + ds64_chunk + fmt_chunk + data_chunk


def _build_binary_stl(facet_count: int = 1) -> bytes:
    out = bytearray(84 + facet_count * 50)
    out[0:17] = b"KindProbe Bin STL"
    struct.pack_into("<I", out, 80, facet_count)
    for i in range(facet_count):
        base = 84 + i * 50
        struct.pack_into("<fff", out, base, 0.0, 0.0, 1.0)
        struct.pack_into("<fff", out, base + 12, 0.0, 0.0, 0.0)
        struct.pack_into("<fff", out, base + 24, 1.0, 0.0, 0.0)
        struct.pack_into("<fff", out, base + 36, 0.0, 1.0, 0.0)
    return bytes(out)


def _run_ffmpeg(*args: str) -> None:
    subprocess.run(
        ["ffmpeg", "-v", "error", "-y", "-bitexact", *args],
        check=True,
        capture_output=True,
    )


def generate(output: Path) -> None:
    import PIL
    from PIL import Image, ImageDraw

    output.mkdir(parents=True, exist_ok=True)
    py_ver = platform.python_version()
    ffmpeg_line = subprocess.run(
        ["ffmpeg", "-version"], check=True, capture_output=True, text=True
    ).stdout.splitlines()[0]
    ffmpeg_ver = " ".join(ffmpeg_line.split()[:3])

    # 1. Raster images (Batch 1 + Batch 3)
    with Image.new("RGB", (16, 16), (38, 59, 79)) as img:
        draw = ImageDraw.Draw(img)
        draw.rectangle((2, 2, 13, 13), fill=(232, 180, 79))
        img.save(output / "canvas.bmp", format="BMP")
        img.save(output / "canvas.tga", format="TGA", compression=None)

    (output / "tile.btf").write_bytes(_build_bigtiff_le_rgb(16, 16))
    # Minimal valid Photoshop Large Document (8BPS v2)
    (output / "layer.psb").write_bytes(
        b"8BPS" + struct.pack(">H6xHIIHH", 2, 3, 16, 16, 8, 3) + struct.pack(">QQQ", 0, 0, 0)
    )
    # Valid 128 B Aseprite header (size=128, magic=0xA5E0, 1 frame, 16x16, 32bpp RGBA)
    ase = bytearray(128)
    struct.pack_into("<IHHHHH", ase, 0, 128, 0xA5E0, 1, 16, 16, 32)
    (output / "sprite.aseprite").write_bytes(bytes(ase))
    # Valid Canon CIFF LE header
    (output / "raw.crw").write_bytes(b"II\x1a\x00\x00\x00HEAPCCDR\x00\x01\x00\x00")

    # 2. OOXML / iWork ZIP packages (Batch 1–3)
    _write_zip(
        output / "workbook.xlsb",
        [
            (
                "_rels/.rels",
                b'<?xml version="1.0" encoding="UTF-8"?>\n'
                b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.bin"/>'
                b"</Relationships>",
                zipfile.ZIP_DEFLATED,
            ),
            (
                "[Content_Types].xml",
                b'<?xml version="1.0" encoding="UTF-8"?>\n'
                b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                b'<Override PartName="/xl/workbook.bin" ContentType="application/vnd.ms-excel.sheet.binary.macroEnabled.main"/>'
                b"</Types>",
                zipfile.ZIP_DEFLATED,
            ),
            ("xl/workbook.bin", b"\x83\x01\x00\x84\x01\x00", zipfile.ZIP_DEFLATED),
        ],
    )
    _write_zip(
        output / "diagram.vsdx",
        [
            (
                "_rels/.rels",
                b'<?xml version="1.0" encoding="UTF-8"?>\n'
                b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                b'<Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/document" Target="visio/document.xml"/>'
                b"</Relationships>",
                zipfile.ZIP_DEFLATED,
            ),
            (
                "[Content_Types].xml",
                b'<?xml version="1.0" encoding="UTF-8"?>\n'
                b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                b'<Override PartName="/visio/document.xml" ContentType="application/vnd.ms-visio.drawing.main+xml"/>'
                b"</Types>",
                zipfile.ZIP_DEFLATED,
            ),
            (
                "visio/document.xml",
                b'<?xml version="1.0" encoding="UTF-8"?><VisioDocument xmlns="http://schemas.microsoft.com/office/visio/2012/main"/>',
                zipfile.ZIP_DEFLATED,
            ),
        ],
    )
    _write_zip(
        output / "notes.pages",
        [
            ("Index/Document.iwa", b"\x00\x01iwa-pages-doc", zipfile.ZIP_STORED),
            ("Metadata/Properties.plist", b"bplist00\x00", zipfile.ZIP_STORED),
        ],
    )
    _write_zip(
        output / "budget.numbers",
        [
            ("Index/Document.iwa", b"\x00\x01iwa-numbers-doc", zipfile.ZIP_STORED),
            ("Index/CalculationEngine-1.iwa", b"\x00\x02calc", zipfile.ZIP_STORED),
            ("Metadata/Properties.plist", b"bplist00\x00", zipfile.ZIP_STORED),
        ],
    )
    _write_zip(
        output / "slides.key",
        [
            ("Index/Document.iwa", b"\x00\x01iwa-keynote-doc", zipfile.ZIP_STORED),
            ("Index/Slide-1.iwa", b"\x00\x03slide", zipfile.ZIP_STORED),
            ("Metadata/Properties.plist", b"bplist00\x00", zipfile.ZIP_STORED),
        ],
    )

    # 3. MS-CFB formats (Batch 2–3) & OneNote
    (output / "message.msg").write_bytes(
        _build_cfb_v3(
            [
                ("__properties_version1.0", b"\x00" * 32),
                ("__substg1.0_0037001F", "KindProbe Subject".encode("utf-16-le")),
            ]
        )
    )
    (output / "drawing.vsd").write_bytes(
        _build_cfb_v3([("VisioDocument", b"Visio (TM) Drawing\r\n\x00\x0b\x00\x00\x00")])
    )
    (output / "encrypted.docx").write_bytes(
        _build_cfb_v3(
            [
                ("EncryptionInfo", struct.pack("<HHIII", 4, 4, 0, 0, 0)),
                ("EncryptedPackage", b"\xaa" * 64),
            ]
        )
    )
    msi_clsid_le = bytes([0x84, 0x10, 0x0C, 0x00, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46])
    (output / "installer.msi").write_bytes(_build_cfb_v3([("_StringData", b"msi")], msi_clsid_le))
    pub_clsid_le = bytes([0x01, 0x12, 0x02, 0x00, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46])
    (output / "brochure.pub").write_bytes(
        _build_cfb_v3([("Contents", b"\xe8\xac\x2c\x00\x01\x02")], pub_clsid_le)
    )
    one = bytearray(64)
    one[0:16] = b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3"
    one[32:48] = b"\x3f\xdd\x9a\x10\x1b\x91\xf5\x49\xa5\xd0\x17\x91\xed\xc8\xae\xd8"
    (output / "notebook.one").write_bytes(bytes(one))

    # 4. Audio & Video via FFmpeg + RF64 WAV
    with tempfile.TemporaryDirectory(prefix="kindprobe-v3-gen-") as tmp:
        tmp_dir = Path(tmp)
        wav_src = tmp_dir / "tone.wav"
        _run_ffmpeg(
            "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=8000:duration=0.05",
            "-c:a", "pcm_s16le", str(wav_src),
        )
        (output / "tone.wav").write_bytes(wav_src.read_bytes())
        (output / "tone_rf64.wav").write_bytes(_build_rf64_wav_pcm16())
        _run_ffmpeg("-i", str(wav_src), "-c:a", "flac", str(output / "tone.flac"))
        _run_ffmpeg("-i", str(wav_src), "-c:a", "libmp3lame", "-b:a", "64k", str(output / "tone.mp3"))
        _run_ffmpeg(
            "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000:duration=0.05",
            "-c:a", "libopus", "-b:a", "32k", str(output / "tone.opus"),
        )
        _run_ffmpeg(
            "-f", "lavfi", "-i", "testsrc2=size=16x16:rate=10:duration=0.3",
            "-pix_fmt", "yuv420p", "-c:v", "libx264", "-preset", "ultrafast",
            "-movflags", "+faststart", str(output / "clip.mp4"),
        )
        _run_ffmpeg(
            "-f", "lavfi", "-i", "testsrc2=size=16x16:rate=10:duration=0.3",
            "-pix_fmt", "yuv420p", "-c:v", "libx264", "-preset", "ultrafast",
            str(output / "clip.mkv"),
        )
        _run_ffmpeg(
            "-f", "lavfi", "-i", "testsrc2=size=16x16:rate=10:duration=0.2",
            "-pix_fmt", "bgr24", "-c:v", "rawvideo", "-vtag", "DIB ",
            str(output / "raw_clip.avi"),
        )

    # 5. 3D / CAD / Data / Archive Stream
    (output / "part.dxf").write_text(
        "999\nKindProbe DXF fixture\n0\nSECTION\n2\nHEADER\n0\nENDSEC\n0\nEOF\n",
        encoding="ascii",
        newline="\n",
    )
    (output / "scene.fbx").write_text(
        "; FBX 7.4.0 project file\n; KindProbe fixture\nFBXHeaderExtension:  {\n\tFBXHeaderVersion: 1003\n}\n",
        encoding="ascii",
        newline="\n",
    )
    (output / "mesh.stl").write_bytes(_build_binary_stl(1))
    (output / "mesh.drc").write_bytes(b"DRACO\x02\x02\x01\x01\x00\xaa\xbb\xcc\xdd\xee\xff")
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("PRAGMA application_id = 0x41554459")
        db.execute("CREATE TABLE project (id INTEGER PRIMARY KEY, name TEXT)")
        db.execute("INSERT INTO project VALUES (1, 'kindprobe')")
        db.commit()
        (output / "project.aup3").write_bytes(db.serialize())
    (output / "table.feather").write_bytes(b"FEA1\x00\x00\x00\x00kindprobe-feather-v1")
    with (output / "archive.gz").open("wb") as raw_gz:
        with gzip.GzipFile(filename="note.txt", mode="wb", fileobj=raw_gz, mtime=0) as gz:
            gz.write(b"KindProbe gzip encoding facts fixture.\n" * 4)

    entries = [
        ("canvas.bmp", "bmp", None, f"Pillow {PIL.__version__}", {"detail_kind": "image", "recompressibility": "high_generic", "detail_fields": {"encoding": "uncompressed", "width": 16, "height": 16}}),
        ("canvas.tga", "tga", None, f"Pillow {PIL.__version__}", {"detail_kind": "image", "recompressibility": "high_generic", "detail_fields": {"encoding": "uncompressed", "width": 16, "height": 16}}),
        ("tile.btf", "bigtiff", None, f"Python {py_ver} struct (BigTIFF LE)", {"detail_kind": "image", "recompressibility": "high_generic", "detail_fields": {"encoding": "uncompressed", "width": 16, "height": 16}}),
        ("layer.psb", "psb", None, f"Python {py_ver} struct (8BPS v2)", None),
        ("sprite.aseprite", "aseprite", None, f"Python {py_ver} struct (Aseprite)", None),
        ("raw.crw", "crw", None, f"Python {py_ver} struct (CIFF LE)", None),
        ("workbook.xlsb", "xlsb", "zip", f"Python {py_ver} zipfile (OPC XLSB)", {"detail_kind": "zip_archive", "recompressibility": "deflate_recompressible"}),
        ("diagram.vsdx", "vsdx", "zip", f"Python {py_ver} zipfile (Visio OOXML)", {"detail_kind": "zip_archive", "recompressibility": "deflate_recompressible"}),
        ("notes.pages", "pages", "zip", f"Python {py_ver} zipfile (iWork Pages)", {"detail_kind": "zip_archive", "recompressibility": "high_generic"}),
        ("budget.numbers", "numbers", "zip", f"Python {py_ver} zipfile (iWork Numbers)", {"detail_kind": "zip_archive", "recompressibility": "high_generic"}),
        ("slides.key", "keynote", "zip", f"Python {py_ver} zipfile (iWork Keynote)", {"detail_kind": "zip_archive", "recompressibility": "high_generic"}),
        ("message.msg", "msg", "cfb", f"Python {py_ver} MS-CFB v3 (OXMSG)", None),
        ("drawing.vsd", "vsd", "cfb", f"Python {py_ver} MS-CFB v3 (Visio)", None),
        ("encrypted.docx", "ooxml_encrypted", "cfb", f"Python {py_ver} MS-CFB v3 (MS-OFFCRYPTO)", None),
        ("installer.msi", "msi", "cfb", f"Python {py_ver} MS-CFB v3 (MSI CLSID)", None),
        ("brochure.pub", "pub", "cfb", f"Python {py_ver} MS-CFB v3 (Publisher CLSID)", None),
        ("notebook.one", "one", None, f"Python {py_ver} struct (MS-ONESTORE)", None),
        ("tone.wav", "wav", "riff", f"{ffmpeg_ver} pcm_s16le", {"detail_kind": "audio", "recompressibility": "high_generic", "detail_fields": {"encoding": "pcm"}}),
        ("tone_rf64.wav", "wav", "riff", f"Python {py_ver} struct (RF64 PCM16)", {"detail_kind": "audio", "recompressibility": "high_generic", "detail_fields": {"encoding": "pcm"}}),
        ("tone.flac", "flac", None, f"{ffmpeg_ver} flac", {"detail_kind": "audio", "recompressibility": "already_compressed", "detail_fields": {"encoding": "flac"}}),
        ("tone.mp3", "mp3", None, f"{ffmpeg_ver} libmp3lame", {"detail_kind": "audio", "recompressibility": "already_compressed", "detail_fields": {"encoding": "mp3"}}),
        ("tone.opus", "opus", "ogg", f"{ffmpeg_ver} libopus", {"detail_kind": "audio", "recompressibility": "already_compressed", "detail_fields": {"encoding": "opus"}}),
        ("clip.mp4", "mp4", "isobmff", f"{ffmpeg_ver} libx264", {"detail_kind": "video", "recompressibility": "already_compressed", "detail_fields": {"has_uncompressed_video": False}}),
        ("clip.mkv", "mkv", "matroska", f"{ffmpeg_ver} libx264", {"detail_kind": "video", "recompressibility": "already_compressed", "detail_fields": {"has_uncompressed_video": False}}),
        ("raw_clip.avi", "avi", "riff", f"{ffmpeg_ver} rawvideo DIB", {"detail_kind": "video", "recompressibility": "high_generic", "detail_fields": {"has_uncompressed_video": True}}),
        ("part.dxf", "dxf", None, f"Python {py_ver} ASCII DXF", None),
        ("scene.fbx", "fbx", None, f"Python {py_ver} ASCII FBX", None),
        ("mesh.stl", "stl", None, f"Python {py_ver} struct (Binary STL)", None),
        ("mesh.drc", "draco", None, f"Python {py_ver} struct (Draco)", None),
        ("project.aup3", "aup3", "sqlite3", f"SQLite {sqlite3.sqlite_version} (AUDY)", None),
        ("table.feather", "feather", None, f"Python {py_ver} struct (Feather V1)", None),
        ("archive.gz", "gzip", "gzip", f"Python {py_ver} gzip", {"detail_kind": "archive_stream", "recompressibility": "deflate_recompressible"}),
    ]

    manifest = []
    for file_name, expected_format, expected_container, exporter, expected_facts in entries:
        data = (output / file_name).read_bytes()
        item = {
            "file": file_name,
            "expected_format": expected_format,
            "expected_container": expected_container,
            "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "exporter": exporter,
        }
        if expected_facts is not None:
            item["expected_facts"] = expected_facts
        manifest.append(item)

    (output / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(f"Generated {len(manifest)} v3 fixtures ({sum(m['size_bytes'] for m in manifest):,} B total)")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify recorded sizes and SHA-256 hashes")
    args = parser.parse_args()
    if not args.check:
        generate(OUTPUT)
        return

    manifest = json.loads((OUTPUT / "manifest.json").read_text(encoding="utf-8"))
    for entry in manifest:
        data = (OUTPUT / entry["file"]).read_bytes()
        if len(data) != entry["size_bytes"] or hashlib.sha256(data).hexdigest() != entry["sha256"]:
            parser.exit(1, f"Fixture does not match manifest: {entry['file']}\n")
    print(f"Verified {len(manifest)} corpus-v3 fixtures")


if __name__ == "__main__":
    main()
