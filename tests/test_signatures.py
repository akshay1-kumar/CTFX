import wave
from pathlib import Path

import pytest
import samples
from PIL import Image

from ctfx.detection import metadata
from ctfx.detection.signatures import Sample, decode_text, identify


@pytest.fixture
def sample(tmp_path):
    def make(data):
        (tmp_path / "misleading.txt").write_bytes(data)
        return Sample.read(tmp_path / "misleading.txt")

    return make


MBR = bytes(446) + b"\x80" + bytes(3) + b"\x83" + bytes(11) + bytes(48) + b"\x55\xaa"


@pytest.mark.parametrize(
    ("data", "kind"),
    [
        (b"", "empty"),
        (samples.elf(), "elf"),
        (samples.elf(order=">"), "elf"),
        (samples.elf(kind=4), "elf-core"),
        (samples.pe(), "pe"),
        (b"MZ" + bytes(100), "dos"),
        (samples.png(), "png"),
        (samples.pcap(), "pcap"),
        (samples.zipped({"a": b"1"}), "zip"),
        (samples.zipped({"AndroidManifest.xml": b"", "classes.dex": b""}), "apk"),
        (samples.zipped({"[Content_Types].xml": b"", "word/document.xml": b""}), "ooxml"),
        (samples.zipped({"META-INF/MANIFEST.MF": b""}), "jar"),
        (samples.tarred({"a": b"1"}), "tar"),
        (samples.tarred({"a": b"1"}, compress=True), "gzip"),
        (b"\xca\xfe\xba\xbe\x00\x00\x00\x41", "java-class"),
        (b"\xca\xfe\xba\xbe\x00\x00\x00\x02", "macho"),
        (b"\xf3\x0d\r\n" + bytes(12) + b"\xe3" + bytes(9), "pyc"),
        (b"<#\r\n.Synopsis\r\nActivate a virtual environment", "text"),
        (b"EMiL" + bytes(100), "memory-lime"),
        (MBR, "disk-mbr"),
        (bytes(510) + b"\x55\xaa", "unknown"),
        (bytes(0x438) + b"\x53\xef" + bytes(10), "disk-ext"),
        (b"hello world\n", "text"),
        ("caf\u00e9 \u4f60\u597d".encode(), "text"),
        ("hello".encode("utf-16"), "text"),
        (b"\xff\xfb\x90\x00" + bytes(20), "audio"),
        (b"<?php echo 1; ?>", "php"),
        (b"<!DOCTYPE html><p>", "html"),
        (b"<title>No html tag</title><form>", "html"),
        (b"<svg><title>x</title></svg>", "text"),
        (b"N\bNA\bAM\bME\bE", "text"),
        (b"from pwn import *\n", "python"),
        (b"# Report\n\n```python\nimport os\n```\n", "text"),
        (b"-----BEGIN RSA PRIVATE KEY-----\nMII", "pem"),
        (b"\x00\x01\x02\x03" * 20, "unknown"),
    ],
)
def test_identify(sample, data, kind):
    assert identify(sample(data)) == kind


def test_raw_memory_needs_size_and_marker(sample):
    big = bytes(16 * 1024 * 1024) + b"\x01"
    assert identify(sample(big)) == "unknown"
    assert identify(sample(big + b"Linux version 6.1")) == "memory-raw"


def test_multibyte_character_cut_at_limit():
    assert decode_text("é".encode() * 10, limit=5) == "éé"


def test_elf_metadata(sample):
    meta = metadata.extract("elf", sample(samples.elf(["gets", "__stack_chk_fail"], nx=False)))
    assert meta["risky_imports"] == ["gets"]
    assert (meta["bits"], meta["machine"], meta["nx"], meta["canary"]) == (
        64,
        "x86-64",
        False,
        True,
    )
    assert meta["stripped"] and meta["dynamic"] and "role" not in meta


def test_real_elf_matches_known_facts():
    meta = metadata.extract("elf", Sample.read(Path("/bin/ls")))
    assert meta["nx"] is True and meta["dynamic"] is True and meta["stripped"] is True


@pytest.mark.parametrize(
    ("data", "role"),
    [
        (samples.elf(["__libc_start_main"], extra=b"GNU C Library"), "libc"),
        (samples.elf(["_rtld_global"], interp=False), "loader"),
    ],
)
def test_elf_roles(sample, data, role):
    assert metadata.extract("elf", sample(data))["role"] == role


def test_pe_pcap_and_pdf_metadata(sample):
    assert metadata.extract("pe", sample(samples.pe(dotnet=True)))["dotnet"] is True
    capture = metadata.extract("pcap", sample(samples.pcap(5, link=127)))
    assert (capture["packets"], capture["wireless"]) == (5, True)
    assert metadata.extract("pcap", sample(samples.pcap(5)[:-1]))["packets"] == 4
    pdf = metadata.extract("pdf", sample(b"%PDF-1.7\n/JavaScript /OpenAction /EmbeddedFiles"))
    assert pdf == {"version": "1.7", "features": ["JavaScript", "OpenAction"]}


def test_image_metadata(sample, tmp_path):
    assert "trailing_bytes" not in metadata.extract("png", sample(samples.png()))
    assert metadata.extract("png", sample(samples.png(b"secret")))["trailing_bytes"] == 6
    hidden = metadata.extract("png", sample(samples.png(samples.zipped({"f": b"x"}))))
    assert hidden["appended_zip"] is True
    exif = Image.Exif()
    exif[0x010F] = "Camera"
    exif.get_ifd(0x8825)[1] = "N"
    Image.new("RGB", (4, 4)).save(tmp_path / "x.jpg", exif=exif, comment=b"hi")
    data = (tmp_path / "x.jpg").read_bytes()
    meta = metadata.extract("jpeg", sample(data))
    assert meta["exif"]["Make"] == "Camera" and meta["gps"] and meta["comment"] == "hi"
    assert "trailing_bytes" not in meta
    assert metadata.extract("jpeg", sample(data + b"abc"))["trailing_bytes"] == 3


def test_wav_metadata(tmp_path):
    with wave.open(str(tmp_path / "a"), "wb") as audio:
        audio.setnchannels(1)
        audio.setsampwidth(2)
        audio.setframerate(8000)
        audio.writeframes(bytes(16000))
    read = Sample.read(tmp_path / "a")
    assert identify(read) == "wav" and metadata.extract("wav", read)["seconds"] == 1.0


@pytest.mark.parametrize("kind", sorted({"image", "png", *metadata._PARSERS}))
def test_malformed_files_never_raise(sample, kind):
    whole = {"elf": samples.elf(), "pe": samples.pe(), "pcap": samples.pcap(), "png": samples.png()}
    data = whole.get(kind, b"\x00\xff" * 300)
    for cut in range(0, len(data), max(1, len(data) // 40)):
        assert isinstance(metadata.extract(kind, sample(data[:cut])), dict)
    assert isinstance(metadata.extract(kind, sample(data[:30] + b"\xff" * 300)), dict)


def test_mime_type(sample):
    assert metadata.mime_type(sample(samples.png())) == "image/png"
